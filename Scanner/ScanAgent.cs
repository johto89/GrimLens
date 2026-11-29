using System.Text.Json;
using OpenCodeReview.Config.Rules;
using OpenCodeReview.Config.Templates;
using OpenCodeReview.Models;
using OpenCodeReview.Services;
using OpenCodeReview.Tools;

namespace OpenCodeReview.Scanner;

/// <summary>
/// Core scan orchestrator implementing the multi-phase review pipeline.
/// Pipeline: Enumerate → Filter → [Plan] → Main Review → [Dedup] → [Project Summary]
/// Ported from open-code-review internal/scan/agent.go.
/// </summary>
public sealed class ScanAgent
{
    private readonly IChatClient _chatClient;
    private readonly ModelProviderConfig _provider;
    private readonly ScanOptions _options;
    private readonly ScanTemplate _template;
    private readonly RuleResolver _ruleResolver;
    private readonly CommentCollector _collector;

    public ScanAgent(IChatClient chatClient, ModelProviderConfig provider, ScanOptions options)
    {
        _chatClient = chatClient;
        _provider = provider;
        _options = options;
        _template = TemplateEngine.LoadDefault();
        _ruleResolver = new RuleResolver(
            Directory.Exists(options.TargetPath) ? options.TargetPath : Path.GetDirectoryName(options.TargetPath));
        _collector = new CommentCollector();
    }

    /// <summary>
    /// Runs the full scan pipeline and returns all collected comments.
    /// </summary>
    public async Task<List<LlmComment>> RunAsync(CancellationToken ct)
    {
        // Phase 1: Enumerate files
        Console.Write("  Enumerating files...");
        var items = await FileEnumerator.EnumerateAsync(
            _options.TargetPath, _options.MaxFileSizeBytes, ct);

        // Apply include/exclude filters
        items = ApplyFilters(items);

        Console.WriteLine($" found {items.Count} file(s) to review.");
        if (items.Count == 0) return [];

        // Phase 2: Dispatch subtasks (concurrent batch processing)
        var semaphore = new SemaphoreSlim(_options.MaxConcurrency);
        var tasks = new List<Task>();
        var progress = new ProgressTracker(items.Count);

        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            await semaphore.WaitAsync(ct);

            var task = Task.Run(async () =>
            {
                try
                {
                    using var fileCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    fileCts.CancelAfter(_options.TimeoutPerFile);

                    await ReviewFileAsync(item, fileCts.Token);
                    progress.Complete(item.Path);
                }
                catch (OperationCanceledException)
                {
                    progress.Skip(item.Path, "timeout");
                }
                catch (Exception ex)
                {
                    progress.Error(item.Path, ex.Message);
                }
                finally
                {
                    semaphore.Release();
                }
            }, ct);

            tasks.Add(task);
        }

        await Task.WhenAll(tasks);
        progress.PrintSummary();

        // Phase 3: Deduplication
        if (_collector.Count >= _template.DedupMinComments && _template.DedupTask != null)
        {
            await RunDedupAsync(ct);
        }

        // Phase 4: Project Summary (printed to console)
        if (items.Count > 1 && _collector.Count > 0 && _template.ProjectSummaryTask != null)
        {
            await RunProjectSummaryAsync(items.Count, ct);
        }

        return _collector.Snapshot();
    }

    private List<ScanItem> ApplyFilters(List<ScanItem> items)
    {
        return items.Where(item =>
        {
            // Include patterns (if specified, file must match at least one)
            if (_options.IncludePatterns.Count > 0)
            {
                if (!_options.IncludePatterns.Any(p => MatchGlob(item.Path, p)))
                    return false;
            }

            // Exclude patterns
            if (_options.ExcludePatterns.Any(p => MatchGlob(item.Path, p)))
                return false;

            return true;
        }).ToList();
    }

    private async Task ReviewFileAsync(ScanItem item, CancellationToken ct)
    {
        var rootDir = Directory.Exists(_options.TargetPath)
            ? _options.TargetPath
            : Path.GetDirectoryName(_options.TargetPath) ?? ".";

        // Step 1: Optional Plan task for large files
        string planGuidance = "";
        if (item.LineCount > _template.PlanModeLineThreshold && _template.PlanTask != null)
        {
            planGuidance = await RunPlanTaskAsync(item, ct);
        }

        // Step 2: Main review task with tool-use loop
        await RunMainTaskAsync(item, rootDir, planGuidance, ct);
    }

    private async Task<string> RunPlanTaskAsync(ScanItem item, CancellationToken ct)
    {
        var rule = _ruleResolver.ResolveRule(item.Path) ?? "";
        var variables = new Dictionary<string, string>
        {
            ["file_content"] = item.Content,
            ["current_file_path"] = item.Path,
            ["system_rule"] = rule
        };

        var messages = TemplateEngine.RenderMessages(_template.PlanTask!, variables);
        try
        {
            var response = await _chatClient.CompleteAsync(messages, _provider, cancellationToken: ct);
            return response.Content;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"  [warn] Plan task failed for {item.Path}: {ex.Message}");
            return "";
        }
    }

    private async Task RunMainTaskAsync(ScanItem item, string rootDir, string planGuidance, CancellationToken ct)
    {
        var rule = _ruleResolver.ResolveRule(item.Path) ?? "";
        var variables = new Dictionary<string, string>
        {
            ["file_content"] = item.Content,
            ["current_file_path"] = item.Path,
            ["system_rule"] = rule,
            ["plan_guidance"] = planGuidance,
            ["requirement_background"] = _options.RequirementBackground ?? ""
        };

        var messages = TemplateEngine.RenderMessages(_template.MainTask, variables);
        var tools = ToolDefinitions.GetScanTools();
        var executor = new ToolExecutor(rootDir, item.Path, _collector);

        // Tool-use loop
        int round = 0;
        while (round < _template.MaxToolRequestTimes && !ct.IsCancellationRequested)
        {
            round++;
            var response = await _chatClient.CompleteAsync(messages, _provider, tools, ct);

            if (!response.HasToolCalls)
                break;

            // Add assistant message with ALL tool calls from this turn
            messages.Add(new ChatMessage
            {
                Role = "assistant",
                Content = response.Content,
                ToolCalls = response.ToolCalls
            });

            // Execute each tool call and add results
            foreach (var toolCall in response.ToolCalls!)
            {
                var result = executor.Execute(toolCall);
                messages.Add(ChatMessage.ToolResult(toolCall.Id, result));

                if (executor.IsTaskComplete || executor.IsTaskFailed)
                    return;
            }
        }
    }

    private async Task RunDedupAsync(CancellationToken ct)
    {
        Console.Write("  Deduplicating comments...");

        var comments = _collector.Snapshot();
        var commentsJson = SerializeCommentsForDedup(comments);

        var variables = new Dictionary<string, string>
        {
            ["batch_comments"] = commentsJson
        };

        var messages = TemplateEngine.RenderMessages(_template.DedupTask!, variables);

        try
        {
            var response = await _chatClient.CompleteAsync(messages, _provider, cancellationToken: ct);
            var dedupResult = ParseDedupResponse(response.Content, comments);
            _collector.ReplaceSince(0, dedupResult);
            Console.WriteLine($" {comments.Count} → {dedupResult.Count} comments.");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($" failed: {ex.Message}. Keeping originals.");
        }
    }

    private async Task RunProjectSummaryAsync(int fileCount, CancellationToken ct)
    {
        Console.Write("  Generating project summary...");

        var comments = _collector.Snapshot();
        var allComments = string.Join("\n\n", comments.Select((c, i) =>
            $"[{c.Severity}] [{c.Category}] {c.Path}:{c.StartLine} - {c.Content}"));

        var variables = new Dictionary<string, string>
        {
            ["comment_count"] = comments.Count.ToString(),
            ["file_count"] = fileCount.ToString(),
            ["all_comments"] = allComments
        };

        var messages = TemplateEngine.RenderMessages(_template.ProjectSummaryTask!, variables);

        try
        {
            var response = await _chatClient.CompleteAsync(messages, _provider, cancellationToken: ct);
            Console.WriteLine(" done.");
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.White;
            Console.WriteLine("  ═══ Project Summary ═══");
            Console.ResetColor();
            Console.WriteLine(response.Content);
            Console.WriteLine();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($" failed: {ex.Message}");
        }
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static string SerializeCommentsForDedup(List<LlmComment> comments)
    {
        var entries = comments.Select((c, i) => new
        {
            id = $"c-{i}",
            path = c.Path,
            line = c.StartLine,
            severity = c.Severity.ToString().ToLowerInvariant(),
            category = c.Category.ToString().ToLowerInvariant(),
            content = c.Content
        });
        return JsonSerializer.Serialize(entries, new JsonSerializerOptions { WriteIndented = true });
    }

    private static List<LlmComment> ParseDedupResponse(string response, List<LlmComment> originals)
    {
        try
        {
            // Extract JSON from possible markdown code block
            var json = response;
            if (json.Contains("```"))
            {
                var start = json.IndexOf('{');
                var end = json.LastIndexOf('}');
                if (start >= 0 && end > start)
                    json = json[start..(end + 1)];
            }

            using var doc = JsonDocument.Parse(json);
            var groups = doc.RootElement.GetProperty("groups");

            var kept = new HashSet<int>();
            var mergedContent = new Dictionary<int, string>();

            foreach (var group in groups.EnumerateArray())
            {
                var members = group.GetProperty("members");
                var indices = new List<int>();
                foreach (var m in members.EnumerateArray())
                {
                    var id = m.GetString() ?? "";
                    if (id.StartsWith("c-") && int.TryParse(id[2..], out var idx))
                    {
                        indices.Add(idx);
                    }
                }

                if (indices.Count > 0)
                {
                    kept.Add(indices[0]); // Keep canonical
                    if (group.TryGetProperty("merged_content", out var mc))
                    {
                        mergedContent[indices[0]] = mc.GetString() ?? "";
                    }
                }
            }

            var result = new List<LlmComment>();
            foreach (var idx in kept.OrderBy(i => i))
            {
                if (idx >= originals.Count) continue;
                var c = originals[idx];
                if (mergedContent.TryGetValue(idx, out var merged))
                {
                    c.Content = merged;
                }
                result.Add(c);
            }

            return result.Count > 0 ? result : originals;
        }
        catch
        {
            return originals; // On parse failure, keep originals
        }
    }

    private static bool MatchGlob(string path, string pattern)
    {
        // Simple glob matching
        var normalized = path.Replace('\\', '/').ToLowerInvariant();
        var normalizedPattern = pattern.Replace('\\', '/').ToLowerInvariant();

        if (normalizedPattern.Contains("**"))
        {
            var parts = normalizedPattern.Split("**");
            if (parts.Length == 2)
            {
                var prefix = parts[0].TrimEnd('/');
                var suffix = parts[1].TrimStart('/');

                if (string.IsNullOrEmpty(prefix) && string.IsNullOrEmpty(suffix))
                    return true;
                if (string.IsNullOrEmpty(prefix))
                    return normalized.EndsWith(suffix);
                if (string.IsNullOrEmpty(suffix))
                    return normalized.StartsWith(prefix);
                return normalized.StartsWith(prefix) && normalized.EndsWith(suffix);
            }
        }

        return normalized == normalizedPattern;
    }
}

/// <summary>
/// Tracks and displays scan progress to the console.
/// </summary>
internal sealed class ProgressTracker
{
    private readonly int _total;
    private int _completed;
    private int _skipped;
    private int _errors;
    private readonly object _lock = new();

    public ProgressTracker(int total) => _total = total;

    public void Complete(string path)
    {
        int done;
        lock (_lock) { done = ++_completed; }
        Console.Write($"\r  Progress: {done + _skipped + _errors}/{_total} files  ");
    }

    public void Skip(string path, string reason)
    {
        lock (_lock) { _skipped++; }
        Console.Error.WriteLine($"  [skip] {path}: {reason}");
    }

    public void Error(string path, string message)
    {
        lock (_lock) { _errors++; }
        Console.Error.WriteLine($"  [error] {path}: {message}");
    }

    public void PrintSummary()
    {
        Console.WriteLine();
        Console.WriteLine($"  Reviewed: {_completed}, Skipped: {_skipped}, Errors: {_errors}");
    }
}
