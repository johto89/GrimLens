using System.Collections.Concurrent;
using System.Diagnostics;
using OpenCodeReview.Harness.Core;
using OpenCodeReview.Harness.Models;
using OpenCodeReview.Harness.Skills;
using OpenCodeReview.Harness.Surface;
using OpenCodeReview.Graph.Core;
using OpenCodeReview.Graph.CodeGraph;
using OpenCodeReview.Graph.Algorithms;
using OpenCodeReview.Graph.DataFlow;
using OpenCodeReview.Tools.External;
using OpenCodeReview.Scanner.Tools;
using OpenCodeReview.Scanner.Engine;
using OpenCodeReview.Scanner.Core;
using OpenCodeReview.Services;
using OpenCodeReview.Models;
using OpenCodeReview.Tools;

namespace OpenCodeReview.Harness;

/// <summary>
/// HarnessBrain — the main orchestrator that replaces/augments the flat ScanAgent pipeline.
///
/// Pipeline: Enumerate → Graph Build → Static Analysis (Semgrep/CodeQL) → LLM Review → Dedup → Summary
///
/// Each phase is a node in the HarnessTree. The brain decomposes the work into
/// a tree of tasks, tracks progress via the Ledger, selects tools via SurfaceRegistry,
/// and learns from results via ExperienceLibrary.
/// </summary>
public sealed class HarnessBrain
{
    private readonly UnifiedChatClient _chatClient;
    private readonly ModelProviderConfig _provider;
    private readonly SurfaceRegistry _surfaces;
    private readonly HarnessTree _tree;
    private readonly Ledger _ledger;
    private readonly ExperienceLibrary _experience;
    private readonly PromptPack _prompts;
    private readonly IReviewSkill? _skill; // review strategy metadata — null = default behavior
    private readonly IGraphStore _graphStore;
    private readonly CodeGraphBuilder _graphBuilder;
    private readonly BacktrackingFlowService _flowService;
    private readonly ScanOptions _options;

    // External tools (nullable — may not be installed)
    private readonly SemgrepTool? _semgrep;
    private readonly CodeqlTool? _codeql;
    private readonly VulnerabilityScanner _patternScanner;

    // Tool availability flags (for report filtering)
    public bool SemgrepAvailable => _semgrep != null && _options.UseSemgrep;
    public bool CodeqlAvailable => _codeql != null && UseTool("codeql");

    // ── Effective tool gating ────────────────────────────────────────────
    // User flags always beat skill preferences. A skill's PreferredSurfaces
    // may only opt additional tools IN (e.g. "codeql" for memory-safety),
    // never turn default-on tools off — switching skills never silently
    // drops coverage the user asked for.

    private bool SurfacePreferred(string name) =>
        _skill?.PreferredSurfaces.Any(s => s.Equals(name, StringComparison.OrdinalIgnoreCase)) == true;

    private bool UseTool(string name) => name.ToLowerInvariant() switch
    {
        "semgrep" => _options.UseSemgrep,
        "graph" => _options.UseGraph,
        "dataflow" => _options.UseDataFlow,
        "codeql" => !_options.NoCodeql && (_options.UseCodeql || SurfacePreferred("codeql")),
        _ => false
    };

    /// <summary>Optional progress sink used by CLI to show live tool completion.</summary>
    public Action<string>? Progress { get; set; }

    // Graphiti adapter (nullable — optional persistent graph backend)
    private readonly GraphitiStore? _graphiti;

    /// <summary>The code knowledge graph built during the last scan (for graph-based Q&A).</summary>
    public IGraphStore GraphStore => _graphStore;

    /// <summary>Root path of the project indexed in GraphStore (null before first scan).</summary>
    public string? IndexedPath { get; private set; }

    public HarnessBrain(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        ScanOptions options,
        PromptPack? prompts = null,
        IReviewSkill? skill = null,
        IGraphStore? graphStore = null)
    {
        _chatClient = chatClient;
        _provider = provider;
        _options = options;
        _skill = skill;
        _prompts = prompts ?? skill?.GetPromptPack() ?? DefaultPromptPack.Create();
        _tree = new HarnessTree();
        _ledger = new Ledger();
        _experience = new ExperienceLibrary();
        _surfaces = new SurfaceRegistry();

        // Graph backend: Graphiti (neo4j) if provided, otherwise in-memory
        if (graphStore is GraphitiStore graphiti)
        {
            _graphiti = graphiti;
            _graphStore = graphiti;
        }
        else
        {
            _graphStore = graphStore ?? new InMemoryGraphStore();
        }
        _graphBuilder = new CodeGraphBuilder(_graphStore);
        _flowService = new BacktrackingFlowService();

        // Register built-in surfaces
        RegisterBuiltInSurfaces();

        // Try to register external tools
        _semgrep = TryInitSemgrep();
        _codeql = TryInitCodeql();
        _patternScanner = new VulnerabilityScanner(new PatternService(), _flowService);
    }

    // ── Public API ──────────────────────────────────────────────────────

    /// <summary>Run the full harness pipeline on a target path.</summary>
    public async Task<HarnessScanResult> RunAsync(string targetPath, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var result = new HarnessScanResult
        {
            SemgrepFindings = -1,
            CodeqlFindings = -1,
            RetireJsFindings = -1,
            DependencyCheckFindings = -1,
            PatternFindings = -1,
            SecretFindings = -1
        };

        // ── Phase 0: Setup ──────────────────────────────────────────────
        var root = _tree.CreateRoot($"GrimLens scan: {Path.GetFileName(targetPath)}");
        _ledger.RecordTaskStart(root.Id);

        // ── Phase 1: Enumerate files ────────────────────────────────────
        var enumerateNode = _tree.AddChild(root.Id, "Enumerate source files", TaskPriority.High, "enumerate");
        _ledger.RecordTaskStart(enumerateNode.Id);

        var files = EnumerateFiles(targetPath);
        result.FilesScanned = files.Count;
        IndexedPath = targetPath;

        _tree.MarkCompleted(enumerateNode.Id);
        _ledger.RecordTaskComplete(enumerateNode.Id, $"Found {files.Count} files");

        if (files.Count == 0)
        {
            _tree.MarkCompleted(root.Id);
            sw.Stop();
            result.Duration = sw.Elapsed;
            return result;
        }

        // ── Phase 2: Build code graph ───────────────────────────────────
        var graphNode = _tree.AddChild(root.Id, "Build code knowledge graph", TaskPriority.Normal, "graph");
        _ledger.RecordTaskStart(graphNode.Id);

        GraphBuildStats? graphStats = null;
        if (_options.UseGraph)
        {
            try
            {
                graphStats = await _graphBuilder.BuildFromDirectoryAsync(targetPath, ct);
                result.GraphStats = $"{graphStats.NodesCreated} nodes, {graphStats.EdgesCreated} edges";
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[graph] Build failed: {ex.Message}");
            }
        }
        else
        {
            result.GraphStats = "disabled";
            Progress?.Invoke("  Graph: disabled (--no-graph)");
        }

        _tree.MarkCompleted(graphNode.Id);
        _ledger.RecordTaskComplete(graphNode.Id, result.GraphStats ?? "skipped");

        // ── Phase 3: Static analysis (built-in scan service + Semgrep + CodeQL) ──
        var staticNode = _tree.AddChild(root.Id, "Static analysis (SAST tools)", TaskPriority.High, "static");
        _ledger.RecordTaskStart(staticNode.Id);

        var staticFindings = new ConcurrentBag<TaskFinding>();

        // Run all available static tools in parallel, then aggregate results.
        Progress?.Invoke("Round 1/3: Independent detection (tools + initial LLM review)...");
        Progress?.Invoke($"  Scan services: BuiltInVulnScan[on], Secrets[on], " +
            $"Semgrep[{(!_options.UseSemgrep ? "off" : _semgrep != null ? "on" : "missing")}], " +
            $"CodeQL[{(!UseTool("codeql") ? "off" : _codeql != null ? (_options.UseCodeql ? "on" : "on[skill]") : "missing")}]");

        var scanTasks = new List<Task<List<TaskFinding>>>();

        if (UseTool("semgrep") && _semgrep != null && _surfaces.Get("semgrep")?.IsAvailable == true)
        {
            scanTasks.Add(RunToolAsync("Semgrep", () => _semgrep.ScanAsync(targetPath, ct: ct)));
        }

        if (_codeql != null && _surfaces.Get("codeql")?.IsAvailable == true && UseTool("codeql"))
        {
            var primaryLang = DetectPrimaryLanguage(files);
            if (primaryLang != null)
            {
                scanTasks.Add(RunToolAsync("CodeQL", () => _codeql.ScanAsync(targetPath, primaryLang, ct: ct)));
            }
        }

        // Pattern-based vulnerability scanner (built-in rules)
        scanTasks.Add(RunToolAsync("Pattern", async () =>
        {
            var patternService = new PatternService();
            await patternService.LoadPatternsAsync();
            var scanner = new VulnerabilityScanner(patternService, UseTool("dataflow") ? _flowService : null);
            var res = await scanner.ScanDirectoryAsync(targetPath, _options.MaxConcurrency, ct);
            return res.Vulnerabilities.Select(vr => new TaskFinding
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                FilePath = vr.FilePath,
                LineNumber = vr.LineNumber,
                Severity = vr.Severity,
                Category = vr.Type,
                Message = vr.Description,
                DetectionMethod = "pattern",
                Confidence = vr.Confidence,
                SourceTool = "PatternScanner",
                RuleId = vr.Pattern ?? "",
                CodeSnippet = vr.CodeSnippet,
                DataFlowTrace = vr.DataFlowTrace,
                Flows = vr.Flows,
                Exploit = vr.Exploit
            }).ToList();
        }));

        // Secret scanner (built-in)
        scanTasks.Add(RunToolAsync("Secrets", async () =>
        {
            var res = await Task.Run(() => SecretFileScanner.Scan(targetPath), ct);
            return res.Select(vr => new TaskFinding
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                FilePath = vr.FilePath,
                LineNumber = vr.LineNumber,
                Severity = vr.Severity,
                Category = vr.Type,
                Message = vr.Description,
                DetectionMethod = "secret",
                Confidence = vr.Confidence,
                SourceTool = "SecretScanner",
                CodeSnippet = vr.CodeSnippet
            }).ToList();
        }));

        try
        {
            var results = await Task.WhenAll(scanTasks);
            foreach (var r in results)
                foreach (var f in r)
                    staticFindings.Add(f);

            if (SemgrepAvailable)
                result.SemgrepFindings = staticFindings.Count(f =>
                    f.SourceTool.Equals("Semgrep", StringComparison.OrdinalIgnoreCase));
            if (CodeqlAvailable)
                result.CodeqlFindings = staticFindings.Count(f =>
                    f.SourceTool.Equals("CodeQL", StringComparison.OrdinalIgnoreCase));
            result.PatternFindings = staticFindings.Count(f =>
                f.SourceTool.Equals("PatternScanner", StringComparison.OrdinalIgnoreCase));
            result.SecretFindings = staticFindings.Count(f =>
                f.SourceTool.Equals("SecretScanner", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[static] {ex.Message}");
        }

        _tree.MarkCompleted(staticNode.Id);
        _ledger.RecordTaskComplete(staticNode.Id, $"{staticFindings.Count} total SAST findings");

        // ── Phase 4: LLM-powered review ─────────────────────────────────
        var llmNode = _tree.AddChild(root.Id, "LLM code review", TaskPriority.High, "llm");
        _ledger.RecordTaskStart(llmNode.Id);

        // Skill-aware selection: the skill's target extensions restrict the review
        // list and its hot-path files are reviewed first, so the expensive LLM
        // budget is spent where the skill finds the most.
        var reviewFiles = SelectReviewFiles(files, targetPath);
        Progress?.Invoke($"  LLM review: {reviewFiles.Count}/{files.Count} file(s) [{_skill?.Id ?? "default"}], loop={_options.MaxLlmRounds}...");

        var llmFindings = new ConcurrentBag<TaskFinding>();

        // Create per-file review tasks (skill-boosted files first)
        int fileIndex = 0;
        foreach (var (file, priority) in reviewFiles)
        {
            if (ct.IsCancellationRequested) break;
            fileIndex++;

            var relPath = Path.GetRelativePath(targetPath, file);
            var fileTask = _tree.AddChild(llmNode.Id, $"Review: {relPath}", priority, "llm");

            Progress?.Invoke($"  [file {fileIndex}/{files.Count}] Reviewing: {relPath}");

            _ledger.RecordTaskStart(fileTask.Id);

            try
            {
                using var fileCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                fileCts.CancelAfter(_options.TimeoutPerFile);

                var findings = await ReviewFileWithLlmAsync(file, relPath, targetPath,
                    staticFindings.Where(f => f.FilePath == relPath || f.FilePath == file).ToList(),
                    fileCts.Token);

                foreach (var f in findings) llmFindings.Add(f);

                _tree.MarkCompleted(fileTask.Id, findings);
                _ledger.RecordTaskComplete(fileTask.Id, $"{findings.Count} findings");
                Progress?.Invoke($"  [file {fileIndex}/{files.Count}] {relPath}: {findings.Count} LLM finding(s)");
                foreach (var f in findings.Take(5))
                {
                    Progress?.Invoke($"    {f.Severity,-8} {f.FilePath}:{f.LineNumber} [{f.Category}] {TruncateLine(f.Message)}");
                }

                // Record experience
                var lang = Path.GetExtension(file).TrimStart('.').ToLowerInvariant();
                var fileSize = new FileInfo(file).Length;
                _experience.RecordExperience(new ExperienceRecord
                {
                    TargetLanguage = lang,
                    FileSizeCategory = fileSize < 5000 ? "small" : fileSize < 50000 ? "medium" : "large",
                    EffectiveTools = new List<string> { "llm_review" },
                    CommonVulnTypes = findings.Select(f => f.Category).Distinct().ToList(),
                    AvgConfidence = findings.Count > 0 ? findings.Average(f => f.Confidence) : 0,
                    AvgDuration = TimeSpan.Zero // tracked separately
                });
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                _tree.MarkFailed(fileTask.Id);
                _ledger.RecordTaskFailed(fileTask.Id, "timeout");
                Progress?.Invoke($"  [file {fileIndex}/{files.Count}] {relPath}: timeout after {_options.TimeoutPerFile.TotalSeconds:F0}s");
            }
            catch (Exception ex)
            {
                _tree.MarkFailed(fileTask.Id);
                _ledger.RecordTaskFailed(fileTask.Id, ex.Message);
            }
        }

        _tree.MarkCompleted(llmNode.Id);
        _ledger.RecordTaskComplete(llmNode.Id, $"{llmFindings.Count} LLM findings");

        // ── Phase 5: Deduplication ──────────────────────────────────────
        Progress?.Invoke("  Deduplicating findings...");
        var dedupNode = _tree.AddChild(root.Id, "Deduplicate findings", TaskPriority.Normal, "dedup");
        _ledger.RecordTaskStart(dedupNode.Id);

        var allFindings = staticFindings.Concat(llmFindings).ToList();
        var deduplicated = DeduplicateFindings(allFindings);

        // Skill reporting floor: drop findings below the skill's minimum severity.
        if (_skill is not null)
        {
            var floor = SeverityRank(_skill.MinimumSeverity);
            var kept = deduplicated.Where(f => SeverityRank(f.Severity) >= floor).ToList();
            if (kept.Count != deduplicated.Count)
            {
                Progress?.Invoke($"  Skill floor '{_skill.MinimumSeverity}': dropped {deduplicated.Count - kept.Count} finding(s) below it.");
                deduplicated = kept;
            }
        }

        result.TotalFindings = deduplicated.Count;
        result.Findings = deduplicated;

        _tree.MarkCompleted(dedupNode.Id);
        _ledger.RecordTaskComplete(dedupNode.Id, $"{allFindings.Count} → {deduplicated.Count} after dedup");
        Progress?.Invoke($"  Findings after dedup: {deduplicated.Count}");

        // ── Phase 6: Summary ────────────────────────────────────────────
        var summaryNode = _tree.AddChild(root.Id, "Generate summary", TaskPriority.Normal, "summary");
        _ledger.RecordTaskStart(summaryNode.Id);

        if (deduplicated.Count == 0)
        {
            Progress?.Invoke("  No findings — skipping final LLM summary.");
            result.Summary = "";
        }
        else if (_options.DeepReview)
        {
            // Round 2: LLM cross-checks findings from different tools (no re-scan)
            Progress?.Invoke("  Round 2/3: Cross-checking findings (LLM)...");
            var crossNotes = await CrossCheckAsync(deduplicated, result, ct);
            result.CrossCheckNotes = crossNotes;

            // Round 3: LLM adversarially challenges each finding and issues final verdicts
            Progress?.Invoke("  Round 3/3: Adversarial final review (LLM)...");
            result.Summary = await AdversarialReviewAsync(deduplicated, crossNotes, result, ct);
        }
        else if (_options.Verbose)
        {
            Progress?.Invoke("  Generating final summary (LLM)...");
            result.Summary = await GenerateSummaryAsync(deduplicated, result, ct);
        }
        else
        {
            Progress?.Invoke("  Skipping slow final LLM summary (fast mode). Use /deep to enable cross-check rounds.");
            result.Summary = "";
        }

        _tree.MarkCompleted(summaryNode.Id);
        _ledger.RecordTaskComplete(summaryNode.Id, "done");

        // ── Finalize ────────────────────────────────────────────────────
        _tree.MarkCompleted(root.Id);
        _ledger.RecordTaskComplete(root.Id, $"Scan complete: {deduplicated.Count} findings");

        sw.Stop();
        result.Duration = sw.Elapsed;
        result.TokenUsage = _tree.GetTotalTokenUsage();
        result.LedgerSummary = _ledger.GetProgressSummary();
        result.ToolsUsed = _surfaces.GetAvailable().Select(s => s.Name).ToList();

        return result;
    }

    // ── LLM Review ──────────────────────────────────────────────────────

    private async Task<List<TaskFinding>> ReviewFileWithLlmAsync(
        string filePath, string relPath, string rootPath,
        List<TaskFinding> priorFindings,
        CancellationToken ct)
    {
        var findings = new List<TaskFinding>();

        // Build context: file content + graph context + prior SAST findings
        var content = await File.ReadAllTextAsync(filePath, ct);
        if (content.Length > 100_000) // truncate very large files
            content = content[..100_000] + "\n... (truncated)";

        var contextParts = new List<string>();

        // Graph context
        var graphCtx = _graphBuilder.GetFileContextForLlm(filePath);
        if (!graphCtx.StartsWith("No graph data"))
            contextParts.Add(graphCtx);

        // Prior SAST findings
        if (priorFindings.Count > 0)
        {
            var sarifCtx = "## Prior SAST Findings (verify these):\n" +
                string.Join("\n", priorFindings.Select(f =>
                {
                    var exploit = f.Exploit is { } h ? $" | exploit: {h.Title} ({h.Cwe})" : "";
                    var paths = f.Flows.Count > 0 ? $" | native-paths: {f.Flows.Count}" : "";
                    return $"- [{f.Severity}] L{f.LineNumber}: {f.Message} (rule: {f.RuleId}, tool: {f.SourceTool}){exploit}{paths}";
                }));
            contextParts.Add(sarifCtx);
        }

        // Experience hints
        var lang = Path.GetExtension(filePath).TrimStart('.');
        var commonVulns = _experience.GetCommonVulnTypes(lang);
        if (commonVulns.Count > 0)
        {
            contextParts.Add($"## Common vuln types for .{lang}: {string.Join(", ", commonVulns)}");
        }

        var contextBlock = contextParts.Count > 0
            ? "\n\n---\n" + string.Join("\n\n", contextParts) + "\n---\n"
            : "";

        // Build messages
        var messages = new List<ChatMessage>
        {
            new() { Role = "system", Content = _prompts.ReviewSystemPrompt },
            new()
            {
                Role = "user",
                Content = $"Review this file for security vulnerabilities:\n\nFile: {relPath}\n\n```\n{content}\n```{contextBlock}"
            }
        };

        // Tool-use loop (same pattern as existing ScanAgent but with harness integration)
        var toolDefs = ToolDefinitions.GetScanTools();
        var collector = new CommentCollector();
        var executor = new ToolExecutor(rootPath, relPath, collector);
        int maxRounds = _options.MaxLlmRounds > 0 ? _options.MaxLlmRounds : 3;

        for (int round = 0; round < maxRounds; round++)
        {
            if (ct.IsCancellationRequested) break;

            if (_options.Verbose)
                Progress?.Invoke($"    LLM round {round + 1}/{maxRounds}");

            var response = await _chatClient.CompleteAsync(messages, _provider, toolDefs, ct);
            messages.Add(new ChatMessage { Role = "assistant", Content = response.Content, ToolCalls = response.ToolCalls });

            if (response.ToolCalls == null || response.ToolCalls.Count == 0)
                break;

            foreach (var call in response.ToolCalls)
            {
                var toolResult = executor.Execute(call);
                messages.Add(new ChatMessage { Role = "tool", ToolCallId = call.Id, Content = toolResult });

                if (executor.IsTaskComplete) goto DoneReview;
            }
        }
        DoneReview:

        // Convert collected comments to TaskFindings
        foreach (var comment in collector.Snapshot())
        {
            findings.Add(new TaskFinding
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                FilePath = relPath,
                LineNumber = comment.StartLine,
                EndLineNumber = comment.EndLine,
                Severity = comment.Severity.ToString(),
                Category = comment.Category.ToString(),
                Message = comment.Content,
                DetectionMethod = "llm_review",
                Confidence = 0.75f,
                SourceTool = "grimlens-llm"
            });
        }

        return findings;
    }

    // ── Summary generation ──────────────────────────────────────────────

    private async Task<string> GenerateSummaryAsync(
        List<TaskFinding> findings, HarnessScanResult result, CancellationToken ct)
    {
        var findingSummary = string.Join("\n", findings.Take(50).Select(f =>
            $"[{f.Severity}] {f.FilePath}:L{f.LineNumber} — {f.Message} (tool: {f.SourceTool})"));

        var messages = new List<ChatMessage>
        {
            new() { Role = "system", Content = _prompts.SummarySystemPrompt },
            new()
            {
                Role = "user",
                Content = $"""
                    Generate security audit summary.

                    Stats:
                    - Files scanned: {result.FilesScanned}
                    - Total findings: {findings.Count}
                    - By severity: {string.Join(", ", findings.GroupBy(f => f.Severity).Select(g => $"{g.Key}: {g.Count()}"))}
                    - Tools used: {string.Join(", ", result.ToolsUsed)}
                    - Graph: {result.GraphStats ?? "not built"}

                    Findings:
                    {findingSummary}
                    """
            }
        };

        var response = await _chatClient.CompleteAsync(messages, _provider, cancellationToken: ct);
        return response.Content ?? "";
    }

    /// <summary>Round 2: compare/corroborate findings across tools without re-scanning.</summary>
    private async Task<string> CrossCheckAsync(
        List<TaskFinding> findings, HarnessScanResult result, CancellationToken ct)
    {
        var findingList = string.Join("\n", findings.Take(60).Select((f, i) =>
            $"#{i + 1} [{f.Severity}] {f.FilePath}:L{f.LineNumber} — {f.Message} (source: {f.SourceTool}, method: {f.DetectionMethod}, confidence: {f.Confidence:F2})"));

        var messages = new List<ChatMessage>
        {
            new() { Role = "system", Content = _prompts.TriageSystemPrompt },
            new()
            {
                Role = "user",
                Content = $"""
                    Cross-check these findings from independent detection tools (no re-scan, reason over the given data only).

                    Tools used: {string.Join(", ", result.ToolsUsed)}
                    Graph: {result.GraphStats ?? "not built"}

                    Findings:
                    {findingList}

                    For each finding: note whether other tool findings corroborate or contradict it,
                    merge duplicates, flag severity disagreements, and list which findings need deeper
                    adversarial review. Be concise.
                    """
            }
        };

        var response = await _chatClient.CompleteAsync(messages, _provider, cancellationToken: ct);
        return response.Content ?? "";
    }

    /// <summary>Round 3: adversarial challenge of each finding, final verdict + report.</summary>
    private async Task<string> AdversarialReviewAsync(
        List<TaskFinding> findings, string crossNotes, HarnessScanResult result, CancellationToken ct)
    {
        var findingList = string.Join("\n", findings.Take(60).Select((f, i) =>
            $"#{i + 1} [{f.Severity}] {f.FilePath}:L{f.LineNumber} — {f.Message} (source: {f.SourceTool})"));

        var messages = new List<ChatMessage>
        {
            new() { Role = "system", Content = _prompts.SummarySystemPrompt },
            new()
            {
                Role = "user",
                Content = $"""
                    You are the final adversarial reviewer. Challenge every finding: argue for and against it,
                    then issue a verdict (confirmed / needs-review / likely-false-positive). Reason only over
                    the supplied data — do not request a re-scan.

                    Stats:
                    - Files scanned: {result.FilesScanned}
                    - Total findings: {findings.Count}
                    - By severity: {string.Join(", ", findings.GroupBy(f => f.Severity).Select(g => $"{g.Key}: {g.Count()}"))}

                    Findings:
                    {findingList}

                    Round-2 cross-check notes:
                    {crossNotes}

                    Produce the FINAL audit report:
                    1. Executive summary (2-3 sentences)
                    2. Per-finding verdicts with one-line justification
                    3. Critical items requiring immediate action
                    4. Prioritized recommendations
                    """
            }
        };

        var response = await _chatClient.CompleteAsync(messages, _provider, cancellationToken: ct);
        return response.Content ?? "";
    }

    // ── Deduplication ───────────────────────────────────────────────────

    private static List<TaskFinding> DeduplicateFindings(List<TaskFinding> findings)
    {
        var seen = new HashSet<string>();
        var result = new List<TaskFinding>();

        // Sort: higher confidence first, so we keep the best version
        var sorted = findings.OrderByDescending(f => f.Confidence).ToList();

        foreach (var finding in sorted)
        {
            // Key: file + line range + category + rule (native sinks on one line stay distinct)
            var key = $"{finding.FilePath}:{finding.LineNumber}-{finding.EndLineNumber}:{finding.Category}:{finding.RuleId}";
            if (seen.Add(key))
            {
                result.Add(finding);
            }
        }

        // Sort output by severity
        var severityOrder = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["critical"] = 0, ["high"] = 1, ["medium"] = 2, ["low"] = 3, ["info"] = 4
        };

        return result
            .OrderBy(f => severityOrder.GetValueOrDefault(f.Severity, 5))
            .ThenBy(f => f.FilePath)
            .ThenBy(f => f.LineNumber)
            .ToList();
    }

    // ── File enumeration ────────────────────────────────────────────────

    private List<string> EnumerateFiles(string targetPath)
    {
        if (File.Exists(targetPath))
            return new List<string> { targetPath };

        if (!Directory.Exists(targetPath))
            return new List<string>();

        return Directory.EnumerateFiles(targetPath, "*", new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            MaxRecursionDepth = 15
        })
        .Where(f => Config.AllowedExtensions.IsAllowed(Path.GetExtension(f).ToLowerInvariant()))
        .Where(f =>
        {
            var rel = Path.GetRelativePath(targetPath, f);
            return !Config.ExcludePatterns.ShouldExclude(rel);
        })
        .ToList();
    }

    // ── Priority determination ──────────────────────────────────────────

    private TaskPriority DetermineFilePriority(string filePath, string relPath)
    {
        var priority = DetermineFilePriorityCore(filePath, relPath);

        // Skill hot-path boost: files matching the skill's HighPriorityPathPatterns
        // get bumped to High so they are reviewed before filler code.
        if (priority < TaskPriority.High && MatchesSkillHotPath(relPath))
            return TaskPriority.High;

        return priority;
    }

    private TaskPriority DetermineFilePriorityCore(string filePath, string relPath)
    {
        var lower = relPath.ToLowerInvariant();

        // Critical: auth, payment, crypto, admin, smart contracts
        if (lower.Contains("auth") || lower.Contains("login") || lower.Contains("password") ||
            lower.Contains("payment") || lower.Contains("crypto") || lower.Contains("admin") ||
            lower.Contains("token") || lower.Contains("session") || lower.Contains("secret") ||
            Path.GetExtension(filePath).Equals(".sol", StringComparison.OrdinalIgnoreCase))
            return TaskPriority.Critical;

        // High: controllers, API endpoints, middleware, config
        if (lower.Contains("controller") || lower.Contains("api") || lower.Contains("route") ||
            lower.Contains("middleware") || lower.Contains("handler") || lower.Contains("config") ||
            lower.Contains("security") || lower.Contains("filter"))
            return TaskPriority.High;

        // High: graph centrality — files with high-degree functions
        var fileNodes = _graphStore.GetNodesByFile(filePath).ToList();
        if (fileNodes.Any(n => _graphStore.GetInDegree(n.Id) > 5))
            return TaskPriority.High;

        // Normal: everything else
        return TaskPriority.Normal;
    }

    /// <summary>
    /// Selects and orders files for the LLM review phase using the active skill:
    /// the skill's TargetExtensions restrict the review list (falling back to all
    /// files when nothing matches, so a wrong-skill scan never runs empty), then
    /// skill hot paths and graph centrality boost review order.
    /// </summary>
    private List<(string File, TaskPriority Priority)> SelectReviewFiles(List<string> files, string targetPath)
    {
        var selected = files;
        var targets = _skill?.TargetExtensions;
        if (targets is { Count: > 0 })
        {
            var matched = files
                .Where(f => targets.Contains(Path.GetExtension(f).ToLowerInvariant()))
                .ToList();
            if (matched.Count > 0)
                selected = matched;
            else
                Progress?.Invoke($"  Skill '{_skill!.Id}' matches no file extensions — reviewing all files.");
        }

        return selected
            .Select(f => (File: f, Priority: DetermineFilePriority(f, Path.GetRelativePath(targetPath, f))))
            .OrderByDescending(x => (int)x.Priority)
            .ThenBy(x => x.File, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private bool MatchesSkillHotPath(string relPath)
    {
        if (_skill is null) return false;
        var lower = relPath.ToLowerInvariant();
        foreach (var pattern in _skill.HighPriorityPathPatterns)
        {
            if (pattern.Length > 0 && lower.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>Severity rank — higher value = more severe.</summary>
    private static int SeverityRank(string severity) =>
        severity.ToLowerInvariant() switch
        {
            "critical" => 4,
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0 // info or unknown
        };

    // ── Language detection ───────────────────────────────────────────────

    private static string? DetectPrimaryLanguage(List<string> files)
    {
        var langCounts = files
            .Select(f => CodeqlTool.DetectLanguage(f))
            .Where(l => l != null)
            .GroupBy(l => l!)
            .OrderByDescending(g => g.Count())
            .FirstOrDefault();

        return langCounts?.Key;
    }

    // ── Surface registration ────────────────────────────────────────────

    private void RegisterBuiltInSurfaces()
    {
        _surfaces.Register(new SurfaceSpec
        {
            Name = "llm_review",
            Description = "LLM-powered code review using tool-use loop",
            RequiresExternalBinary = false,
            IsAvailable = true,
            SupportedExtensions = new HashSet<string>(Config.AllowedExtensions.GetAll(), StringComparer.OrdinalIgnoreCase),
            MaxConcurrency = 3,
            Timeout = TimeSpan.FromSeconds(60),
            CostWeight = 0.5f
        });

        _surfaces.Register(new SurfaceSpec
        {
            Name = "dataflow",
            Description = "Taint analysis — backtracking from sinks to sources",
            RequiresExternalBinary = false,
            IsAvailable = true,
            SupportedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".php", ".java", ".cs", ".py", ".rb", ".js", ".ts", ".go", ".rs" },
            MaxConcurrency = 4,
            Timeout = TimeSpan.FromSeconds(30),
            CostWeight = 0.2f
        });

        _surfaces.Register(new SurfaceSpec
        {
            Name = "graph",
            Description = "Code knowledge graph — structural analysis",
            RequiresExternalBinary = false,
            IsAvailable = true,
            SupportedExtensions = new HashSet<string>(Config.AllowedExtensions.GetAll(), StringComparer.OrdinalIgnoreCase),
            MaxConcurrency = 1,
            Timeout = TimeSpan.FromSeconds(60),
            CostWeight = 0.1f
        });
    }

    private async Task<List<TaskFinding>> RunToolAsync(
        string toolName, Func<Task<List<TaskFinding>>> scan)
    {
        try
        {
            var findings = await scan();
            Progress?.Invoke($"  {toolName}: {findings.Count} finding(s)");
            foreach (var f in findings.Take(5))
            {
                Progress?.Invoke($"    {f.Severity,-8} {f.FilePath}:{f.LineNumber} [{f.Category}] {TruncateLine(f.Message)}");
            }
            return findings;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            Progress?.Invoke($"  {toolName}: error {ex.Message}");
            return new List<TaskFinding>();
        }
    }

    private static string TruncateLine(string text)
    {
        text = text.Replace("\r", " ").Replace("\n", " ").Trim();
        return text.Length > 100 ? text[..97] + "..." : text;
    }

    private SemgrepTool? TryInitSemgrep()
    {
        var tool = new SemgrepTool();
        var surface = SemgrepTool.CreateSurface();
        surface.IsAvailable = tool.IsAvailable();
        _surfaces.Register(surface);

        return surface.IsAvailable ? tool : null;
    }

    private CodeqlTool? TryInitCodeql()
    {
        var tool = new CodeqlTool();
        var surface = CodeqlTool.CreateSurface();
        surface.IsAvailable = tool.IsAvailable();
        _surfaces.Register(surface);

        return surface.IsAvailable ? tool : null;
    }

}

// ── Result model ────────────────────────────────────────────────────────

public sealed class HarnessScanResult
{
    public int FilesScanned { get; set; }
    public int TotalFindings { get; set; }
    public int SemgrepFindings { get; set; }
    public int CodeqlFindings { get; set; }
    public int RetireJsFindings { get; set; }
    public int DependencyCheckFindings { get; set; }
    public int PatternFindings { get; set; }
    public int SecretFindings { get; set; }
    public string? CrossCheckNotes { get; set; }
    public List<TaskFinding> Findings { get; set; } = new();
    public string Summary { get; set; } = "";
    public string? GraphStats { get; set; }
    public TimeSpan Duration { get; set; }
    public string? OutputDirectory { get; set; }
    public TokenUsageRecord? TokenUsage { get; set; }
    public string LedgerSummary { get; set; } = "";
    public List<string> ToolsUsed { get; set; } = new();
}
