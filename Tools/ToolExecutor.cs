using System.Diagnostics;
using System.Text.Json;
using OpenCodeReview.Models;

namespace OpenCodeReview.Tools;

/// <summary>
/// Executes tool calls from the LLM and returns results.
/// Handles code_comment, code_search, file_read, file_find, and task_done.
/// </summary>
public sealed class ToolExecutor
{
    private readonly string _rootDir;
    private readonly string _currentFilePath;
    private readonly CommentCollector _collector;

    public bool IsTaskComplete { get; private set; }
    public bool IsTaskFailed { get; private set; }

    public ToolExecutor(string rootDir, string currentFilePath, CommentCollector collector)
    {
        _rootDir = rootDir;
        _currentFilePath = currentFilePath;
        _collector = collector;
    }

    /// <summary>
    /// Executes a tool call and returns the result string.
    /// </summary>
    public string Execute(ToolCall toolCall)
    {
        try
        {
            var args = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
                toolCall.Function.Arguments) ?? [];

            return toolCall.Function.Name switch
            {
                "task_done" => ExecuteTaskDone(args),
                "code_comment" => ExecuteCodeComment(args),
                "code_search" => ExecuteCodeSearch(args),
                "file_read" => ExecuteFileRead(args),
                "file_find" => ExecuteFileFind(args),
                _ => $"Error: Unknown tool '{toolCall.Function.Name}'."
            };
        }
        catch (Exception ex)
        {
            return $"Error executing {toolCall.Function.Name}: {ex.Message}";
        }
    }

    private string ExecuteTaskDone(Dictionary<string, JsonElement> args)
    {
        var state = args.GetValueOrDefault("state").GetString() ?? "DONE";
        if (state == "FAILED")
        {
            IsTaskFailed = true;
            return "Task marked as failed.";
        }
        IsTaskComplete = true;
        return "Task completed successfully.";
    }

    private string ExecuteCodeComment(Dictionary<string, JsonElement> args)
    {
        if (!args.TryGetValue("comments", out var commentsElement) ||
            commentsElement.ValueKind != JsonValueKind.Array)
        {
            return "Error: 'comments' array is required.";
        }

        var comments = new List<LlmComment>();
        foreach (var item in commentsElement.EnumerateArray())
        {
            var comment = new LlmComment
            {
                Path = item.TryGetProperty("path", out var p) ? p.GetString() ?? _currentFilePath : _currentFilePath,
                Content = item.TryGetProperty("content", out var c) ? c.GetString() ?? "" : "",
                StartLine = item.TryGetProperty("start_line", out var sl) ? sl.GetInt32() : 0,
                EndLine = item.TryGetProperty("end_line", out var el) ? el.GetInt32() : 0,
                ExistingCode = item.TryGetProperty("existing_code", out var ec) ? ec.GetString() : null,
                SuggestionCode = item.TryGetProperty("suggestion_code", out var sc) ? sc.GetString() : null,
                Category = LlmComment.ParseCategory(
                    item.TryGetProperty("category", out var cat) ? cat.GetString() : null),
                Severity = LlmComment.ParseSeverity(
                    item.TryGetProperty("severity", out var sev) ? sev.GetString() : null)
            };

            // Normalize path
            comment.Path = comment.Path.Replace('\\', '/');
            comments.Add(comment);
        }

        _collector.AddRange(comments);
        return $"Recorded {comments.Count} comment(s).";
    }

    private string ExecuteCodeSearch(Dictionary<string, JsonElement> args)
    {
        var query = args.GetValueOrDefault("query").GetString() ?? "";
        if (string.IsNullOrEmpty(query))
            return "Error: 'query' is required.";

        // Validate query length to prevent abuse
        if (query.Length > 500)
            return "Error: Search query too long (max 500 characters).";

        // Use grep with fixed-string mode (-F) to prevent regex injection.
        // Pass arguments as a list via shell to avoid ProcessStartInfo quoting issues.
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "/bin/sh",
                Arguments = $"-c {EscapeShellArg($"grep -rn -F -l -- {EscapeShellArg(query)} .")}",
                WorkingDirectory = _rootDir,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(psi);
            if (process == null) return "Error: Could not start search process.";

            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit(30_000);

            if (string.IsNullOrEmpty(output))
                return $"No matches found for '{query}'.";

            // Limit results
            var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length > 20)
            {
                return string.Join('\n', lines.Take(20)) + $"\n... and {lines.Length - 20} more files.";
            }
            return output.TrimEnd();
        }
        catch
        {
            return "Error: Search failed (grep not available).";
        }
    }

    private string ExecuteFileRead(Dictionary<string, JsonElement> args)
    {
        var path = args.GetValueOrDefault("path").GetString() ?? "";
        if (string.IsNullOrEmpty(path))
            return "Error: 'path' is required.";

        // Sanitize path - prevent directory traversal
        var normalizedPath = Path.GetFullPath(Path.Combine(_rootDir, path));
        if (!normalizedPath.StartsWith(Path.GetFullPath(_rootDir), StringComparison.OrdinalIgnoreCase))
        {
            return "Error: Access denied — path is outside the project directory.";
        }

        if (!File.Exists(normalizedPath))
            return $"Error: File not found: {path}";

        try
        {
            var content = File.ReadAllText(normalizedPath);
            // Limit file size for context window
            if (content.Length > 50_000)
            {
                content = content[..50_000] + "\n... (truncated, file too large)";
            }
            return content;
        }
        catch (Exception ex)
        {
            return $"Error reading file: {ex.Message}";
        }
    }

    private string ExecuteFileFind(Dictionary<string, JsonElement> args)
    {
        var pattern = args.GetValueOrDefault("pattern").GetString() ?? "";
        if (string.IsNullOrEmpty(pattern))
            return "Error: 'pattern' is required.";

        // Sanitize: strip directory components from pattern to prevent traversal.
        // Only use the filename/glob part (e.g. "*.cs", "Program.*").
        var sanitizedPattern = Path.GetFileName(pattern);
        if (string.IsNullOrEmpty(sanitizedPattern) || sanitizedPattern.Contains(".."))
            return "Error: Invalid pattern.";

        try
        {
            var rootFull = Path.GetFullPath(_rootDir);
            var files = Directory.EnumerateFiles(_rootDir, sanitizedPattern, SearchOption.AllDirectories)
                .Where(f => Path.GetFullPath(f).StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
                .Select(f => Path.GetRelativePath(_rootDir, f).Replace('\\', '/'))
                .Take(50)
                .ToList();

            if (files.Count == 0)
                return $"No files matching '{sanitizedPattern}' found.";

            return string.Join('\n', files);
        }
        catch (Exception ex)
        {
            return $"Error finding files: {ex.Message}";
        }
    }

    private static string EscapeShellArg(string arg)
    {
        // Simple shell argument escaping
        return "'" + arg.Replace("'", "'\\''") + "'";
    }
}
