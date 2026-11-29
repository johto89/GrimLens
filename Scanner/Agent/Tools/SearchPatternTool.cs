using System.Text.Json;
using System.Text.RegularExpressions;

namespace OpenCodeReview.Scanner.Agent.Tools;

/// <summary>
/// Tool: search_code — Search for a pattern (regex or literal) across project files.
/// Agent calls this to find related code, check if sanitization exists, trace data flow.
/// </summary>
public sealed class SearchCodeTool : IAgentTool
{
    private readonly string _baseDirectory;
    private readonly int _maxResults;

    public SearchCodeTool(string baseDirectory, int maxResults = 20)
    {
        _baseDirectory = baseDirectory;
        _maxResults = maxResults;
    }

    public string Name => "search_code";
    public string Description => "Search for a text pattern or regex across all source files in the project. Returns matching lines with file path and line number. Use to find sanitizers, validators, related code, or data flow.";

    public JsonElement ParameterSchema { get; } = JsonDocument.Parse("""
        {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Text pattern or regex to search for"
                },
                "is_regex": {
                    "type": "boolean",
                    "description": "Whether pattern is a regex (default: false, plain text search)"
                },
                "file_filter": {
                    "type": "string",
                    "description": "Optional file extension filter, e.g. '.cs' or '.java'"
                }
            },
            "required": ["pattern"]
        }
        """).RootElement;

    public async Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct = default)
    {
        var pattern = arguments.GetProperty("pattern").GetString() ?? "";
        var isRegex = arguments.TryGetProperty("is_regex", out var r) && r.GetBoolean();
        var fileFilter = arguments.TryGetProperty("file_filter", out var ff) ? ff.GetString() : null;

        if (string.IsNullOrWhiteSpace(pattern))
            return JsonSerializer.Serialize(new { error = "Pattern cannot be empty" });

        Regex? regex = null;
        if (isRegex)
        {
            try { regex = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(5)); }
            catch (Exception ex) { return JsonSerializer.Serialize(new { error = $"Invalid regex: {ex.Message}" }); }
        }

        var files = Scanner.Core.FileHelper.GetSourceCodeFiles(_baseDirectory);

        if (!string.IsNullOrEmpty(fileFilter))
            files = files.Where(f => f.EndsWith(fileFilter, StringComparison.OrdinalIgnoreCase)).ToList();

        var results = new List<object>();
        int searchedFiles = 0;

        foreach (var file in files)
        {
            if (ct.IsCancellationRequested || results.Count >= _maxResults) break;

            searchedFiles++;
            string[] lines;
            try { lines = await File.ReadAllLinesAsync(file, ct); }
            catch { continue; }

            var relativePath = Path.GetRelativePath(_baseDirectory, file);

            for (int i = 0; i < lines.Length && results.Count < _maxResults; i++)
            {
                bool match = isRegex
                    ? regex!.IsMatch(lines[i])
                    : lines[i].Contains(pattern, StringComparison.OrdinalIgnoreCase);

                if (match)
                {
                    results.Add(new
                    {
                        file = relativePath,
                        line = i + 1,
                        content = lines[i].TrimEnd()
                    });
                }
            }
        }

        return JsonSerializer.Serialize(new
        {
            pattern,
            searched_files = searchedFiles,
            match_count = results.Count,
            truncated = results.Count >= _maxResults,
            matches = results
        });
    }
}
