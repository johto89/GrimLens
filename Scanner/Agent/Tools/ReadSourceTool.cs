using System.Text;
using System.Text.Json;

namespace OpenCodeReview.Scanner.Agent.Tools;

/// <summary>
/// Tool: read_source — Read source code from a file with line numbers.
/// Agent calls this to inspect actual code around a finding.
/// </summary>
public sealed class ReadSourceTool : IAgentTool
{
    private readonly string _baseDirectory;

    public ReadSourceTool(string baseDirectory)
    {
        _baseDirectory = baseDirectory;
    }

    public string Name => "read_source";
    public string Description => "Read source code lines from a file. Returns numbered lines. Use to inspect code around a vulnerability finding.";

    public JsonElement ParameterSchema { get; } = JsonDocument.Parse("""
        {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Relative or absolute path to the source file"
                },
                "start_line": {
                    "type": "integer",
                    "description": "First line to read (1-based, default: 1)"
                },
                "end_line": {
                    "type": "integer",
                    "description": "Last line to read (inclusive, default: start_line + 50)"
                }
            },
            "required": ["file_path"]
        }
        """).RootElement;

    public async Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct = default)
    {
        var filePath = arguments.GetProperty("file_path").GetString() ?? "";
        var startLine = arguments.TryGetProperty("start_line", out var s) ? s.GetInt32() : 1;
        var endLine = arguments.TryGetProperty("end_line", out var e) ? e.GetInt32() : startLine + 50;

        // Resolve path
        var fullPath = Path.IsPathRooted(filePath)
            ? filePath
            : Path.Combine(_baseDirectory, filePath);

        // Security: prevent path traversal outside base directory
        var resolvedPath = Path.GetFullPath(fullPath);
        var resolvedBase = Path.GetFullPath(_baseDirectory);
        if (!resolvedPath.StartsWith(resolvedBase, StringComparison.OrdinalIgnoreCase))
            return JsonSerializer.Serialize(new { error = "Access denied: path outside project directory" });

        if (!File.Exists(resolvedPath))
            return JsonSerializer.Serialize(new { error = $"File not found: {filePath}" });

        var lines = await File.ReadAllLinesAsync(resolvedPath, ct);

        startLine = Math.Max(1, startLine);
        endLine = Math.Min(lines.Length, endLine);

        var sb = new StringBuilder();
        for (int i = startLine - 1; i < endLine; i++)
        {
            sb.AppendLine($"{i + 1,5}: {lines[i]}");
        }

        return JsonSerializer.Serialize(new
        {
            file = filePath,
            total_lines = lines.Length,
            range = $"{startLine}-{endLine}",
            content = sb.ToString()
        });
    }
}
