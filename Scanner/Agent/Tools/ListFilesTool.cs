using System.Text.Json;

namespace OpenCodeReview.Scanner.Agent.Tools;

/// <summary>
/// Tool: list_files — List source code files in the project, optionally filtered by extension or directory.
/// Agent calls this to understand project structure before diving into specific files.
/// </summary>
public sealed class ListFilesTool : IAgentTool
{
    private readonly string _baseDirectory;

    public ListFilesTool(string baseDirectory)
    {
        _baseDirectory = baseDirectory;
    }

    public string Name => "list_files";
    public string Description => "List source code files in the project directory tree. Use to understand project structure, find files related to a vulnerability, or locate configuration files.";

    public JsonElement ParameterSchema { get; } = JsonDocument.Parse("""
        {
            "type": "object",
            "properties": {
                "directory": {
                    "type": "string",
                    "description": "Subdirectory to list (relative to project root). Empty or omitted = entire project."
                },
                "extension": {
                    "type": "string",
                    "description": "Filter by file extension, e.g. '.cs', '.java', '.py'"
                },
                "max_depth": {
                    "type": "integer",
                    "description": "Maximum directory depth to traverse (default: 5)"
                }
            }
        }
        """).RootElement;

    public Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct = default)
    {
        var subDir = arguments.TryGetProperty("directory", out var d) ? d.GetString() : null;
        var extension = arguments.TryGetProperty("extension", out var e) ? e.GetString() : null;
        var maxDepth = arguments.TryGetProperty("max_depth", out var md) ? md.GetInt32() : 5;

        var searchRoot = _baseDirectory;
        if (!string.IsNullOrWhiteSpace(subDir))
        {
            var resolved = Path.GetFullPath(Path.Combine(_baseDirectory, subDir));
            if (!resolved.StartsWith(_baseDirectory, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(JsonSerializer.Serialize(new { error = "Path traversal blocked" }));
            searchRoot = resolved;
        }

        if (!Directory.Exists(searchRoot))
            return Task.FromResult(JsonSerializer.Serialize(new { error = $"Directory not found: {subDir}" }));

        var files = new List<object>();
        CollectFiles(searchRoot, _baseDirectory, extension, 0, maxDepth, files);

        return Task.FromResult(JsonSerializer.Serialize(new
        {
            root = string.IsNullOrWhiteSpace(subDir) ? "." : subDir,
            total_files = files.Count,
            files
        }));
    }

    private static void CollectFiles(string currentDir, string baseDir, string? extension,
        int currentDepth, int maxDepth, List<object> results)
    {
        if (currentDepth > maxDepth) return;

        // Skip common non-source directories
        var dirName = Path.GetFileName(currentDir);
        if (dirName is "bin" or "obj" or "node_modules" or ".git" or ".vs" or ".idea"
            or "packages" or "TestResults" or "__pycache__" or ".venv" or "venv")
            return;

        try
        {
            foreach (var file in Directory.GetFiles(currentDir))
            {
                if (extension != null && !file.EndsWith(extension, StringComparison.OrdinalIgnoreCase))
                    continue;

                var relativePath = Path.GetRelativePath(baseDir, file);
                var info = new FileInfo(file);
                results.Add(new
                {
                    path = relativePath,
                    size_bytes = info.Length
                });
            }

            foreach (var dir in Directory.GetDirectories(currentDir))
            {
                CollectFiles(dir, baseDir, extension, currentDepth + 1, maxDepth, results);
            }
        }
        catch (UnauthorizedAccessException) { }
        catch (IOException) { }
    }
}
