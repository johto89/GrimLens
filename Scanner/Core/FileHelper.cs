using OpenCodeReview.Scanner.Models;

namespace OpenCodeReview.Scanner.Core;

/// <summary>
/// Source file discovery with exclusion lists for known libraries, build artifacts, etc.
/// Ported from RedTeamAgents.Runtime.SourceScan.FileHelper.
/// </summary>
public static class FileHelper
{
    private static readonly HashSet<string> ExcludedExactFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "jquery.js", "jquery.min.js",
        "bootstrap.js", "bootstrap.min.js", "bootstrap.bundle.js", "bootstrap.bundle.min.js",
        "angular.js", "angular.min.js",
        "react.js", "react.min.js", "react-dom.js", "react-dom.min.js",
        "vue.js", "vue.min.js", "vue.runtime.js", "vue.runtime.min.js",
        "lodash.js", "lodash.min.js", "underscore.js", "underscore.min.js",
        "moment.js", "moment.min.js", "moment-timezone.js", "moment-timezone.min.js",
        "popper.js", "popper.min.js",
        "chart.js", "chart.min.js", "d3.js", "d3.min.js",
        "three.js", "three.min.js", "axios.js", "axios.min.js",
        "bootstrap.css", "bootstrap.min.css",
    };

    private static readonly string[] ExcludedFilePrefixes =
    {
        "jquery-", "jquery.", "angular-", "react-", "vue-",
        "bootstrap-", "lodash-", "moment-", "d3-", "three-", "chart-"
    };

    private static readonly HashSet<string> ExcludedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", "bower_components", "packages",
        "vendor", "vendors", "third-party", "third_party", "thirdparty",
        "bin", "obj", "build", "dist", "out", "target",
        "bundles", "cmake-build-debug", "cmake-build-release",
        ".git", ".svn", ".hg",
        ".vs", ".vscode", ".idea", ".fleet",
        "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
        ".gradle", ".m2", ".ivy2",
        ".dart_tool", ".pub-cache", "Pods", ".symlinks",
        "tmp", "temp", ".tmp", ".cache",
        "coverage", ".nyc_output", "htmlcov",
        "_site", ".docusaurus", "site"
    };

    public static List<string> GetSourceCodeFiles(string directoryPath, bool includeMinified = false)
        => GetSourceCodeFiles(directoryPath, includeMinified, 0, out _);

    public static List<string> GetSourceCodeFiles(
        string directoryPath, bool includeMinified, int maxFiles, out bool limitReached)
    {
        limitReached = false;
        var files = new List<string>();
        try
        {
            if (File.Exists(directoryPath))
            {
                if (IsSupportedFile(directoryPath)) files.Add(directoryPath);
            }
            else if (Directory.Exists(directoryPath))
            {
                var root = Path.GetFullPath(directoryPath);
                var limit = maxFiles > 0 ? maxFiles + 1 : int.MaxValue;
                var discovered = Directory
                    .EnumerateFiles(root, "*", SearchOption.AllDirectories)
                    .Where(IsSupportedFile)
                    .Where(f => !IsIgnoredPath(Path.GetRelativePath(root, f), includeMinified))
                    .Take(limit)
                    .ToList();

                if (maxFiles > 0 && discovered.Count > maxFiles)
                {
                    discovered.RemoveRange(maxFiles, discovered.Count - maxFiles);
                    limitReached = true;
                }
                files.AddRange(discovered);
            }
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"Error scanning directory {directoryPath}: {ex.Message}");
        }
        return files;
    }

    public static bool IsSupportedFile(string filePath) =>
        LanguageHelper.GetLanguageFromExtension(Path.GetExtension(filePath)) is not "unknown";

    private static bool IsIgnoredPath(string relativePath, bool includeMinified)
    {
        var normalized = relativePath.Replace('\\', '/');
        var parts = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var fileName = parts.Length > 0 ? parts[^1] : normalized;
        var lower = fileName.ToLowerInvariant();

        // Excluded directories
        foreach (var dir in ExcludedDirectories)
            if (parts.Any(p => p.Equals(dir, StringComparison.OrdinalIgnoreCase)))
                return true;

        // Minified / bundle patterns
        if (!includeMinified &&
            (lower.Contains(".min.") || lower.EndsWith(".map") ||
             lower.Contains(".bundle.") || lower.Contains(".chunk.") ||
             lower.StartsWith("vendors~") || lower.StartsWith("runtime~")))
            return true;

        // Exact filename match
        if (ExcludedExactFileNames.Contains(fileName)) return true;

        // Versioned library prefixes
        foreach (var prefix in ExcludedFilePrefixes)
        {
            if (lower.StartsWith(prefix))
            {
                var after = lower[prefix.Length..];
                if (after.Length > 0 && (char.IsDigit(after[0]) || after.StartsWith("min.") || after.StartsWith("latest")))
                    return true;
            }
        }

        return false;
    }

    public static long GetFileSize(string filePath)
    {
        try { return new FileInfo(filePath).Length; } catch { return 0; }
    }

    public static bool IsTextFile(string filePath)
    {
        try
        {
            using var reader = new StreamReader(filePath);
            var buf = new char[1024];
            var n = reader.Read(buf, 0, buf.Length);
            for (int i = 0; i < n; i++)
                if (char.IsControl(buf[i]) && buf[i] is not ('\r' or '\n' or '\t'))
                    return false;
            return true;
        }
        catch { return false; }
    }
}
