using System.Diagnostics;
using OpenCodeReview.Config;
using OpenCodeReview.Models;

namespace OpenCodeReview.Scanner;

/// <summary>
/// Enumerates files for code review. Supports git repositories and plain directories.
/// Ported from open-code-review internal/scan/provider.go.
/// </summary>
public static class FileEnumerator
{
    private const int MaxFileSizeDefault = 2_097_152; // 2 MiB
    private const int BinaryCheckBytes = 8192;

    /// <summary>
    /// Enumerates all reviewable files under the target path.
    /// </summary>
    public static async Task<List<ScanItem>> EnumerateAsync(
        string targetPath,
        int maxFileSize = MaxFileSizeDefault,
        CancellationToken ct = default)
    {
        var items = new List<ScanItem>();

        if (File.Exists(targetPath))
        {
            // Single file
            var item = await TryReadFileAsync(targetPath, Path.GetFileName(targetPath), maxFileSize, ct);
            if (item != null) items.Add(item);
            return items;
        }

        if (!Directory.Exists(targetPath))
        {
            throw new DirectoryNotFoundException($"Target path not found: {targetPath}");
        }

        // Try git ls-files first
        var files = await TryGitListFilesAsync(targetPath, ct);
        files ??= WalkDirectory(targetPath);

        foreach (var relativePath in files)
        {
            ct.ThrowIfCancellationRequested();
            var fullPath = Path.Combine(targetPath, relativePath);
            var item = await TryReadFileAsync(fullPath, relativePath, maxFileSize, ct);
            if (item != null) items.Add(item);
        }

        return items;
    }

    private static async Task<List<string>?> TryGitListFilesAsync(string dir, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "git",
                Arguments = "ls-files --cached --others --exclude-standard",
                WorkingDirectory = dir,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(psi);
            if (process == null) return null;

            var output = await process.StandardOutput.ReadToEndAsync(ct);
            await process.WaitForExitAsync(ct);

            if (process.ExitCode != 0) return null;

            return output
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim())
                .Where(l => l.Length > 0)
                .ToList();
        }
        catch
        {
            return null; // git not available, fall back to directory walk
        }
    }

    private static List<string> WalkDirectory(string rootDir)
    {
        var files = new List<string>();
        foreach (var fullPath in Directory.EnumerateFiles(rootDir, "*", SearchOption.AllDirectories))
        {
            var relativePath = Path.GetRelativePath(rootDir, fullPath);

            // Skip hidden directories and common non-reviewable paths
            if (ShouldSkipPath(relativePath)) continue;

            files.Add(relativePath);
        }
        return files;
    }

    private static async Task<ScanItem?> TryReadFileAsync(
        string fullPath, string relativePath, int maxFileSize, CancellationToken ct)
    {
        try
        {
            var fileInfo = new FileInfo(fullPath);
            if (fileInfo.Length > maxFileSize) return null;
            if (fileInfo.Length == 0) return null;

            // Check extension
            var ext = Path.GetExtension(relativePath);
            if (!AllowedExtensions.IsAllowed(ext)) return null;

            // Check exclude patterns
            if (ExcludePatterns.ShouldExclude(relativePath)) return null;

            // Read content and check for binary
            var content = await File.ReadAllTextAsync(fullPath, ct);
            var isBinary = IsBinaryContent(content);

            if (isBinary) return null;

            var lineCount = content.Split('\n').Length;

            return new ScanItem
            {
                Path = relativePath.Replace('\\', '/'), // Normalize to forward slashes
                Content = content,
                IsBinary = false,
                LineCount = lineCount
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // Skip files we can't read
        }
    }

    private static bool IsBinaryContent(string content)
    {
        // NUL-byte heuristic: check first N characters
        var checkLen = Math.Min(content.Length, BinaryCheckBytes);
        for (int i = 0; i < checkLen; i++)
        {
            if (content[i] == '\0') return true;
        }
        return false;
    }

    private static bool ShouldSkipPath(string relativePath)
    {
        var parts = relativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        foreach (var part in parts)
        {
            if (part.StartsWith('.') && part != ".")
                return true; // Hidden directory/file
            if (part is "node_modules" or "vendor" or "bin" or "obj" or "dist" or "build"
                or "__pycache__" or ".git" or ".svn" or ".hg" or "packages" or "target")
                return true;
        }
        return false;
    }
}
