namespace OpenCodeReview.Config;

/// <summary>
/// Default exclude patterns for file paths that should not be reviewed.
/// Ported from open-code-review default_exclude_patterns.json.
/// </summary>
public static class ExcludePatterns
{
    private static readonly string[] Patterns =
    [
        // Test files
        "**/*_test.go",
        "**/*_test.py",
        "**/test_*.py",
        "**/*.test.ts",
        "**/*.test.tsx",
        "**/*.test.js",
        "**/*.test.jsx",
        "**/*.spec.ts",
        "**/*.spec.tsx",
        "**/*.spec.js",
        "**/*.spec.jsx",
        "**/tests/**",
        "**/test/**",
        "**/__tests__/**",
        "**/src/test/**",

        // Generated / vendored
        "**/vendor/**",
        "**/node_modules/**",
        "**/dist/**",
        "**/build/**",
        "**/out/**",
        "**/target/**",
        "**/.next/**",
        "**/.nuxt/**",

        // Lock files
        "**/package-lock.json",
        "**/yarn.lock",
        "**/pnpm-lock.yaml",
        "**/Cargo.lock",
        "**/go.sum",
        "**/composer.lock",
        "**/Gemfile.lock",
        "**/poetry.lock",

        // IDE / config
        "**/.idea/**",
        "**/.vscode/**",
        "**/.vs/**",
        "**/.git/**",

        // Binary and media
        "**/*.min.js",
        "**/*.min.css",
        "**/*.map",
        "**/*.png",
        "**/*.jpg",
        "**/*.jpeg",
        "**/*.gif",
        "**/*.ico",
        "**/*.svg",
        "**/*.woff",
        "**/*.woff2",
        "**/*.ttf",
        "**/*.eot",
        "**/*.mp3",
        "**/*.mp4",
        "**/*.zip",
        "**/*.tar.gz",
        "**/*.jar",
        "**/*.dll",
        "**/*.exe",
        "**/*.so",
        "**/*.dylib",
        "**/*.pdf",
        "**/*.bin"
    ];

    /// <summary>
    /// Checks if a file path should be excluded from review.
    /// Uses simplified glob matching.
    /// </summary>
    public static bool ShouldExclude(string relativePath)
    {
        var normalizedPath = relativePath.Replace('\\', '/').ToLowerInvariant();

        foreach (var pattern in Patterns)
        {
            if (GlobMatch(normalizedPath, pattern.ToLowerInvariant()))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Simplified glob matching supporting * (single segment) and ** (multi-segment).
    /// </summary>
    private static bool GlobMatch(string path, string pattern)
    {
        // Handle ** patterns (match across directories)
        if (pattern.StartsWith("**/"))
        {
            var suffix = pattern[3..];

            // Check direct match
            if (GlobMatchSimple(path, suffix)) return true;

            // Check after each directory separator
            var idx = 0;
            while ((idx = path.IndexOf('/', idx)) >= 0)
            {
                idx++;
                if (GlobMatchSimple(path[idx..], suffix)) return true;
            }
            return false;
        }

        return GlobMatchSimple(path, pattern);
    }

    private static bool GlobMatchSimple(string text, string pattern)
    {
        // Handle patterns ending with /**
        if (pattern.EndsWith("/**"))
        {
            var prefix = pattern[..^3];
            return text.StartsWith(prefix + "/", StringComparison.Ordinal) ||
                   text == prefix;
        }

        // Handle * wildcard within a single segment
        if (pattern.Contains('*'))
        {
            var parts = pattern.Split('*');
            if (parts.Length == 2)
            {
                return text.StartsWith(parts[0], StringComparison.Ordinal) &&
                       text.EndsWith(parts[1], StringComparison.Ordinal) &&
                       text.Length >= parts[0].Length + parts[1].Length;
            }
        }

        return text == pattern;
    }
}
