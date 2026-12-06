namespace OpenCodeReview.Config;

/// <summary>
/// Determines which file types are eligible for code review based on extension.
/// Ported from open-code-review internal/config/allowlist/allowed_ext.go.
/// </summary>
public static class AllowedExtensions
{
    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        // C/C++
        ".c", ".h", ".cpp", ".hpp", ".cc", ".hh", ".cxx", ".hxx",
        // C#
        ".cs", ".csx", ".cshtml", ".razor",
        // Java / Kotlin
        ".java", ".kt", ".kts",
        // JavaScript / TypeScript
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte",
        // Python
        ".py", ".pyi", ".pyw", ".pyx",
        // Go
        ".go",
        // Rust
        ".rs",
        // Ruby
        ".rb", ".erb",
        // PHP
        ".php", ".phtml", ".php3", ".php4", ".php5", ".phps",
        // Swift / Objective-C
        ".swift", ".m", ".mm",
        // Scala / Groovy
        ".scala", ".sc", ".groovy", ".gvy", ".gradle",
        // Shell
        ".sh", ".bash", ".zsh", ".fish",
        // PowerShell
        ".ps1", ".psm1", ".psd1",
        // Lua
        ".lua",
        // R / Julia
        ".r", ".R", ".jl",
        // Perl
        ".pl", ".pm", ".t", ".pod",
        // Dart
        ".dart",
        // Elixir / Erlang
        ".ex", ".exs", ".erl", ".hrl",
        // Haskell
        ".hs", ".lhs",
        // Clojure
        ".clj", ".cljs", ".cljc",
        // F#
        ".fs", ".fsi", ".fsx",
        // OCaml
        ".ml", ".mli",
        // Zig
        ".zig",
        // Nim
        ".nim",
        // V
        ".v",
        // Solidity
        ".sol",
        // Move
        ".move",
        // Crystal / D / Elm / VB
        ".cr", ".d", ".elm", ".vb", ".vbs",
        // Web
        ".html", ".htm", ".xhtml", ".css", ".scss", ".sass", ".less", ".styl",
        ".asp", ".aspx",
        // Config / Data
        ".json", ".yaml", ".yml", ".toml", ".xml", ".ini", ".cfg", ".conf", ".config", ".env", ".properties",
        // Markup
        ".md", ".rst", ".adoc",
        // SQL
        ".sql",
        // Terraform / IaC
        ".tf", ".hcl",
        // Dockerfile
        ".dockerfile",
        // Makefile (no extension, handled separately)
        // Proto
        ".proto",
        // GraphQL
        ".graphql", ".gql",
        // WASM text
        ".wat", ".wast"
    };

    /// <summary>
    /// Special file names (without extension) that are reviewable.
    /// </summary>
    private static readonly HashSet<string> SpecialFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Dockerfile", "Makefile", "CMakeLists.txt", "Gemfile",
        "Rakefile", "Vagrantfile", "Jenkinsfile", "Procfile"
    };

    /// <summary>
    /// Returns a snapshot of all supported extensions.
    /// </summary>
    public static IReadOnlySet<string> GetAll() => SupportedExtensions;

    /// <summary>
    /// Returns true if the given file extension is in the supported types list.
    /// </summary>
    public static bool IsAllowed(string extension)
    {
        if (string.IsNullOrEmpty(extension)) return false;
        return SupportedExtensions.Contains(extension);
    }

    /// <summary>
    /// Returns true if the given file name is a known reviewable file.
    /// </summary>
    public static bool IsAllowedFileName(string fileName)
    {
        return SpecialFileNames.Contains(fileName);
    }
}
