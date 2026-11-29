using System.Reflection;

namespace OpenCodeReview.Config.Rules;

/// <summary>
/// Resolves review rules for a file based on its extension.
/// Rule resolution order: custom > project > global > system (embedded defaults).
/// Ported from open-code-review internal/config/rules/system_rules.go.
/// </summary>
public sealed class RuleResolver
{
    private static readonly string GlobalRuleDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".grimlens", "rules");

    private readonly string? _projectRuleDir;
    private readonly Dictionary<string, string> _embeddedRules;

    /// <summary>
    /// Map from file extension to rule document name (without .md).
    /// </summary>
    private static readonly Dictionary<string, string> ExtensionToLanguage = new(StringComparer.OrdinalIgnoreCase)
    {
        [".cs"] = "csharp", [".csx"] = "csharp",
        [".java"] = "java", [".kt"] = "kotlin", [".kts"] = "kotlin",
        [".js"] = "ts_js_tsx_jsx", [".jsx"] = "ts_js_tsx_jsx",
        [".ts"] = "ts_js_tsx_jsx", [".tsx"] = "ts_js_tsx_jsx",
        [".mjs"] = "ts_js_tsx_jsx", [".cjs"] = "ts_js_tsx_jsx",
        [".py"] = "python", [".pyi"] = "python",
        [".go"] = "go",
        [".rs"] = "rust",
        [".rb"] = "ruby", [".erb"] = "ruby",
        [".php"] = "php",
        [".swift"] = "swift",
        [".scala"] = "scala",
        [".cpp"] = "cpp", [".hpp"] = "cpp", [".cc"] = "cpp", [".cxx"] = "cpp",
        [".c"] = "c", [".h"] = "c",
        [".sh"] = "shell", [".bash"] = "shell", [".zsh"] = "shell",
        [".sql"] = "sql",
        [".dart"] = "dart",
        [".r"] = "r", [".R"] = "r",
        [".lua"] = "lua",
        [".ex"] = "elixir", [".exs"] = "elixir",
        [".hs"] = "haskell",
        [".fs"] = "fsharp", [".fsi"] = "fsharp", [".fsx"] = "fsharp",
        [".sol"] = "solidity",
        [".tf"] = "terraform", [".hcl"] = "terraform",
        [".html"] = "html", [".htm"] = "html",
        [".css"] = "css", [".scss"] = "css", [".sass"] = "css",
        [".yaml"] = "yaml", [".yml"] = "yaml",
        [".json"] = "json",
        [".xml"] = "xml",
        [".proto"] = "protobuf",
        [".graphql"] = "graphql", [".gql"] = "graphql",
        [".dockerfile"] = "dockerfile",
        [".ps1"] = "powershell", [".psm1"] = "powershell",
        [".pl"] = "perl", [".pm"] = "perl",
        [".m"] = "objectivec", [".mm"] = "objectivec",
        [".zig"] = "zig",
        [".nim"] = "nim",
        [".jl"] = "julia",
        [".clj"] = "clojure", [".cljs"] = "clojure",
        [".ml"] = "ocaml", [".mli"] = "ocaml",
        [".v"] = "v",
        [".move"] = "move",
        [".toml"] = "toml",
        [".ini"] = "ini",
        [".md"] = "markdown", [".rst"] = "markdown",
    };

    public RuleResolver(string? projectDir = null)
    {
        _projectRuleDir = projectDir != null
            ? Path.Combine(projectDir, ".grimlens", "rules")
            : null;
        _embeddedRules = LoadEmbeddedRules();
    }

    /// <summary>
    /// Resolves the review rule content for a given file path.
    /// Returns the rule text, or null if no rule applies.
    /// </summary>
    public string? ResolveRule(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        if (!ExtensionToLanguage.TryGetValue(ext, out var language))
            return null;

        // Layer 1: Project-level custom rule
        if (_projectRuleDir != null)
        {
            var projectRule = TryLoadFile(Path.Combine(_projectRuleDir, $"{language}.md"));
            if (projectRule != null) return projectRule;
        }

        // Layer 2: Global user-level rule
        var globalRule = TryLoadFile(Path.Combine(GlobalRuleDir, $"{language}.md"));
        if (globalRule != null) return globalRule;

        // Layer 3: Embedded system default
        if (_embeddedRules.TryGetValue(language, out var embedded))
            return embedded;

        return null;
    }

    /// <summary>
    /// Gets the language identifier for a file extension.
    /// </summary>
    public static string? GetLanguage(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        return ExtensionToLanguage.GetValueOrDefault(ext);
    }

    private static string? TryLoadFile(string path)
    {
        try
        {
            if (File.Exists(path))
                return File.ReadAllText(path);
        }
        catch { /* Ignore read failures */ }
        return null;
    }

    private static Dictionary<string, string> LoadEmbeddedRules()
    {
        var rules = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var assembly = Assembly.GetExecutingAssembly();
        var prefix = "OpenCodeReview.Config.Rules.RuleDocs.";

        foreach (var resourceName in assembly.GetManifestResourceNames())
        {
            if (!resourceName.StartsWith(prefix) || !resourceName.EndsWith(".md"))
                continue;

            var language = resourceName[prefix.Length..^3]; // Remove prefix and .md
            using var stream = assembly.GetManifestResourceStream(resourceName);
            if (stream == null) continue;

            using var reader = new StreamReader(stream);
            rules[language] = reader.ReadToEnd();
        }

        return rules;
    }
}
