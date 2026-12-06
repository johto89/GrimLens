namespace OpenCodeReview.Scanner.Core;

/// <summary>
/// Single source of truth for file extension → language mapping.
/// All other language-related lookups derive from ExtensionToLanguage.
/// Ported from RedTeamAgents.Runtime.SourceScan.LanguageHelper.
/// </summary>
public static class LanguageHelper
{
    private static readonly Dictionary<string, string> ExtensionToLanguage = new()
    {
        // C/C++
        [".c"] = "c", [".h"] = "c",
        [".cpp"] = "cpp", [".cc"] = "cpp", [".cxx"] = "cpp", [".c++"] = "cpp",
        [".hpp"] = "cpp", [".hh"] = "cpp", [".hxx"] = "cpp", [".h++"] = "cpp",

        // C#/.NET
        [".cs"] = "csharp", [".cshtml"] = "csharp", [".razor"] = "csharp", [".csx"] = "csharp",
        [".vb"] = "vb", [".vbs"] = "vb", [".fs"] = "fsharp", [".fsi"] = "fsharp", [".fsx"] = "fsharp",

        // Java/JVM
        [".java"] = "java", [".kt"] = "kotlin", [".kts"] = "kotlin",
        [".scala"] = "scala", [".sc"] = "scala", [".groovy"] = "groovy",
        [".gvy"] = "groovy", [".gradle"] = "groovy",

        // JavaScript/TypeScript
        [".js"] = "javascript", [".jsx"] = "javascript", [".mjs"] = "javascript",
        [".cjs"] = "javascript", [".vue"] = "javascript", [".svelte"] = "javascript",
        [".ts"] = "typescript", [".tsx"] = "typescript", [".mts"] = "typescript", [".cts"] = "typescript",

        // Web
        [".php"] = "php", [".phtml"] = "php",
        [".php3"] = "php", [".php4"] = "php", [".php5"] = "php", [".phps"] = "php",
        [".html"] = "html", [".htm"] = "html", [".xhtml"] = "html",
        [".css"] = "css", [".scss"] = "css", [".sass"] = "css", [".less"] = "css", [".styl"] = "css",
        [".jsp"] = "java", [".asp"] = "asp", [".aspx"] = "asp",

        // Python
        [".py"] = "python", [".pyw"] = "python", [".pyx"] = "python", [".pyi"] = "python",

        // Ruby
        [".rb"] = "ruby", [".rake"] = "ruby", [".gemspec"] = "ruby", [".erb"] = "ruby",

        // Mobile
        [".swift"] = "swift", [".m"] = "objectivec", [".mm"] = "objectivec", [".dart"] = "dart",

        // Systems
        [".go"] = "go", [".rs"] = "rust",

        // Scripting
        [".pl"] = "perl", [".pm"] = "perl", [".t"] = "perl", [".pod"] = "perl",
        [".ps1"] = "powershell", [".psm1"] = "powershell", [".psd1"] = "powershell",
        [".sh"] = "shell", [".bash"] = "shell", [".zsh"] = "shell", [".fish"] = "shell",
        [".lua"] = "lua", [".r"] = "r", [".R"] = "r", [".jl"] = "julia",

        // Functional
        [".ml"] = "ocaml", [".mli"] = "ocaml",
        [".clj"] = "clojure", [".cljs"] = "clojure", [".cljc"] = "clojure",
        [".erl"] = "erlang", [".hrl"] = "erlang",
        [".ex"] = "elixir", [".exs"] = "elixir",
        [".hs"] = "haskell", [".lhs"] = "haskell",
        [".elm"] = "elm",

        // Database
        [".sql"] = "sql", [".plsql"] = "sql", [".psql"] = "sql",

        // Configuration
        [".yaml"] = "yaml", [".yml"] = "yaml",
        [".json"] = "json", [".xml"] = "xml", [".toml"] = "toml", [".ini"] = "ini",
        [".cfg"] = "config", [".conf"] = "config", [".config"] = "config", [".env"] = "config",
        [".properties"] = "properties",

        // Infrastructure / schemas
        [".tf"] = "terraform", [".hcl"] = "terraform",
        [".dockerfile"] = "docker", [".proto"] = "proto",
        [".graphql"] = "graphql", [".gql"] = "graphql",
        [".wat"] = "wasm", [".wast"] = "wasm",

        // Other
        [".d"] = "d", [".nim"] = "nim", [".cr"] = "crystal", [".v"] = "vlang",
        [".zig"] = "zig", [".sol"] = "solidity", [".move"] = "move",

        [".txt"] = "unknown"
    };

    // ── Lazy-derived lookups ──────────────────────────────────────────

    private static Dictionary<string, string>? _displayNames;
    private static Dictionary<string, HashSet<string>>? _aliases;
    private static Dictionary<string, string>? _langToExt;

    private static Dictionary<string, string> DisplayNames => _displayNames ??= BuildDisplayNames();
    private static Dictionary<string, HashSet<string>> Aliases => _aliases ??= BuildAliases();
    private static Dictionary<string, string> LangToExt => _langToExt ??= BuildLangToExt();

    // ── Public API ───────────────────────────────────────────────────

    public static string GetLanguageFromExtension(string extension)
    {
        var norm = NormalizeExt(extension);
        return ExtensionToLanguage.TryGetValue(norm, out var lang) ? lang : "unknown";
    }

    public static bool IsSupportedExtension(string extension)
    {
        if (string.IsNullOrWhiteSpace(extension)) return false;
        var norm = NormalizeExt(extension);
        return ExtensionToLanguage.ContainsKey(norm) && ExtensionToLanguage[norm] != "unknown";
    }

    public static bool IsSupportedLanguage(string language) =>
        NormalizeLanguage(language) is not "unknown";

    public static string NormalizeLanguage(string language)
    {
        if (string.IsNullOrWhiteSpace(language)) return "unknown";
        var low = language.ToLowerInvariant().Trim();
        if (ExtensionToLanguage.ContainsValue(low)) return low;
        foreach (var kvp in Aliases)
            if (kvp.Value.Contains(low)) return kvp.Key;
        return low switch
        {
            _ when low.Contains("c++") || low.Contains("cpp") => "cpp",
            _ when low.Contains("c#") || low.Contains("csharp") => "csharp",
            _ when low.Contains("java") && !low.Contains("javascript") => "java",
            _ when low.Contains("javascript") || low.Contains("ecmascript") => "javascript",
            _ when low.Contains("python") => "python",
            _ when low.Contains("php") => "php",
            _ when low.Contains("ruby") => "ruby",
            _ when low.Contains("swift") => "swift",
            _ when low.Contains("kotlin") => "kotlin",
            _ when low.Contains("rust") => "rust",
            _ when low.Contains("go") && low.Length <= 6 => "go",
            _ => "unknown"
        };
    }

    public static string GetDisplayName(string language)
    {
        var norm = NormalizeLanguage(language);
        return DisplayNames.TryGetValue(norm, out var name) ? name : char.ToUpper(norm[0]) + norm[1..];
    }

    public static HashSet<string> GetLanguageVariants(string language)
    {
        var norm = NormalizeLanguage(language);
        return Aliases.TryGetValue(norm, out var set)
            ? new HashSet<string>(set, StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase) { norm };
    }

    public static IReadOnlyList<string> GetExtensionsForLanguage(string language)
    {
        var norm = NormalizeLanguage(language);
        return ExtensionToLanguage.Where(x => x.Value == norm).Select(x => x.Key).ToList();
    }

    public static IReadOnlyList<string> GetSupportedExtensions() => ExtensionToLanguage.Keys.ToList();

    public static string DetectLanguage(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        if (!string.IsNullOrWhiteSpace(ext))
        {
            var lang = GetLanguageFromExtension(ext);
            if (lang != "unknown") return lang;
        }
        return Path.GetFileName(filePath).ToLower() switch
        {
            "dockerfile" => "docker",
            "makefile" => "makefile",
            "rakefile" or "gemfile" or "podfile" or "vagrantfile" => "ruby",
            _ => "unknown"
        };
    }

    public static bool IsConfigFile(string filePath) =>
        Path.GetExtension(filePath).ToLowerInvariant() is ".yaml" or ".yml" or ".json" or ".xml"
            or ".toml" or ".ini" or ".conf" or ".config" or ".env" or ".properties";

    public static bool IsWebFile(string filePath) =>
        Path.GetExtension(filePath).ToLowerInvariant() is ".html" or ".htm" or ".xhtml"
            or ".php" or ".jsp" or ".asp" or ".aspx" or ".vue" or ".svelte"
            or ".css" or ".scss" or ".sass" or ".less";

    // ── Internals ────────────────────────────────────────────────────

    private static string NormalizeExt(string ext)
    {
        if (string.IsNullOrWhiteSpace(ext)) return ".txt";
        var low = ext.ToLowerInvariant().Trim();
        return low.StartsWith('.') ? low : "." + low;
    }

    private static Dictionary<string, string> BuildDisplayNames()
    {
        var map = new Dictionary<string, string>();
        foreach (var lang in ExtensionToLanguage.Values.Distinct())
        {
            map[lang] = lang switch
            {
                "csharp" => "C#", "cpp" => "C++", "fsharp" => "F#", "css" => "CSS",
                "objectivec" => "Objective-C", "javascript" => "JavaScript",
                "typescript" => "TypeScript", "powershell" => "PowerShell",
                "vlang" => "V", "ocaml" => "OCaml", "unknown" => "Unknown",
                _ => char.ToUpper(lang[0]) + lang[1..]
            };
        }
        return map;
    }

    private static Dictionary<string, HashSet<string>> BuildAliases()
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in ExtensionToLanguage)
        {
            var ext = kvp.Key.TrimStart('.');
            if (!map.ContainsKey(kvp.Value))
                map[kvp.Value] = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { kvp.Value };
            map[kvp.Value].Add(ext);
        }
        void Add(string lang, params string[] aliases)
        { if (map.TryGetValue(lang, out var s)) foreach (var a in aliases) s.Add(a); }

        Add("csharp", "c#", "cs", "dotnet");
        Add("cpp", "c++", "cxx");
        Add("fsharp", "f#");
        Add("javascript", "js", "node", "ecmascript");
        Add("typescript", "ts");
        Add("python", "py");
        Add("ruby", "rb");
        Add("rust", "rs");
        Add("objectivec", "objc", "objective-c");
        Add("vb", "visualbasic", "vbnet");
        Add("shell", "bash");
        Add("yaml", "yml");
        Add("go", "golang");
        Add("kotlin", "kt");
        Add("vlang", "v");
        Add("solidity", "sol");
        return map;
    }

    private static Dictionary<string, string> BuildLangToExt()
    {
        var map = new Dictionary<string, string>();
        foreach (var kvp in ExtensionToLanguage)
            if (!map.ContainsKey(kvp.Value)) map[kvp.Value] = kvp.Key;
        return map;
    }
}
