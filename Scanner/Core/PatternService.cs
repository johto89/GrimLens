using System.Text.Json;
using OpenCodeReview.Scanner.Models;

namespace OpenCodeReview.Scanner.Core;

/// <summary>
/// Loads the embedded vulnerability pattern database (patterns.json)
/// and maps languages to the patterns that apply to them.
/// No SQLite dependency — embedded JSON only.
/// Ported from RedTeamAgents.Runtime.SourceScan.PatternService.
/// </summary>
public sealed class PatternService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly SemaphoreSlim _gate = new(1, 1);
    private List<VulnerabilityPattern> _patterns = new();

    /// <summary>
    /// Thread-safe lazy load. First caller reads embedded JSON; subsequent callers return immediately.
    /// </summary>
    public async Task LoadPatternsAsync()
    {
        if (Volatile.Read(ref _patterns).Count > 0)
            return;

        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_patterns.Count > 0)
                return;

            _patterns = ReadEmbeddedPatterns();
        }
        finally
        {
            _gate.Release();
        }
    }

    internal static string ReadEmbeddedPatternJson()
    {
        var assembly = typeof(PatternService).Assembly;
        var resourceName = assembly.GetManifestResourceNames()
            .FirstOrDefault(name => name.EndsWith("patterns.json", StringComparison.OrdinalIgnoreCase))
            ?? throw new FileNotFoundException(
                "Embedded vulnerability pattern database (patterns.json) was not found.");

        using var stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw new FileNotFoundException($"Embedded resource not readable: {resourceName}");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    internal static List<VulnerabilityPattern> ReadEmbeddedPatterns() =>
        JsonSerializer.Deserialize<List<VulnerabilityPattern>>(ReadEmbeddedPatternJson(), JsonOptions)
        ?? new List<VulnerabilityPattern>();

    public List<VulnerabilityPattern> GetPatternsForLanguage(string language)
    {
        var result = new List<VulnerabilityPattern>();
        if (string.IsNullOrWhiteSpace(language))
            return result;

        var languageVariants = LanguageHelper.GetLanguageVariants(language);
        foreach (var pattern in _patterns)
        {
            if (pattern.SupportedLanguages is null || pattern.SupportedLanguages.Count == 0)
            {
                result.Add(pattern);
                continue;
            }

            if (pattern.SupportedLanguages.Any(supported =>
                    languageVariants.Contains(supported.ToLowerInvariant())))
            {
                result.Add(pattern);
            }
        }

        return result;
    }

    /// <summary>
    /// Patterns confirmed for a concrete file extension.
    /// Maps extension → language → pattern filter.
    /// </summary>
    public List<VulnerabilityPattern> GetPatternsForExtension(string extension) =>
        GetPatternsForLanguage(LanguageHelper.GetLanguageFromExtension(extension));

    public bool SupportsExtension(string extension) =>
        LanguageHelper.GetLanguageFromExtension(extension) is not "unknown";

    public string GetLanguageDisplayName(string language)
        => string.IsNullOrWhiteSpace(language)
            ? "Unknown"
            : LanguageHelper.GetDisplayName(language);

    public List<VulnerabilityPattern> GetAllPatterns() => new(_patterns);
}
