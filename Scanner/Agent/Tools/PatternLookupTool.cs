using System.Text.Json;

namespace OpenCodeReview.Scanner.Agent.Tools;

/// <summary>
/// Tool: pattern_lookup — Query the vulnerability pattern database (patterns.json).
/// Agent calls this to understand what a pattern detects, its severity, and remediation.
/// </summary>
public sealed class PatternLookupTool : IAgentTool
{
    private readonly Scanner.Core.PatternService _patternService;

    public PatternLookupTool(Scanner.Core.PatternService patternService)
    {
        _patternService = patternService;
    }

    public string Name => "pattern_lookup";
    public string Description => "Query the vulnerability pattern database. Search by pattern ID, keyword, severity, or language to understand detection rules, their risk rationale, and recommended fixes.";

    public JsonElement ParameterSchema { get; } = JsonDocument.Parse("""
        {
            "type": "object",
            "properties": {
                "pattern_id": {
                    "type": "string",
                    "description": "Exact pattern ID to look up (e.g. 'CS001')"
                },
                "keyword": {
                    "type": "string",
                    "description": "Search keyword in pattern name/description (e.g. 'sql injection', 'deserialize')"
                },
                "language": {
                    "type": "string",
                    "description": "Filter by language (e.g. 'csharp', 'java', 'python')"
                },
                "severity": {
                    "type": "string",
                    "description": "Filter by severity: Critical, High, Medium, Low, Info"
                }
            }
        }
        """).RootElement;

    public Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct = default)
    {
        var patternId = arguments.TryGetProperty("pattern_id", out var pid) ? pid.GetString() : null;
        var keyword = arguments.TryGetProperty("keyword", out var kw) ? kw.GetString() : null;
        var language = arguments.TryGetProperty("language", out var lang) ? lang.GetString() : null;
        var severity = arguments.TryGetProperty("severity", out var sev) ? sev.GetString() : null;

        var allPatterns = _patternService.GetAllPatterns();

        IEnumerable<Scanner.Models.VulnerabilityPattern> filtered = allPatterns;

        // Exact type/ID lookup
        if (!string.IsNullOrWhiteSpace(patternId))
        {
            filtered = filtered.Where(p =>
                p.Type.Equals(patternId, StringComparison.OrdinalIgnoreCase));
        }

        // Keyword search in type + description
        if (!string.IsNullOrWhiteSpace(keyword))
        {
            var kws = keyword.ToLowerInvariant();
            filtered = filtered.Where(p =>
                (p.Type?.Contains(kws, StringComparison.OrdinalIgnoreCase) == true) ||
                (p.Description?.Contains(kws, StringComparison.OrdinalIgnoreCase) == true));
        }

        // Language filter
        if (!string.IsNullOrWhiteSpace(language))
        {
            filtered = filtered.Where(p =>
                p.SupportedLanguages.Any(l => l.Equals(language, StringComparison.OrdinalIgnoreCase)));
        }

        // Severity filter
        if (!string.IsNullOrWhiteSpace(severity))
        {
            filtered = filtered.Where(p =>
                p.Severity?.Equals(severity, StringComparison.OrdinalIgnoreCase) == true);
        }

        var results = filtered.Take(20).Select(p => new
        {
            id = p.Type,
            name = p.Type,
            languages = p.SupportedLanguages,
            severity = p.Severity,
            description = p.Description
        }).ToList();

        return Task.FromResult(JsonSerializer.Serialize(new
        {
            total_matches = results.Count,
            patterns = results
        }));
    }
}
