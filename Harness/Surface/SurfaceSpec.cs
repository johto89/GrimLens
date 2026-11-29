namespace OpenCodeReview.Harness.Surface;

/// <summary>
/// Defines a tool surface that the harness brain can invoke.
/// Ported from RedTeamAgents SurfaceSpec — adapted for code review tools.
///
/// Each surface wraps a tool (semgrep, codeql, llm_review, graph_query, etc.)
/// and exposes it uniformly to the orchestrator.
/// </summary>
public sealed class SurfaceSpec
{
    /// <summary>Unique surface name (e.g., "semgrep", "codeql", "llm_review").</summary>
    public string Name { get; set; } = "";

    /// <summary>Human-readable description for the LLM to understand what this tool does.</summary>
    public string Description { get; set; } = "";

    /// <summary>Whether this surface requires an external binary (semgrep, codeql).</summary>
    public bool RequiresExternalBinary { get; set; }

    /// <summary>Path to the external binary, if applicable.</summary>
    public string? BinaryPath { get; set; }

    /// <summary>Whether this surface is currently available (binary found, configured).</summary>
    public bool IsAvailable { get; set; }

    /// <summary>Supported file extensions for this surface.</summary>
    public ISet<string> SupportedExtensions { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Maximum concurrent invocations.</summary>
    public int MaxConcurrency { get; set; } = 1;

    /// <summary>Timeout per invocation.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Cost weight (higher = more expensive, used for scheduling).</summary>
    public float CostWeight { get; set; } = 1.0f;
}

/// <summary>
/// Registry of all available tool surfaces.
/// The harness brain queries this to decide which tools to invoke.
/// </summary>
public sealed class SurfaceRegistry
{
    private readonly Dictionary<string, SurfaceSpec> _surfaces = new(StringComparer.OrdinalIgnoreCase);

    public void Register(SurfaceSpec surface)
    {
        _surfaces[surface.Name] = surface;
    }

    public SurfaceSpec? Get(string name)
    {
        return _surfaces.TryGetValue(name, out var s) ? s : null;
    }

    public IReadOnlyList<SurfaceSpec> GetAll() => _surfaces.Values.ToList();

    public IReadOnlyList<SurfaceSpec> GetAvailable() =>
        _surfaces.Values.Where(s => s.IsAvailable).ToList();

    /// <summary>Gets surfaces that support a given file extension.</summary>
    public IReadOnlyList<SurfaceSpec> GetForExtension(string extension) =>
        _surfaces.Values
            .Where(s => s.IsAvailable &&
                        (s.SupportedExtensions.Count == 0 || s.SupportedExtensions.Contains(extension)))
            .ToList();

    /// <summary>Generates a tool description for the LLM prompt context.</summary>
    public string GetToolDescriptionForLlm()
    {
        var available = GetAvailable();
        if (available.Count == 0) return "No external tools available.";

        var lines = new List<string> { "Available analysis tools:" };
        foreach (var s in available)
        {
            lines.Add($"- {s.Name}: {s.Description}");
        }
        return string.Join("\n", lines);
    }
}
