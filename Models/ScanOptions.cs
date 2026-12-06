namespace OpenCodeReview.Models;

/// <summary>
/// Options controlling a scan operation.
/// </summary>
public sealed class ScanOptions
{
    /// <summary>Path to the directory or file to scan.</summary>
    public required string TargetPath { get; init; }

    /// <summary>Optional language override for rule selection (e.g. "csharp", "python").
    /// When null, rules are resolved from file extensions.</summary>
    public string? Language { get; init; }

    /// <summary>Maximum file size in bytes to include in the scan. Default: 2 MiB.</summary>
    public int MaxFileSizeBytes { get; init; } = 2_097_152;

    /// <summary>Maximum number of files to review concurrently. Default: 4.</summary>
    public int MaxConcurrency { get; init; } = 4;

    /// <summary>Timeout for reviewing a single file. Default: 3 minutes.</summary>
    public TimeSpan TimeoutPerFile { get; init; } = TimeSpan.FromMinutes(3);

    /// <summary>Glob patterns for files to include. Empty means include all allowed types.</summary>
    public List<string> IncludePatterns { get; init; } = [];

    /// <summary>Glob patterns for files to exclude.</summary>
    public List<string> ExcludePatterns { get; init; } = [];

    /// <summary>Optional requirement/background text injected into the review prompt.</summary>
    public string? RequirementBackground { get; init; }

    /// <summary>Enable CodeQL deep analysis (requires codeql CLI installed). Default: false.</summary>
    public bool UseCodeql { get; init; } = false;

    /// <summary>Explicitly disable CodeQL even when the active skill prefers it (--no-codeql). Default: false.</summary>
    public bool NoCodeql { get; init; } = false;

    /// <summary>Enable Semgrep scan (requires semgrep CLI installed). Default: true.</summary>
    public bool UseSemgrep { get; init; } = true;

    /// <summary>Enable code knowledge graph building. Default: true.</summary>
    public bool UseGraph { get; init; } = true;

    /// <summary>Enable taint/dataflow analysis (backtracking from sinks). Default: true.</summary>
    public bool UseDataFlow { get; init; } = true;

    /// <summary>Use the Harness2 brain (tree-based pipeline) instead of flat scan. Default: true.</summary>
    public bool UseHarness { get; init; } = true;

    // ── Scanner pipeline (2-phase) ─────────────────────────────────────

    /// <summary>Use Scanner pipeline (Phase 1: deterministic scan → Phase 2: agent verify). Default: false.</summary>
    public bool UseScanner { get; init; } = false;

    /// <summary>Run only Phase 1 (Scanner) without agent verification. Default: false.</summary>
    public bool ScannerOnly { get; init; } = false;

    /// <summary>Output directory for scanner reports (JSON + HTML). Default: ./grimlens-output/</summary>
    public string OutputDirectory { get; init; } = "grimlens-output";

    /// <summary>Skip NVD database update for Dependency-Check. Default: true (offline-first, use --nvd-update to fetch).</summary>
    public bool SkipNvdUpdate { get; init; } = true;

    /// <summary>Verbose scanner output to stderr. Default: false.</summary>
    public bool Verbose { get; init; } = false;

    /// <summary>Maximum LLM tool-use rounds per file review. Default: 3.</summary>
    public int MaxLlmRounds { get; init; } = 3;

    /// <summary>Enable slower cross-check/adversarial LLM rounds 2-3 after initial findings. Default: false.</summary>
    public bool DeepReview { get; init; } = false;
}
