using System.Text.Json.Serialization;
using OpenCodeReview.Graph.DataFlow;

namespace OpenCodeReview.Scanner.Models;

// ─────────────────────────────────────────────────────────────
// Pattern definitions — deserialized from embedded patterns.json
// ─────────────────────────────────────────────────────────────

public sealed class VulnerabilityPattern
{
    [JsonPropertyName("Type")]
    public string Type { get; set; } = "";

    [JsonPropertyName("Severity")]
    public string Severity { get; set; } = "Medium";

    [JsonPropertyName("Description")]
    public string Description { get; set; } = "";

    [JsonPropertyName("SupportedLanguages")]
    public List<string> SupportedLanguages { get; set; } = new();

    [JsonPropertyName("Patterns")]
    public List<string> Patterns { get; set; } = new();

    [JsonPropertyName("Whitelist")]
    public List<string> Whitelist { get; set; } = new();
}

// ─────────────────────────────────────────────────────────────
// Individual vulnerability finding from pattern-based scanner
// ─────────────────────────────────────────────────────────────

public sealed class VulnerabilityResult
{
    public string Type { get; set; } = "";
    public string Severity { get; set; } = "Medium";
    public string Description { get; set; } = "";
    public string FilePath { get; set; } = "";
    public int LineNumber { get; set; }
    public string CodeSnippet { get; set; } = "";
    public float Confidence { get; set; } = 0.5f;
    public string DetectionMethod { get; set; } = "Pattern";
    public DateTime DetectedAt { get; set; } = DateTime.UtcNow;
    public string Language { get; set; } = "";
    public string? Pattern { get; set; }
    public string? Whitelist { get; set; }
    public bool Beautified { get; set; }
    public int? OriginalLineNumber { get; set; }

    // Native memory-flow enrichment (C/C++)
    public List<NativeFlowPath> Flows { get; set; } = new();
    public ExploitHint? Exploit { get; set; }
    public string? DataFlowTrace { get; set; }
    public string? FlowKey { get; set; }
}

// ─────────────────────────────────────────────────────────────
// Aggregate scan result for a directory
// ─────────────────────────────────────────────────────────────

public sealed class ScanResult
{
    public DateTime ScanDate { get; set; } = DateTime.UtcNow;
    public string SourceDirectory { get; set; } = "";
    public TimeSpan ScanDuration { get; set; }
    public int FilesScanned { get; set; }
    public int ThreadsUsed { get; set; }
    public List<VulnerabilityResult> Vulnerabilities { get; set; } = new();
    public Dictionary<string, int> LanguageCounts { get; set; } = new();
    public bool LimitReached { get; set; }
    public bool TimedOut { get; set; }

    public int CriticalCount => Vulnerabilities.Count(v =>
        v.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
    public int HighCount => Vulnerabilities.Count(v =>
        v.Severity.Equals("High", StringComparison.OrdinalIgnoreCase));
    public int MediumCount => Vulnerabilities.Count(v =>
        v.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase));
    public int LowCount => Vulnerabilities.Count(v =>
        v.Severity.Equals("Low", StringComparison.OrdinalIgnoreCase));
    public int InfoCount => Vulnerabilities.Count(v =>
        v.Severity.Equals("Info", StringComparison.OrdinalIgnoreCase));
}

// ─────────────────────────────────────────────────────────────
// Normalized finding — unified across all scanner tools
// ─────────────────────────────────────────────────────────────

public sealed class ScannerFinding
{
    public string Source { get; set; } = "";        // "PatternScanner", "SecretScanner", "Semgrep", "CodeQL", "RetireJs", "DependencyCheck"
    public string Title { get; set; } = "";
    public string Severity { get; set; } = "Medium";
    public string Description { get; set; } = "";
    public string FilePath { get; set; } = "";
    public int LineNumber { get; set; }
    public string CodeSnippet { get; set; } = "";
    public float Confidence { get; set; } = 0.5f;
    public string Language { get; set; } = "";
    public string? Solution { get; set; }
    public string? Evidence { get; set; }
    public List<string> Cves { get; set; } = new();
    public string? Url { get; set; }
    public string? RuleId { get; set; }

    // Native memory-flow enrichment (C/C++)
    public List<NativeFlowPath> Flows { get; set; } = new();
    public ExploitHint? Exploit { get; set; }

    // Agent verification fields — populated in phase 2
    public bool Verified { get; set; }
    public string? AgentVerdict { get; set; }     // "confirmed", "false_positive", "needs_review"
    public string? AgentReasoning { get; set; }

    public static ScannerFinding FromVulnerabilityResult(VulnerabilityResult vr) => new()
    {
        Source = "PatternScanner",
        Title = vr.Type,
        Severity = vr.Severity,
        Description = vr.Description,
        FilePath = vr.FilePath,
        LineNumber = vr.LineNumber,
        CodeSnippet = vr.CodeSnippet,
        Confidence = vr.Confidence,
        Language = vr.Language,
        RuleId = vr.Pattern,
        Flows = vr.Flows,
        Exploit = vr.Exploit
    };
}

// ─────────────────────────────────────────────────────────────
// Unified scan report — output of phase 1 (deterministic scan)
// ─────────────────────────────────────────────────────────────

public sealed class UnifiedScanReport
{
    public DateTime ScanDate { get; set; } = DateTime.UtcNow;
    public string SourceDirectory { get; set; } = "";
    public TimeSpan TotalDuration { get; set; }
    public int TotalFilesScanned { get; set; }

    public List<ScannerFinding> Findings { get; set; } = new();

    // Per-tool metadata
    public Dictionary<string, ToolScanMeta> ToolResults { get; set; } = new();

    public int CriticalCount => Findings.Count(f =>
        f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
    public int HighCount => Findings.Count(f =>
        f.Severity.Equals("High", StringComparison.OrdinalIgnoreCase));
    public int MediumCount => Findings.Count(f =>
        f.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase));
    public int LowCount => Findings.Count(f =>
        f.Severity.Equals("Low", StringComparison.OrdinalIgnoreCase));
}

public sealed class ToolScanMeta
{
    public string ToolName { get; set; } = "";
    public TimeSpan Duration { get; set; }
    public int FindingsCount { get; set; }
    public bool Success { get; set; }
    public string? ErrorMessage { get; set; }
}

// ─────────────────────────────────────────────────────────────
// Static trace logger — conditional console output
// ─────────────────────────────────────────────────────────────

public static class ScanTrace
{
    public static bool Enabled { get; set; } = false;

    public static void Write(string message)
    {
        if (Enabled) Console.Error.WriteLine($"[Scanner] {message}");
    }
}
