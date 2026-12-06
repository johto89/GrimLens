using OpenCodeReview.Graph.DataFlow;

namespace OpenCodeReview.Harness.Models;

// ─────────────────────────────────────────────────────────────────────────────
// Harness2 Models — Ported from RedTeamAgents, adapted for code review
// ─────────────────────────────────────────────────────────────────────────────

/// <summary>Status of a harness task node.</summary>
public enum TaskStatus
{
    Pending,
    InProgress,
    Completed,
    Failed,
    Skipped
}

/// <summary>Severity ranking for task priority.</summary>
public enum TaskPriority
{
    Low = 0,
    Normal = 1,
    High = 2,
    Critical = 3
}

/// <summary>A node in the harness execution tree.</summary>
public sealed class HarnessTaskNode
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string ParentId { get; set; } = "";
    public string Description { get; set; } = "";
    public TaskStatus Status { get; set; } = TaskStatus.Pending;
    public TaskPriority Priority { get; set; } = TaskPriority.Normal;

    /// <summary>Which tool surface this task targets (e.g., "semgrep", "codeql", "llm_review", "graph_query").</summary>
    public string SurfaceHint { get; set; } = "";

    /// <summary>File or scope this task operates on.</summary>
    public string TargetPath { get; set; } = "";

    /// <summary>Child task IDs for recursive decomposition.</summary>
    public List<string> ChildIds { get; set; } = new();

    /// <summary>Collected findings from this task.</summary>
    public List<TaskFinding> Findings { get; set; } = new();

    /// <summary>Tokens consumed by this task.</summary>
    public TokenUsageRecord TokenUsage { get; set; } = new();

    /// <summary>Execution duration.</summary>
    public TimeSpan Duration { get; set; }

    /// <summary>Error message if failed.</summary>
    public string? ErrorMessage { get; set; }

    public DateTime StartedAt { get; set; }
    public DateTime CompletedAt { get; set; }
}

/// <summary>A finding produced by any detection method.</summary>
public sealed class TaskFinding
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string FilePath { get; set; } = "";
    public int LineNumber { get; set; }
    public int EndLineNumber { get; set; }
    public string Severity { get; set; } = "Medium";
    public string Category { get; set; } = "";
    public string RuleId { get; set; } = "";
    public string Message { get; set; } = "";
    public string CodeSnippet { get; set; } = "";
    public string DetectionMethod { get; set; } = "";
    public float Confidence { get; set; } = 0.8f;

    /// <summary>Data flow path if taint analysis found one.</summary>
    public string? DataFlowTrace { get; set; }

    /// <summary>Source tool (semgrep/codeql/llm/pattern/dataflow).</summary>
    public string SourceTool { get; set; } = "";

    /// <summary>Adversarial verdict: confirmed, false_positive, needs_review.</summary>
    public string? AgentVerdict { get; set; }

    /// <summary>Reasoning from final review round.</summary>
    public string? AgentReasoning { get; set; }

    /// <summary>Whether this finding went through final adversarial review.</summary>
    public bool Reviewed { get; set; }

    // Native memory-flow enrichment (C/C++)
    public List<NativeFlowPath> Flows { get; set; } = new();
    public ExploitHint? Exploit { get; set; }
}

/// <summary>Token usage tracking per task.</summary>
public sealed class TokenUsageRecord
{
    public int PromptTokens { get; set; }
    public int CompletionTokens { get; set; }
    public int TotalTokens => PromptTokens + CompletionTokens;
}

/// <summary>Ledger entry tracking progress across the scan.</summary>
public sealed class LedgerEntry
{
    public string TaskId { get; set; } = "";
    public TaskStatus Status { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string Summary { get; set; } = "";
    public int FindingsCount { get; set; }
}

/// <summary>Experience record from a previous scan for learning.</summary>
public sealed class ExperienceRecord
{
    public string TargetLanguage { get; set; } = "";
    public string FilePattern { get; set; } = "";
    public string FileSizeCategory { get; set; } = "medium"; // "small", "medium", "large"
    public List<string> EffectiveTools { get; set; } = new();
    public List<string> CommonVulnTypes { get; set; } = new();
    public float AvgConfidence { get; set; }
    public TimeSpan AvgDuration { get; set; }
    public DateTime RecordedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>Prompt pack defining system/user prompts for each scan phase.</summary>
public sealed class PromptPack
{
    public string Name { get; set; } = "default";

    /// <summary>System prompt for the planning phase.</summary>
    public string PlanSystemPrompt { get; set; } = "";

    /// <summary>System prompt for the main review phase.</summary>
    public string ReviewSystemPrompt { get; set; } = "";

    /// <summary>System prompt for deduplication/triage.</summary>
    public string TriageSystemPrompt { get; set; } = "";

    /// <summary>System prompt for project-level summary.</summary>
    public string SummarySystemPrompt { get; set; } = "";
}

/// <summary>SARIF 2.1.0 result parsed from Semgrep/CodeQL output.</summary>
public sealed class SarifResult
{
    public string RuleId { get; set; } = "";
    public string Level { get; set; } = "warning"; // error, warning, note
    public string Message { get; set; } = "";
    public string FilePath { get; set; } = "";
    public int StartLine { get; set; }
    public int StartColumn { get; set; }
    public int EndLine { get; set; }
    public int EndColumn { get; set; }
    public string? Snippet { get; set; }
    public string ToolName { get; set; } = "";
    public string? HelpUri { get; set; }
    public List<SarifCodeFlow>? CodeFlows { get; set; }
}

/// <summary>SARIF code flow for data flow tracking.</summary>
public sealed class SarifCodeFlow
{
    public string FilePath { get; set; } = "";
    public int Line { get; set; }
    public string Message { get; set; } = "";
}
