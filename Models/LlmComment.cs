namespace OpenCodeReview.Models;

/// <summary>
/// Severity level of a code review comment.
/// </summary>
public enum CommentSeverity
{
    Critical,
    High,
    Medium,
    Low
}

/// <summary>
/// Category classification for a code review finding.
/// </summary>
public enum CommentCategory
{
    Bug,
    Security,
    Performance,
    Maintainability,
    Test,
    Style,
    Documentation,
    Other
}

/// <summary>
/// Represents a single code review comment produced by the LLM.
/// Ported from open-code-review internal/model/review.go.
/// </summary>
public sealed class LlmComment
{
    /// <summary>File path the comment applies to.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>Human-readable description of the finding.</summary>
    public string Content { get; set; } = string.Empty;

    /// <summary>Suggested replacement code, if any.</summary>
    public string? SuggestionCode { get; set; }

    /// <summary>Existing code snippet that the suggestion replaces.</summary>
    public string? ExistingCode { get; set; }

    /// <summary>Start line number (1-based).</summary>
    public int StartLine { get; set; }

    /// <summary>End line number (1-based, inclusive).</summary>
    public int EndLine { get; set; }

    /// <summary>LLM reasoning/thinking trace, if captured.</summary>
    public string? Thinking { get; set; }

    /// <summary>Category of the finding.</summary>
    public CommentCategory Category { get; set; } = CommentCategory.Other;

    /// <summary>Severity of the finding.</summary>
    public CommentSeverity Severity { get; set; } = CommentSeverity.Medium;

    /// <summary>
    /// Parses a category string (case-insensitive) into the enum value.
    /// Returns <see cref="CommentCategory.Other"/> for unrecognized values.
    /// </summary>
    public static CommentCategory ParseCategory(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return CommentCategory.Other;
        return value.Trim().ToLowerInvariant() switch
        {
            "bug" => CommentCategory.Bug,
            "security" => CommentCategory.Security,
            "performance" => CommentCategory.Performance,
            "maintainability" => CommentCategory.Maintainability,
            "test" => CommentCategory.Test,
            "style" => CommentCategory.Style,
            "documentation" => CommentCategory.Documentation,
            _ => CommentCategory.Other
        };
    }

    /// <summary>
    /// Parses a severity string (case-insensitive) into the enum value.
    /// Returns <see cref="CommentSeverity.Medium"/> for unrecognized values.
    /// </summary>
    public static CommentSeverity ParseSeverity(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return CommentSeverity.Medium;
        return value.Trim().ToLowerInvariant() switch
        {
            "critical" => CommentSeverity.Critical,
            "high" => CommentSeverity.High,
            "medium" => CommentSeverity.Medium,
            "low" => CommentSeverity.Low,
            _ => CommentSeverity.Medium
        };
    }
}
