using System.Text.Json.Serialization;

namespace OpenCodeReview.Models;

/// <summary>
/// Complete scan template containing all task prompts and configuration thresholds.
/// Ported from open-code-review internal/config/template/template.go.
/// </summary>
public sealed class ScanTemplate
{
    /// <summary>Main review task conversation template.</summary>
    [JsonPropertyName("main_task")]
    public LlmConversation MainTask { get; set; } = new();

    /// <summary>Plan task for large files (generates a review checklist).</summary>
    [JsonPropertyName("plan_task")]
    public LlmConversation? PlanTask { get; set; }

    /// <summary>Deduplication task to consolidate near-duplicate comments.</summary>
    [JsonPropertyName("dedup_task")]
    public LlmConversation? DedupTask { get; set; }

    /// <summary>Project-level summary task across all reviewed files.</summary>
    [JsonPropertyName("project_summary_task")]
    public LlmConversation? ProjectSummaryTask { get; set; }

    /// <summary>Maximum input tokens for a single LLM request.</summary>
    [JsonPropertyName("max_tokens")]
    public int MaxTokens { get; set; } = 58888;

    /// <summary>Maximum completion tokens for a single LLM response.</summary>
    [JsonPropertyName("max_completion_tokens")]
    public int MaxCompletionTokens { get; set; } = 16384;

    /// <summary>Maximum number of tool call rounds in a single review.</summary>
    [JsonPropertyName("max_tool_request_times")]
    public int MaxToolRequestTimes { get; set; } = 60;

    /// <summary>Maximum file size in bytes to review (default 2 MiB).</summary>
    [JsonPropertyName("max_file_size_bytes")]
    public int MaxFileSizeBytes { get; set; } = 2_097_152;

    /// <summary>Line count threshold above which a file triggers plan mode.</summary>
    [JsonPropertyName("plan_mode_line_threshold")]
    public int PlanModeLineThreshold { get; set; } = 200;

    /// <summary>Minimum comment count before deduplication is triggered.</summary>
    [JsonPropertyName("dedup_min_comments")]
    public int DedupMinComments { get; set; } = 4;
}

/// <summary>
/// A conversation template consisting of messages and optional tool definitions.
/// </summary>
public sealed class LlmConversation
{
    /// <summary>Ordered list of messages forming the conversation.</summary>
    [JsonPropertyName("messages")]
    public List<ConversationMessage> Messages { get; set; } = [];

    /// <summary>Tool names available for this task.</summary>
    [JsonPropertyName("tools")]
    public List<string> Tools { get; set; } = [];
}

/// <summary>
/// A single message within a conversation template.
/// </summary>
public sealed class ConversationMessage
{
    /// <summary>Role: "system", "user", or "assistant".</summary>
    [JsonPropertyName("role")]
    public string Role { get; set; } = "user";

    /// <summary>Message content, may contain template placeholders like {{file_content}}.</summary>
    [JsonPropertyName("content")]
    public string Content { get; set; } = string.Empty;
}
