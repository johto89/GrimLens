using System.Text.Json.Serialization;

namespace OpenCodeReview.Models;

/// <summary>
/// Represents a single message in a chat conversation with the LLM.
/// </summary>
public sealed class ChatMessage
{
    /// <summary>Message role: "system", "user", "assistant", or "tool".</summary>
    [JsonPropertyName("role")]
    public string Role { get; set; } = "user";

    /// <summary>Text content of the message.</summary>
    [JsonPropertyName("content")]
    public string Content { get; set; } = string.Empty;

    /// <summary>Tool name for tool result messages (OpenAI format).</summary>
    [JsonPropertyName("name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; set; }

    /// <summary>Tool call ID, used when role is "tool" (OpenAI format).</summary>
    [JsonPropertyName("tool_call_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ToolCallId { get; set; }

    /// <summary>Tool invocations from an assistant message.</summary>
    [JsonPropertyName("tool_calls")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<ToolCall>? ToolCalls { get; set; }

    public static ChatMessage System(string content) => new() { Role = "system", Content = content };
    public static ChatMessage User(string content) => new() { Role = "user", Content = content };
    public static ChatMessage Assistant(string content) => new() { Role = "assistant", Content = content };
    public static ChatMessage ToolResult(string toolCallId, string content) =>
        new() { Role = "tool", Content = content, ToolCallId = toolCallId };
}

/// <summary>
/// Represents a tool invocation requested by the LLM.
/// </summary>
public sealed class ToolCall
{
    /// <summary>Unique identifier for this tool call.</summary>
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    /// <summary>Type of the tool call. Always "function" for now.</summary>
    [JsonPropertyName("type")]
    public string Type { get; set; } = "function";

    /// <summary>The function to be called.</summary>
    [JsonPropertyName("function")]
    public ToolCallFunction Function { get; set; } = new();
}

/// <summary>
/// Function details within a tool call.
/// </summary>
public sealed class ToolCallFunction
{
    /// <summary>Name of the function to invoke.</summary>
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    /// <summary>JSON-encoded arguments for the function.</summary>
    [JsonPropertyName("arguments")]
    public string Arguments { get; set; } = "{}";
}

/// <summary>
/// Token usage statistics from the LLM response.
/// </summary>
public sealed class TokenUsage
{
    /// <summary>Number of tokens in the prompt.</summary>
    public int PromptTokens { get; set; }

    /// <summary>Number of tokens in the completion.</summary>
    public int CompletionTokens { get; set; }

    /// <summary>Total tokens used.</summary>
    public int TotalTokens => PromptTokens + CompletionTokens;
}

/// <summary>
/// Represents the LLM's response to a chat completion request.
/// </summary>
public sealed class ChatResponse
{
    /// <summary>Text content of the response.</summary>
    public string Content { get; set; } = string.Empty;

    /// <summary>Tool calls requested by the assistant, if any.</summary>
    public List<ToolCall>? ToolCalls { get; set; }

    /// <summary>Reason the response ended: "stop", "tool_calls", "length", etc.</summary>
    public string? FinishReason { get; set; }

    /// <summary>Token usage for this request/response pair.</summary>
    public TokenUsage? Usage { get; set; }

    /// <summary>Whether the LLM wants to invoke tools.</summary>
    public bool HasToolCalls => ToolCalls is { Count: > 0 };
}
