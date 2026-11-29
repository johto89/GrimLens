namespace OpenCodeReview.Scanner.Agent;

/// <summary>
/// Abstraction for the LLM "brain" powering the agent.
/// Decoupled from IChatClient — any AI backend (OpenAI, Anthropic, Ollama,
/// vLLM, LM Studio, etc.) can implement this interface.
///
/// The agent calls Think() with messages + available tools.
/// The brain returns either a text response or a tool call request.
/// The agent executes the tool and feeds the result back — loop until done.
/// </summary>
public interface ILlmBrain
{
    /// <summary>
    /// Send messages to the LLM and get a response.
    /// The LLM may respond with text or request a tool call.
    /// </summary>
    /// <param name="messages">Conversation history.</param>
    /// <param name="tools">Available tools the LLM can call.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The LLM's response — text or tool call(s).</returns>
    Task<BrainResponse> ThinkAsync(
        List<AgentMessage> messages,
        List<AgentToolSpec>? tools = null,
        CancellationToken ct = default);
}

/// <summary>
/// A message in the agent's conversation.
/// </summary>
public sealed class AgentMessage
{
    public string Role { get; set; } = "user";       // system, user, assistant, tool
    public string Content { get; set; } = "";
    public string? ToolCallId { get; set; }           // For tool result messages
    public string? Name { get; set; }                 // Tool name for tool results
    public List<AgentToolCall>? ToolCalls { get; set; } // Tool calls from assistant
}

/// <summary>
/// Tool specification registered with the LLM.
/// </summary>
public sealed class AgentToolSpec
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string ParameterSchemaJson { get; set; } = "{}";
}

/// <summary>
/// Response from the LLM brain.
/// </summary>
public sealed class BrainResponse
{
    /// <summary>Text content if the LLM chose to respond directly.</summary>
    public string? TextContent { get; set; }

    /// <summary>Tool calls if the LLM wants to invoke tools.</summary>
    public List<AgentToolCall> ToolCalls { get; set; } = new();

    /// <summary>Whether the LLM wants to call tools (vs. final text response).</summary>
    public bool HasToolCalls => ToolCalls.Count > 0;
}

/// <summary>
/// A tool call requested by the LLM.
/// </summary>
public sealed class AgentToolCall
{
    public string Id { get; set; } = "";              // Unique call ID
    public string ToolName { get; set; } = "";
    public string ArgumentsJson { get; set; } = "{}";
}
