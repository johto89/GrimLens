using OpenCodeReview.Models;

namespace OpenCodeReview.Services;

/// <summary>
/// Abstraction for LLM chat completion providers.
/// Supports both OpenAI-compatible and Anthropic APIs.
/// </summary>
public interface IChatClient
{
    /// <summary>
    /// Sends a chat completion request and returns the response.
    /// </summary>
    /// <param name="messages">Conversation messages.</param>
    /// <param name="provider">Provider configuration to use.</param>
    /// <param name="tools">Optional tool definitions for function calling.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The LLM's response.</returns>
    Task<ChatResponse> CompleteAsync(
        List<ChatMessage> messages,
        ModelProviderConfig provider,
        List<ToolDefinition>? tools = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Checks whether the provider endpoint is reachable.
    /// </summary>
    Task<bool> HealthCheckAsync(ModelProviderConfig provider, CancellationToken cancellationToken = default);
}
