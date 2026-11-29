using System.Text.Json;
using OpenCodeReview.Models;
using OpenCodeReview.Services;

namespace OpenCodeReview.Scanner.Agent;

/// <summary>
/// Adapter: wraps GrimLens IChatClient (OpenAI/Anthropic) as ILlmBrain.
/// Any existing ModelProviderConfig works — no migration needed.
/// </summary>
public sealed class ChatClientBrain : ILlmBrain
{
    private readonly IChatClient _client;
    private readonly ModelProviderConfig _provider;

    public ChatClientBrain(IChatClient client, ModelProviderConfig provider)
    {
        _client = client;
        _provider = provider;
    }

    public async Task<BrainResponse> ThinkAsync(
        List<AgentMessage> messages,
        List<AgentToolSpec>? tools = null,
        CancellationToken ct = default)
    {
        // Convert AgentMessage → ChatMessage
        var chatMessages = messages.Select(m => new ChatMessage
        {
            Role = m.Role,
            Content = m.Content,
            ToolCallId = m.ToolCallId,
            Name = m.Name
        }).ToList();

        // Convert AgentToolSpec → ToolDefinition
        List<ToolDefinition>? toolDefs = null;
        if (tools is { Count: > 0 })
        {
            toolDefs = tools.Select(t => new ToolDefinition
            {
                Type = "function",
                Function = new FunctionDefinition
                {
                    Name = t.Name,
                    Description = t.Description,
                    Parameters = JsonDocument.Parse(t.ParameterSchemaJson).RootElement
                }
            }).ToList();
        }

        var response = await _client.CompleteAsync(chatMessages, _provider, toolDefs, ct);

        var result = new BrainResponse
        {
            TextContent = response.Content
        };

        // Map tool calls if present
        if (response.ToolCalls is { Count: > 0 })
        {
            result.ToolCalls = response.ToolCalls.Select(tc => new AgentToolCall
            {
                Id = tc.Id ?? Guid.NewGuid().ToString("N"),
                ToolName = tc.Function?.Name ?? "",
                ArgumentsJson = tc.Function?.Arguments ?? "{}"
            }).ToList();
        }

        return result;
    }
}
