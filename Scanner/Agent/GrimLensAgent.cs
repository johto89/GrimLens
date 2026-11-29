using System.Text.Json;

namespace OpenCodeReview.Scanner.Agent;

/// <summary>
/// GrimLensAgent — the main orchestrator.
///
/// Brain (ILlmBrain) thinks → returns text or tool calls →
/// Agent executes tools (IAgentTool[]) → feeds results back → loop until brain returns final text.
///
/// Design:
/// - Tools are pluggable: register any IAgentTool
/// - Brain is swappable: any ILlmBrain implementation (ChatClientBrain, external API, etc.)
/// - External AI can call RunAsync() directly as a "skill" endpoint
/// - Max iterations guard prevents infinite loops
/// </summary>
public sealed class GrimLensAgent
{
    private readonly ILlmBrain _brain;
    private readonly Dictionary<string, IAgentTool> _tools;
    private readonly int _maxIterations;

    public GrimLensAgent(ILlmBrain brain, IEnumerable<IAgentTool> tools, int maxIterations = 15)
    {
        _brain = brain;
        _tools = tools.ToDictionary(t => t.Name, StringComparer.OrdinalIgnoreCase);
        _maxIterations = maxIterations;
    }

    /// <summary>
    /// Registered tool names — exposed so external systems can discover available skills.
    /// </summary>
    public IReadOnlyCollection<string> AvailableTools => _tools.Keys;

    /// <summary>
    /// Get tool specs in agent-protocol format for external AI systems to see what's available.
    /// </summary>
    public List<AgentToolSpec> GetToolSpecs()
    {
        return _tools.Values.Select(t => new AgentToolSpec
        {
            Name = t.Name,
            Description = t.Description,
            ParameterSchemaJson = t.ParameterSchema.GetRawText()
        }).ToList();
    }

    /// <summary>
    /// Run the agent with an initial prompt. The agent will think + use tools in a loop
    /// until it produces a final text response or hits max iterations.
    /// </summary>
    public Task<AgentResult> RunAsync(string systemPrompt, string userMessage, CancellationToken ct = default)
    {
        var messages = new List<AgentMessage>
        {
            new() { Role = "system", Content = systemPrompt },
            new() { Role = "user", Content = userMessage }
        };
        return RunAsync(messages, ct);
    }

    /// <summary>
    /// Run the agent with full message history. Supports multi-turn or resuming a conversation.
    /// </summary>
    public async Task<AgentResult> RunAsync(List<AgentMessage> messages, CancellationToken ct = default)
    {
        var toolSpecs = GetToolSpecs();
        var toolCallLog = new List<ToolCallRecord>();
        int iteration = 0;

        while (iteration < _maxIterations)
        {
            ct.ThrowIfCancellationRequested();
            iteration++;

            BrainResponse response;
            try
            {
                response = await _brain.ThinkAsync(messages, toolSpecs, ct);
            }
            catch (Exception ex)
            {
                return new AgentResult
                {
                    FinalText = $"[Agent error] Brain failed at iteration {iteration}: {ex.Message}",
                    Iterations = iteration,
                    ToolCalls = toolCallLog,
                    Success = false
                };
            }

            // Brain returned final text — done
            if (!response.HasToolCalls)
            {
                return new AgentResult
                {
                    FinalText = response.TextContent ?? "",
                    Iterations = iteration,
                    ToolCalls = toolCallLog,
                    Success = true
                };
            }

            // Brain wants to call tools — add assistant message with tool calls
            messages.Add(new AgentMessage
            {
                Role = "assistant",
                Content = response.TextContent ?? "",
                ToolCalls = response.ToolCalls
            });

            // Execute each tool call
            foreach (var toolCall in response.ToolCalls!)
            {
                string result;
                var record = new ToolCallRecord
                {
                    Iteration = iteration,
                    ToolName = toolCall.ToolName,
                    Arguments = toolCall.ArgumentsJson
                };

                if (_tools.TryGetValue(toolCall.ToolName, out var tool))
                {
                    try
                    {
                        JsonElement args;
                        try
                        {
                            args = JsonDocument.Parse(toolCall.ArgumentsJson).RootElement;
                        }
                        catch
                        {
                            args = JsonDocument.Parse("{}").RootElement;
                        }

                        result = await tool.ExecuteAsync(args, ct);
                        record.Success = true;
                    }
                    catch (Exception ex)
                    {
                        result = JsonSerializer.Serialize(new { error = $"Tool execution failed: {ex.Message}" });
                        record.Success = false;
                    }
                }
                else
                {
                    result = JsonSerializer.Serialize(new { error = $"Unknown tool: {toolCall.ToolName}. Available: {string.Join(", ", _tools.Keys)}" });
                    record.Success = false;
                }

                record.Result = result;
                toolCallLog.Add(record);

                // Feed tool result back as a tool message
                messages.Add(new AgentMessage
                {
                    Role = "tool",
                    Content = result,
                    ToolCallId = toolCall.Id,
                    Name = toolCall.ToolName
                });
            }
        }

        // Max iterations reached
        return new AgentResult
        {
            FinalText = $"[Agent warning] Reached max iterations ({_maxIterations}). Last tool calls may be incomplete.",
            Iterations = iteration,
            ToolCalls = toolCallLog,
            Success = false
        };
    }

    /// <summary>
    /// Execute a single tool by name — external AI systems call this directly as a "skill".
    /// No brain involved, just the raw tool execution.
    /// </summary>
    public async Task<string> ExecuteToolAsync(string toolName, JsonElement arguments, CancellationToken ct = default)
    {
        if (!_tools.TryGetValue(toolName, out var tool))
            return JsonSerializer.Serialize(new { error = $"Unknown tool: {toolName}", available_tools = _tools.Keys.ToList() });

        return await tool.ExecuteAsync(arguments, ct);
    }
}

/// <summary>
/// Result of an agent run.
/// </summary>
public sealed class AgentResult
{
    public string FinalText { get; init; } = "";
    public int Iterations { get; init; }
    public List<ToolCallRecord> ToolCalls { get; init; } = new();
    public bool Success { get; init; }
}

/// <summary>
/// Record of a single tool call for audit/debugging.
/// </summary>
public sealed class ToolCallRecord
{
    public int Iteration { get; init; }
    public string ToolName { get; init; } = "";
    public string Arguments { get; init; } = "";
    public string Result { get; set; } = "";
    public bool Success { get; set; }
}
