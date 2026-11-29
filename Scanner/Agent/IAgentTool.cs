using System.Text.Json;

namespace OpenCodeReview.Scanner.Agent;

/// <summary>
/// A tool/skill that the GrimLens Agent can invoke during verification.
/// Each tool is a self-contained capability — read source, backtrack dataflow,
/// lookup pattern DB, etc.
///
/// Tools are registered with the agent at startup. The agent decides which tools
/// to call based on the finding context. External AI providers call these tools
/// via function-calling protocol (OpenAI/Anthropic compatible).
/// </summary>
public interface IAgentTool
{
    /// <summary>Unique tool name (used in function-calling, e.g. "read_source").</summary>
    string Name { get; }

    /// <summary>Short description for LLM tool registration.</summary>
    string Description { get; }

    /// <summary>JSON Schema of the parameters this tool accepts.</summary>
    JsonElement ParameterSchema { get; }

    /// <summary>
    /// Execute the tool with the given arguments.
    /// Returns a JSON-serializable result string.
    /// </summary>
    Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct = default);
}
