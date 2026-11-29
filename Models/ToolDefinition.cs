using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenCodeReview.Models;

/// <summary>
/// Defines a tool available to the LLM during code review.
/// Maps to the OpenAI function-calling format.
/// </summary>
public sealed class ToolDefinition
{
    /// <summary>Tool type. Always "function".</summary>
    [JsonPropertyName("type")]
    public string Type { get; set; } = "function";

    /// <summary>Function definition.</summary>
    [JsonPropertyName("function")]
    public FunctionDefinition Function { get; set; } = new();
}

/// <summary>
/// Function definition within a tool definition.
/// </summary>
public sealed class FunctionDefinition
{
    /// <summary>Name of the function (e.g. "code_comment", "file_read").</summary>
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    /// <summary>Description of what the function does.</summary>
    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    /// <summary>JSON Schema describing the function's parameters.</summary>
    [JsonPropertyName("parameters")]
    public JsonElement? Parameters { get; set; }

    /// <summary>Whether the function requires strict JSON schema validation.</summary>
    [JsonPropertyName("strict")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Strict { get; set; }
}
