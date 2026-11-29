using System.Text.Json.Serialization;

namespace OpenCodeReview.Models;

/// <summary>
/// Supported LLM provider types.
/// </summary>
public enum ProviderType
{
    /// <summary>OpenAI-compatible API (OpenAI, Ollama, LM Studio, etc.).</summary>
    OpenAi,
    /// <summary>Anthropic Messages API.</summary>
    Anthropic
}

/// <summary>
/// Configuration for a single LLM provider endpoint.
/// Simplified from RedTeamAgents' ModelProviderConfig.
/// </summary>
public sealed class ModelProviderConfig
{
    /// <summary>Unique display name for this provider, e.g. "gpt-4o" or "claude-sonnet".</summary>
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    /// <summary>Provider type determining which API protocol to use.</summary>
    [JsonPropertyName("type")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public ProviderType Type { get; set; } = ProviderType.OpenAi;

    /// <summary>Base URL of the API endpoint (e.g. "https://api.openai.com/v1").</summary>
    [JsonPropertyName("baseUrl")]
    public string BaseUrl { get; set; } = string.Empty;

    /// <summary>API key for authentication. Loaded from settings file at runtime.</summary>
    [JsonPropertyName("apiKey")]
    public string ApiKey { get; set; } = string.Empty;

    /// <summary>Model identifier to use in API requests (e.g. "gpt-4o", "claude-sonnet-4-20250514").</summary>
    [JsonPropertyName("modelId")]
    public string ModelId { get; set; } = string.Empty;

    /// <summary>Whether this provider is currently enabled and selectable.</summary>
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    /// <summary>Sampling temperature. Range [0, 2]. Default 0.7.</summary>
    [JsonPropertyName("temperature")]
    public double Temperature { get; set; } = 0.7;

    /// <summary>Maximum tokens for the completion response. Default 4096.</summary>
    [JsonPropertyName("maxTokens")]
    public int MaxTokens { get; set; } = 4096;

    /// <summary>Group identifier for API key sharing (e.g. "openai", "anthropic").</summary>
    [JsonPropertyName("group")]
    public string Group { get; set; } = string.Empty;
}

/// <summary>
/// Persisted settings file format for model provider configuration.
/// Stored at ~/.opencodereview/model-settings.json.
/// Adapted from RedTeamAgents' ModelSettingsFile pattern.
/// </summary>
public sealed class ModelSettingsFile
{
    /// <summary>Per-provider enabled/disabled state overrides.</summary>
    [JsonPropertyName("enabled")]
    public Dictionary<string, bool> Enabled { get; set; } = new();

    /// <summary>Per-group API key storage.</summary>
    [JsonPropertyName("apiKeys")]
    public Dictionary<string, string> ApiKeys { get; set; } = new();

    /// <summary>Name of the last selected provider.</summary>
    [JsonPropertyName("lastSelectedProvider")]
    public string? LastSelectedProvider { get; set; }
}
