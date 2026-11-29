using System.Text.Json.Serialization;

namespace OpenCodeReview.Models;

/// <summary>
/// Supported LLM provider types.
/// Ported from RedTeamAgents: openai, ollama, lmstudio, llamasharp, anthropic, opencode, codex, copilot.
/// </summary>
public enum ProviderType
{
    /// <summary>OpenAI-compatible API (OpenAI, OpenRouter, Groq, Together, Deep Hat/Kindo).</summary>
    OpenAi,
    /// <summary>Local Ollama — BaseUrl without /v1 (app appends /v1/chat/completions).</summary>
    Ollama,
    /// <summary>Local LM Studio — OpenAI-compatible, supports ModelId "auto" for auto-discovery.</summary>
    LmStudio,
    /// <summary>Bundled llama.cpp runtime + local .gguf (no server, no install).</summary>
    LlamaSharp,
    /// <summary>Anthropic Claude Messages API.</summary>
    Anthropic,
    /// <summary>Local OpenCode server (free models).</summary>
    OpenCode,
    /// <summary>OpenAI Codex / ChatGPT Plus-Pro subscription (OAuth, no API key).</summary>
    Codex,
    /// <summary>GitHub Copilot subscription (device flow, no API key).</summary>
    Copilot
}

/// <summary>
/// Configuration for a single LLM provider endpoint.
/// Full port from RedTeamAgents' ModelProviderConfig.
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

    /// <summary>
    /// Path to local .gguf model file. Only used when Type = LlamaSharp.
    /// </summary>
    [JsonPropertyName("modelPath")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ModelPath { get; set; }

    /// <summary>Whether this provider is currently enabled and selectable.</summary>
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    /// <summary>Sampling temperature. Range [0, 2]. Default 0.7.</summary>
    [JsonPropertyName("temperature")]
    public double Temperature { get; set; } = 0.7;

    /// <summary>Maximum tokens for the completion response. Default 4096.</summary>
    [JsonPropertyName("maxTokens")]
    public int MaxTokens { get; set; } = 4096;

    /// <summary>Context window size for local GGUF models. Default 8192.</summary>
    [JsonPropertyName("contextSize")]
    public int ContextSize { get; set; } = 8192;

    /// <summary>GPU layers to offload for local GGUF models. Default 0 (CPU).</summary>
    [JsonPropertyName("gpuLayers")]
    public int GpuLayers { get; set; } = 0;

    /// <summary>Group identifier for API key sharing (e.g. "openai", "anthropic").</summary>
    [JsonPropertyName("group")]
    public string Group { get; set; } = string.Empty;

    /// <summary>
    /// Whether this provider requires an API key. OAuth providers (Codex, Copilot)
    /// and local providers (Ollama, LmStudio, LlamaSharp, OpenCode) do not.
    /// </summary>
    [JsonIgnore]
    public bool RequiresApiKey => Type is ProviderType.OpenAi or ProviderType.Anthropic;

    /// <summary>
    /// Whether this provider uses OAuth instead of an API key.
    /// </summary>
    [JsonIgnore]
    public bool IsOAuth => Type is ProviderType.Codex or ProviderType.Copilot;

    /// <summary>
    /// Whether this provider runs locally (no cloud API key needed).
    /// </summary>
    [JsonIgnore]
    public bool IsLocal => Type is ProviderType.Ollama or ProviderType.LmStudio
        or ProviderType.LlamaSharp or ProviderType.OpenCode;

    /// <summary>
    /// HTTP timeout for this provider type. Local models get 5 minutes; cloud gets 2 minutes.
    /// LlamaSharp gets 10 minutes (CPU inference is very slow).
    /// </summary>
    [JsonIgnore]
    public TimeSpan Timeout => Type switch
    {
        ProviderType.LlamaSharp => TimeSpan.FromMinutes(10),
        ProviderType.LmStudio => TimeSpan.FromMinutes(5),
        ProviderType.Ollama => TimeSpan.FromMinutes(2),
        ProviderType.OpenCode => TimeSpan.FromMinutes(15),
        _ => TimeSpan.FromMinutes(2)
    };
}

/// <summary>
/// Persisted settings file format for model provider configuration.
/// Stored at ~/.grimlens/model-settings.json.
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
