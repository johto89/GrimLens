using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using OpenCodeReview.Models;

namespace OpenCodeReview.Services;

/// <summary>
/// Unified LLM client routing requests to OpenAI-compatible or Anthropic APIs
/// based on provider type. Ported from RedTeamAgents ChatClient.cs.
///
/// Provider type routing:
///   OpenAi, Codex        → OpenAI /chat/completions (BaseUrl already has /v1)
///   Ollama               → OpenAI-compat (BaseUrl has NO /v1 — app appends /v1/chat/completions)
///   LmStudio             → OpenAI-compat (supports ModelId "auto" → GET /v1/models)
///   OpenCode             → OpenAI-compat (through local opencode server)
///   Copilot              → OpenAI-compat (GitHub Copilot endpoint)
///   Anthropic            → Anthropic Messages API
///   LlamaSharp           → In-process (handled by LlamaSharpClient, not here)
/// </summary>
public sealed class UnifiedChatClient : IChatClient, IDisposable
{
    private readonly HttpClient _httpClient;
    private readonly LocalLlamaService _localLlama = new();
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    // Cache resolved "auto" model IDs per BaseUrl
    private readonly Dictionary<string, string> _resolvedModelIds = new();

    public UnifiedChatClient(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient { Timeout = TimeSpan.FromMinutes(20) };
    }

    public async Task<ChatResponse> CompleteAsync(
        List<ChatMessage> messages,
        ModelProviderConfig provider,
        List<ToolDefinition>? tools = null,
        CancellationToken cancellationToken = default)
    {
        return provider.Type switch
        {
            ProviderType.Anthropic => await AnthropicCompleteAsync(messages, provider, tools, cancellationToken),
            ProviderType.LlamaSharp => await LlamaSharpCompleteAsync(messages, provider, cancellationToken),
            ProviderType.OpenCode => await OpenCodeCompleteAsync(messages, provider, cancellationToken),
            // All other types use OpenAI-compatible protocol
            _ => await OpenAiCompleteAsync(messages, provider, tools, cancellationToken)
        };
    }

    public async Task<bool> HealthCheckAsync(ModelProviderConfig provider, CancellationToken cancellationToken = default)
    {
        try
        {
            var messages = new List<ChatMessage> { ChatMessage.User("ping") };
            var testProvider = new ModelProviderConfig
            {
                Name = provider.Name,
                Type = provider.Type,
                BaseUrl = provider.BaseUrl,
                ApiKey = provider.ApiKey,
                ModelId = provider.ModelId,
                MaxTokens = 5,
                Temperature = 0
            };
            await CompleteAsync(messages, testProvider, cancellationToken: cancellationToken);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Discovers the currently loaded model from an LM Studio server.
    /// Calls GET {baseUrl}/v1/models and returns the first model ID.
    /// </summary>
    public async Task<string?> DiscoverLmStudioModelAsync(string baseUrl, CancellationToken ct = default)
    {
        try
        {
            var url = $"{baseUrl.TrimEnd('/')}/v1/models";
            using var response = await _httpClient.GetAsync(url, ct);
            if (!response.IsSuccessStatusCode) return null;

            var json = await response.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var data = doc.RootElement.GetProperty("data");
            if (data.GetArrayLength() > 0)
            {
                return data[0].GetProperty("id").GetString();
            }
        }
        catch
        {
            // Discovery failed — server not running or not responding
        }
        return null;
    }

    /// <summary>
    /// Lists models available from an Ollama or OpenCode server.
    /// Calls GET {baseUrl}/v1/models.
    /// </summary>
    public async Task<List<string>> ListRemoteModelsAsync(string baseUrl, CancellationToken ct = default)
    {
        var models = new List<string>();
        try
        {
            var url = $"{baseUrl.TrimEnd('/')}/v1/models";
            using var response = await _httpClient.GetAsync(url, ct);
            if (!response.IsSuccessStatusCode) return models;

            var json = await response.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var data = doc.RootElement.GetProperty("data");
            foreach (var item in data.EnumerateArray())
            {
                var id = item.GetProperty("id").GetString();
                if (!string.IsNullOrEmpty(id))
                    models.Add(id);
            }
        }
        catch
        {
            // Server not reachable
        }
        return models;
    }

    // ─── OpenAI-compatible path ─────────────────────────────────────────────

    private async Task<ChatResponse> OpenAiCompleteAsync(
        List<ChatMessage> messages,
        ModelProviderConfig provider,
        List<ToolDefinition>? tools,
        CancellationToken ct)
    {
        var url = BuildCompletionUrl(provider);
        var modelId = await ResolveModelId(provider, ct);

        var body = new JsonObject
        {
            ["model"] = modelId,
            ["messages"] = SerializeOpenAiMessages(messages),
            ["temperature"] = provider.Temperature,
            ["max_tokens"] = provider.MaxTokens
        };

        if (tools is { Count: > 0 })
        {
            body["tools"] = JsonSerializer.SerializeToNode(tools, JsonOpts);
            body["tool_choice"] = "auto";
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, url);

        // Auth header depends on provider type
        SetAuthHeaders(request, provider);

        request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");

        // Use provider-specific timeout
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(provider.Timeout);

        using var response = await _httpClient.SendAsync(request, timeoutCts.Token);
        var responseBody = await response.Content.ReadAsStringAsync(timeoutCts.Token);

        if (!response.IsSuccessStatusCode)
        {
            var safeBody = responseBody.Length > 500 ? responseBody[..500] + "..." : responseBody;
            throw new HttpRequestException(
                $"{provider.Type} API error {(int)response.StatusCode}: {safeBody}");
        }

        return ParseOpenAiResponse(responseBody);
    }

    /// <summary>
    /// Builds the chat/completions URL based on provider type.
    /// Ollama: BaseUrl has NO /v1 suffix — we append /v1/chat/completions.
    /// OpenAi/LmStudio/OpenCode/Codex/Copilot: BaseUrl already has /v1 — we append /chat/completions.
    /// </summary>
    private static string BuildCompletionUrl(ModelProviderConfig provider)
    {
        var baseUrl = provider.BaseUrl.TrimEnd('/');

        return provider.Type switch
        {
            // Ollama: baseUrl = http://localhost:11434 (no /v1)
            ProviderType.Ollama => $"{baseUrl}/v1/chat/completions",

            // All others: baseUrl already ends with /v1
            _ => $"{baseUrl}/chat/completions"
        };
    }

    /// <summary>
    /// Sets auth headers based on provider type.
    /// </summary>
    private static void SetAuthHeaders(HttpRequestMessage request, ModelProviderConfig provider)
    {
        switch (provider.Type)
        {
            case ProviderType.Ollama:
            case ProviderType.LmStudio:
                // Local providers — no auth needed
                break;

            case ProviderType.OpenCode:
                // OpenCode may have an optional password
                if (!string.IsNullOrEmpty(provider.ApiKey))
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", provider.ApiKey);
                break;

            case ProviderType.Copilot:
                // GitHub Copilot uses Bearer token from OAuth
                if (!string.IsNullOrEmpty(provider.ApiKey))
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", provider.ApiKey);
                // Copilot-specific headers
                request.Headers.Add("editor-version", "GrimLens/1.0");
                request.Headers.Add("editor-plugin-version", "grimlens/1.0");
                break;

            case ProviderType.Codex:
                // Codex uses Bearer token from OAuth
                if (!string.IsNullOrEmpty(provider.ApiKey))
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", provider.ApiKey);
                break;

            default:
                // OpenAI-compatible: standard Bearer auth
                if (!string.IsNullOrEmpty(provider.ApiKey))
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", provider.ApiKey);
                break;
        }
    }

    /// <summary>
    /// Resolves the model ID. For LM Studio with ModelId="auto",
    /// discovers the currently loaded model.
    /// </summary>
    private async Task<string> ResolveModelId(ModelProviderConfig provider, CancellationToken ct)
    {
        if (provider.Type != ProviderType.LmStudio ||
            !string.Equals(provider.ModelId, "auto", StringComparison.OrdinalIgnoreCase))
        {
            return provider.ModelId;
        }

        // LM Studio auto-discovery: cache the result per BaseUrl
        if (_resolvedModelIds.TryGetValue(provider.BaseUrl, out var cached))
            return cached;

        var discovered = await DiscoverLmStudioModelAsync(provider.BaseUrl, ct);
        if (string.IsNullOrEmpty(discovered))
            throw new InvalidOperationException(
                $"LM Studio auto-discovery failed: no model loaded at {provider.BaseUrl}. " +
                "Load a model in LM Studio or set ModelId explicitly.");

        _resolvedModelIds[provider.BaseUrl] = discovered;
        return discovered;
    }

    private static JsonArray SerializeOpenAiMessages(List<ChatMessage> messages)
    {
        var array = new JsonArray();
        foreach (var msg in messages)
        {
            var obj = new JsonObject { ["role"] = msg.Role };

            if (msg.Role == "tool")
            {
                obj["content"] = msg.Content;
                obj["tool_call_id"] = msg.ToolCallId;
            }
            else if (msg.ToolCalls is { Count: > 0 })
            {
                // Assistant message with tool calls
                obj["content"] = msg.Content;
                var tcArray = new JsonArray();
                foreach (var tc in msg.ToolCalls)
                {
                    tcArray.Add(new JsonObject
                    {
                        ["id"] = tc.Id,
                        ["type"] = "function",
                        ["function"] = new JsonObject
                        {
                            ["name"] = tc.Function.Name,
                            ["arguments"] = tc.Function.Arguments
                        }
                    });
                }
                obj["tool_calls"] = tcArray;
            }
            else
            {
                obj["content"] = msg.Content;
            }

            array.Add(obj);
        }
        return array;
    }

    private static ChatResponse ParseOpenAiResponse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var choice = root.GetProperty("choices")[0];
        var message = choice.GetProperty("message");

        var result = new ChatResponse
        {
            FinishReason = choice.TryGetProperty("finish_reason", out var fr) ? fr.GetString() : null,
            Content = message.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.String
                ? c.GetString() ?? ""
                : ""
        };

        // Parse tool calls
        if (message.TryGetProperty("tool_calls", out var toolCalls) && toolCalls.ValueKind == JsonValueKind.Array)
        {
            result.ToolCalls = [];
            foreach (var tc in toolCalls.EnumerateArray())
            {
                var fn = tc.GetProperty("function");
                result.ToolCalls.Add(new ToolCall
                {
                    Id = tc.GetProperty("id").GetString() ?? "",
                    Type = "function",
                    Function = new ToolCallFunction
                    {
                        Name = fn.GetProperty("name").GetString() ?? "",
                        Arguments = fn.GetProperty("arguments").GetString() ?? "{}"
                    }
                });
            }
        }

        // Parse usage
        if (root.TryGetProperty("usage", out var usage))
        {
            result.Usage = new TokenUsage
            {
                PromptTokens = usage.TryGetProperty("prompt_tokens", out var pt) ? pt.GetInt32() : 0,
                CompletionTokens = usage.TryGetProperty("completion_tokens", out var ct2) ? ct2.GetInt32() : 0
            };
        }

        return result;
    }

    // ─── Anthropic path ─────────────────────────────────────────────────────

    private async Task<ChatResponse> AnthropicCompleteAsync(
        List<ChatMessage> messages,
        ModelProviderConfig provider,
        List<ToolDefinition>? tools,
        CancellationToken ct)
    {
        var baseUrl = provider.BaseUrl.TrimEnd('/');
        var url = $"{baseUrl}/v1/messages";

        // Separate system message from conversation
        string? systemPrompt = null;
        var conversationMessages = new List<ChatMessage>();
        foreach (var msg in messages)
        {
            if (msg.Role == "system")
            {
                systemPrompt = (systemPrompt == null) ? msg.Content : $"{systemPrompt}\n\n{msg.Content}";
            }
            else
            {
                conversationMessages.Add(msg);
            }
        }

        var body = new JsonObject
        {
            ["model"] = provider.ModelId,
            ["max_tokens"] = provider.MaxTokens,
            ["temperature"] = provider.Temperature,
            ["messages"] = SerializeAnthropicMessages(conversationMessages)
        };

        if (systemPrompt != null)
        {
            body["system"] = systemPrompt;
        }

        if (tools is { Count: > 0 })
        {
            body["tools"] = SerializeAnthropicTools(tools);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, url);
        request.Headers.Add("x-api-key", provider.ApiKey);
        request.Headers.Add("anthropic-version", "2023-06-01");
        request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(provider.Timeout);

        using var response = await _httpClient.SendAsync(request, timeoutCts.Token);
        var responseBody = await response.Content.ReadAsStringAsync(timeoutCts.Token);

        if (!response.IsSuccessStatusCode)
        {
            var safeBody = responseBody.Length > 500 ? responseBody[..500] + "..." : responseBody;
            throw new HttpRequestException(
                $"Anthropic API error {(int)response.StatusCode}: {safeBody}");
        }

        return ParseAnthropicResponse(responseBody);
    }

    private static JsonArray SerializeAnthropicMessages(List<ChatMessage> messages)
    {
        var array = new JsonArray();
        foreach (var msg in messages)
        {
            if (msg.Role == "tool")
            {
                // Anthropic uses tool_result content blocks
                array.Add(new JsonObject
                {
                    ["role"] = "user",
                    ["content"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["type"] = "tool_result",
                            ["tool_use_id"] = msg.ToolCallId,
                            ["content"] = msg.Content
                        }
                    }
                });
            }
            else if (msg.Role == "assistant" && msg.ToolCalls is { Count: > 0 })
            {
                // Assistant message with tool_use blocks
                var contentBlocks = new JsonArray();
                if (!string.IsNullOrEmpty(msg.Content))
                {
                    contentBlocks.Add(new JsonObject
                    {
                        ["type"] = "text",
                        ["text"] = msg.Content
                    });
                }
                foreach (var tc in msg.ToolCalls)
                {
                    contentBlocks.Add(new JsonObject
                    {
                        ["type"] = "tool_use",
                        ["id"] = tc.Id,
                        ["name"] = tc.Function.Name,
                        ["input"] = JsonNode.Parse(tc.Function.Arguments) ?? new JsonObject()
                    });
                }
                array.Add(new JsonObject
                {
                    ["role"] = "assistant",
                    ["content"] = contentBlocks
                });
            }
            else
            {
                array.Add(new JsonObject
                {
                    ["role"] = msg.Role,
                    ["content"] = msg.Content
                });
            }
        }
        return array;
    }

    private static JsonArray SerializeAnthropicTools(List<ToolDefinition> tools)
    {
        var array = new JsonArray();
        foreach (var tool in tools)
        {
            var obj = new JsonObject
            {
                ["name"] = tool.Function.Name,
                ["description"] = tool.Function.Description
            };
            if (tool.Function.Parameters.HasValue)
            {
                obj["input_schema"] = JsonNode.Parse(tool.Function.Parameters.Value.GetRawText());
            }
            else
            {
                obj["input_schema"] = new JsonObject { ["type"] = "object", ["properties"] = new JsonObject() };
            }
            array.Add(obj);
        }
        return array;
    }

    private static ChatResponse ParseAnthropicResponse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        var result = new ChatResponse
        {
            FinishReason = root.TryGetProperty("stop_reason", out var sr) ? sr.GetString() : null
        };

        // Parse content blocks
        if (root.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array)
        {
            var textParts = new List<string>();
            var toolCalls = new List<ToolCall>();

            foreach (var block in content.EnumerateArray())
            {
                var blockType = block.GetProperty("type").GetString();
                switch (blockType)
                {
                    case "text":
                        if (block.TryGetProperty("text", out var text))
                        {
                            textParts.Add(text.GetString() ?? "");
                        }
                        break;
                    case "tool_use":
                        toolCalls.Add(new ToolCall
                        {
                            Id = block.GetProperty("id").GetString() ?? "",
                            Type = "function",
                            Function = new ToolCallFunction
                            {
                                Name = block.GetProperty("name").GetString() ?? "",
                                Arguments = block.TryGetProperty("input", out var input)
                                    ? input.GetRawText()
                                    : "{}"
                            }
                        });
                        break;
                }
            }

            result.Content = string.Join("", textParts);
            if (toolCalls.Count > 0) result.ToolCalls = toolCalls;
        }

        // Parse usage
        if (root.TryGetProperty("usage", out var usage))
        {
            result.Usage = new TokenUsage
            {
                PromptTokens = usage.TryGetProperty("input_tokens", out var it) ? it.GetInt32() : 0,
                CompletionTokens = usage.TryGetProperty("output_tokens", out var ot) ? ot.GetInt32() : 0
            };
        }

        return result;
    }

    // ─── OpenCode local server API ───────────────────────────────────────
    // OpenCode exposes a dedicated session-based API (NOT OpenAI-compatible).
    // Flow: POST /session → create session → POST /session/{id}/message → parse parts.
    // Ported from RedTeamAgents' ChatClient.OpenCodeAsync.

    private async Task<ChatResponse> OpenCodeCompleteAsync(
        List<ChatMessage> messages,
        ModelProviderConfig provider,
        CancellationToken ct)
    {
        var baseUrl = provider.BaseUrl.TrimEnd('/');

        var sessionId = await CreateOpenCodeSessionAsync(baseUrl, provider, ct);

        // Separate system prompt from conversation
        var systemPrompt = string.Join("\n\n", messages
            .Where(m => m.Role == "system")
            .Select(m => m.Content));

        // Merge conversation messages into a single prompt
        var sb = new StringBuilder();
        foreach (var m in messages.Where(m => m.Role != "system"))
        {
            var label = m.Role == "assistant" ? "Assistant" : "User";
            sb.AppendLine($"[{label}]");
            sb.AppendLine(m.Content);
            sb.AppendLine();
        }
        if (sb.Length == 0)
        {
            sb.AppendLine("Hi");
        }

        var (providerId, modelId) = SplitOpenCodeModelId(provider);

        var messageBody = new Dictionary<string, object?>
        {
            ["system"] = string.IsNullOrEmpty(systemPrompt) ? null : systemPrompt,
            ["model"] = new { providerID = providerId, modelID = modelId },
            ["parts"] = new[] { new { type = "text", text = sb.ToString() } }
        };

        string msgJson;
        using (var msgResponse = await PostOpenCodeJsonAsync(
            $"{baseUrl}/session/{sessionId}/message", messageBody, provider, ct))
        {
            msgJson = await msgResponse.Content.ReadAsStringAsync(ct);
            if (!msgResponse.IsSuccessStatusCode)
            {
                // Retry once with a fresh session on 404/410
                if ((int)msgResponse.StatusCode is 404 or 410)
                {
                    sessionId = await CreateOpenCodeSessionAsync(baseUrl, provider, ct);
                    using var retryResponse = await PostOpenCodeJsonAsync(
                        $"{baseUrl}/session/{sessionId}/message", messageBody, provider, ct);
                    msgJson = await retryResponse.Content.ReadAsStringAsync(ct);
                    if (!retryResponse.IsSuccessStatusCode)
                    {
                        throw new HttpRequestException(
                            $"OpenCode API returned {(int)retryResponse.StatusCode}: {Truncate(msgJson)}");
                    }
                }
                else
                {
                    throw new HttpRequestException(
                        $"OpenCode API returned {(int)msgResponse.StatusCode}: {Truncate(msgJson)}");
                }
            }
        }

        var content = ParseOpenCodeResponse(msgJson);
        return new ChatResponse
        {
            Content = content,
            FinishReason = "stop"
        };
    }

    private async Task<string> CreateOpenCodeSessionAsync(
        string baseUrl, ModelProviderConfig provider, CancellationToken ct)
    {
        using var response = await PostOpenCodeJsonAsync(
            $"{baseUrl}/session", new { }, provider, ct);
        var json = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"OpenCode create session failed: {(int)response.StatusCode}. " +
                "Make sure the OpenCode server is running (opencode serve --port <port>). " +
                Truncate(json));
        }

        using var doc = JsonDocument.Parse(json);
        string sessionId = string.Empty;
        if (doc.RootElement.TryGetProperty("id", out var idProp))
        {
            sessionId = idProp.GetString() ?? string.Empty;
        }
        else if (doc.RootElement.TryGetProperty("session", out var sessionProp)
                 && sessionProp.TryGetProperty("id", out var innerIdProp))
        {
            sessionId = innerIdProp.GetString() ?? string.Empty;
        }

        if (string.IsNullOrEmpty(sessionId))
        {
            throw new InvalidOperationException(
                $"OpenCode session response has no 'id' field: {Truncate(json)}");
        }

        return sessionId;
    }

    private async Task<HttpResponseMessage> PostOpenCodeJsonAsync(
        string url, object body, ModelProviderConfig provider, CancellationToken ct)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(body, JsonOpts),
                Encoding.UTF8,
                "application/json")
        };

        if (!string.IsNullOrEmpty(provider.ApiKey))
        {
            var credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes($":{provider.ApiKey}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", credentials);
        }

        return await _httpClient.SendAsync(request, ct);
    }

    private static (string ProviderId, string ModelId) SplitOpenCodeModelId(ModelProviderConfig provider)
    {
        var raw = (provider.ModelId ?? string.Empty).Trim();
        if (raw.Length == 0)
            throw new InvalidOperationException(
                $"Provider '{provider.Name}' has no ModelId. Example: opencode/beam-free");

        var slash = raw.IndexOf('/');
        if (slash <= 0 || slash == raw.Length - 1)
            return ("opencode", raw);

        return (raw[..slash], raw[(slash + 1)..]);
    }

    private static string ParseOpenCodeResponse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            JsonElement partsElement = default;
            bool found = false;

            if (root.TryGetProperty("parts", out partsElement))
                found = true;
            else if (root.TryGetProperty("result", out var resultProp)
                     && resultProp.TryGetProperty("parts", out partsElement))
                found = true;
            else if (root.TryGetProperty("message", out var msgProp)
                     && msgProp.TryGetProperty("parts", out partsElement))
                found = true;

            if (found && partsElement.ValueKind == JsonValueKind.Array)
            {
                var sb = new StringBuilder();
                foreach (var part in partsElement.EnumerateArray())
                {
                    if (part.TryGetProperty("type", out var typeProp)
                        && typeProp.GetString() == "text"
                        && part.TryGetProperty("text", out var textVal))
                    {
                        sb.Append(textVal.GetString());
                    }
                }
                if (sb.Length > 0) return sb.ToString();
            }

            if (root.TryGetProperty("text", out var textProp))
                return textProp.GetString() ?? string.Empty;

            // OpenCode returns an error object inside the response body
            if (root.TryGetProperty("info", out var infoProp)
                && infoProp.TryGetProperty("error", out var infoError))
            {
                throw new InvalidOperationException(
                    "OpenCode model error: " + ExtractOpenCodeError(infoError));
            }

            if (root.TryGetProperty("error", out var errorProp))
            {
                throw new InvalidOperationException(
                    "OpenCode model error: " + ExtractOpenCodeError(errorProp));
            }
        }
        catch (JsonException)
        {
            // Fall through to raw return
        }

        return json.Length > 2000 ? json[..2000] + "..." : json;
    }

    private static string ExtractOpenCodeError(JsonElement errorElement)
    {
        if (errorElement.ValueKind == JsonValueKind.String)
            return errorElement.GetString() ?? "unknown error";

        if (errorElement.TryGetProperty("data", out var data)
            && data.ValueKind == JsonValueKind.Object
            && data.TryGetProperty("message", out var dataMessage))
        {
            return dataMessage.GetString() ?? "unknown error";
        }

        if (errorElement.TryGetProperty("message", out var msg))
            return msg.GetString() ?? "unknown error";

        return errorElement.GetRawText();
    }

    private static string Truncate(string value)
        => value.Length > 500 ? value[..500] + "..." : value;

    private async Task<ChatResponse> LlamaSharpCompleteAsync(
        List<ChatMessage> messages,
        ModelProviderConfig provider,
        CancellationToken ct)
    {
        var systemPrompt = string.Join("\n\n", messages
            .Where(m => m.Role == "system")
            .Select(m => m.Content));
        var text = await _localLlama.CompleteAsync(systemPrompt, messages, provider, ct);
        return new ChatResponse { Content = text, FinishReason = "stop" };
    }

    public void Dispose()
    {
        _httpClient.Dispose();
        _localLlama.Dispose();
    }
}
