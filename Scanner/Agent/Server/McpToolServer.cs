using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenCodeReview.Scanner.Agent.Server;

/// <summary>
/// MCP (Model Context Protocol) Server — JSON-RPC over stdin/stdout.
///
/// Cho phép Claude, MCP-compatible agents, hoặc bất kỳ client nào gọi vào
/// GrimLens tools qua chuẩn MCP.
///
/// Usage:
///   var server = new McpToolServer(agent);
///   await server.RunAsync(ct);  // blocks, reads stdin, writes stdout
///
/// Protocol: JSON-RPC 2.0
///   - tools/list → danh sách tools
///   - tools/call → gọi tool
///   - initialize → handshake
///   - notifications/initialized → ack
/// </summary>
public sealed class McpToolServer
{
    private readonly GrimLensAgent _agent;
    private readonly string _serverName;
    private readonly string _serverVersion;

    public McpToolServer(GrimLensAgent agent, string serverName = "grimlens", string serverVersion = "1.0.0")
    {
        _agent = agent;
        _serverName = serverName;
        _serverVersion = serverVersion;
    }

    /// <summary>
    /// Run the MCP server — blocks reading stdin, writes responses to stdout.
    /// </summary>
    public async Task RunAsync(CancellationToken ct = default)
    {
        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        using var reader = new StreamReader(stdin, Encoding.UTF8);
        using var writer = new StreamWriter(stdout, new UTF8Encoding(false)) { AutoFlush = true };

        // Redirect Console.Error for logging (keep stdout clean for JSON-RPC)
        await Console.Error.WriteLineAsync($"[MCP] GrimLens Tool Server started — {_agent.AvailableTools.Count} tools registered");

        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct);
            if (line == null) break; // EOF
            if (string.IsNullOrWhiteSpace(line)) continue;

            try
            {
                var request = JsonSerializer.Deserialize<JsonRpcRequest>(line);
                if (request == null) continue;

                var response = await HandleRequestAsync(request, ct);
                if (response != null)
                {
                    var json = JsonSerializer.Serialize(response, SerializerOptions);
                    await writer.WriteLineAsync(json);
                }
            }
            catch (Exception ex)
            {
                await Console.Error.WriteLineAsync($"[MCP] Error: {ex.Message}");
                // Try to send error response
                var errorResponse = new JsonRpcResponse
                {
                    Id = null,
                    Error = new JsonRpcError { Code = -32603, Message = ex.Message }
                };
                var errorJson = JsonSerializer.Serialize(errorResponse, SerializerOptions);
                await writer.WriteLineAsync(errorJson);
            }
        }

        await Console.Error.WriteLineAsync("[MCP] Server stopped");
    }

    private async Task<JsonRpcResponse?> HandleRequestAsync(JsonRpcRequest request, CancellationToken ct)
    {
        return request.Method switch
        {
            "initialize" => HandleInitialize(request),
            "notifications/initialized" => null, // notification, no response
            "tools/list" => HandleToolsList(request),
            "tools/call" => await HandleToolCallAsync(request, ct),
            "ping" => new JsonRpcResponse { Id = request.Id, Result = JsonDocument.Parse("{}").RootElement },
            _ => new JsonRpcResponse
            {
                Id = request.Id,
                Error = new JsonRpcError { Code = -32601, Message = $"Method not found: {request.Method}" }
            }
        };
    }

    private JsonRpcResponse HandleInitialize(JsonRpcRequest request)
    {
        var result = new
        {
            protocolVersion = "2024-11-05",
            capabilities = new
            {
                tools = new { listChanged = false }
            },
            serverInfo = new
            {
                name = _serverName,
                version = _serverVersion
            }
        };

        return new JsonRpcResponse
        {
            Id = request.Id,
            Result = JsonSerializer.SerializeToElement(result)
        };
    }

    private JsonRpcResponse HandleToolsList(JsonRpcRequest request)
    {
        var specs = _agent.GetToolSpecs();
        var tools = specs.Select(s =>
        {
            JsonElement schema;
            try { schema = JsonDocument.Parse(s.ParameterSchemaJson).RootElement; }
            catch { schema = JsonDocument.Parse("{}").RootElement; }

            return new
            {
                name = s.Name,
                description = s.Description,
                inputSchema = schema
            };
        }).ToList();

        var result = new { tools };
        return new JsonRpcResponse
        {
            Id = request.Id,
            Result = JsonSerializer.SerializeToElement(result)
        };
    }

    private async Task<JsonRpcResponse> HandleToolCallAsync(JsonRpcRequest request, CancellationToken ct)
    {
        if (request.Params == null)
        {
            return new JsonRpcResponse
            {
                Id = request.Id,
                Error = new JsonRpcError { Code = -32602, Message = "Missing params" }
            };
        }

        string toolName;
        JsonElement arguments;

        try
        {
            var paramsElement = request.Params.Value;
            toolName = paramsElement.GetProperty("name").GetString() ?? "";
            arguments = paramsElement.TryGetProperty("arguments", out var args)
                ? args
                : JsonDocument.Parse("{}").RootElement;
        }
        catch
        {
            return new JsonRpcResponse
            {
                Id = request.Id,
                Error = new JsonRpcError { Code = -32602, Message = "Invalid params: expected {name, arguments}" }
            };
        }

        var toolResult = await _agent.ExecuteToolAsync(toolName, arguments, ct);

        var content = new[]
        {
            new { type = "text", text = toolResult }
        };

        var result = new { content };
        return new JsonRpcResponse
        {
            Id = request.Id,
            Result = JsonSerializer.SerializeToElement(result)
        };
    }

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };
}

#region JSON-RPC Models

internal sealed class JsonRpcRequest
{
    [JsonPropertyName("jsonrpc")]
    public string? JsonRpc { get; set; }

    [JsonPropertyName("id")]
    public JsonElement? Id { get; set; }

    [JsonPropertyName("method")]
    public string Method { get; set; } = "";

    [JsonPropertyName("params")]
    public JsonElement? Params { get; set; }
}

internal sealed class JsonRpcResponse
{
    [JsonPropertyName("jsonrpc")]
    public string JsonRpc { get; set; } = "2.0";

    [JsonPropertyName("id")]
    public JsonElement? Id { get; set; }

    [JsonPropertyName("result")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement Result { get; set; }

    [JsonPropertyName("error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public JsonRpcError? Error { get; set; }
}

internal sealed class JsonRpcError
{
    [JsonPropertyName("code")]
    public int Code { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = "";
}

#endregion
