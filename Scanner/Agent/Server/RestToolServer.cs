using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenCodeReview.Scanner.Agent.Server;

/// <summary>
/// REST API Server — HTTP endpoints for any system to call GrimLens tools.
///
/// Endpoints:
///   GET  /tools           → list of tools + schema
///   POST /tools/{name}    → call a tool, body = JSON arguments
///   POST /agent/run       → run the full agent (brain + tools loop)
///   GET  /health          → health check
///
/// Usage:
///   var server = new RestToolServer(agent, port: 9100);
///   await server.RunAsync(ct);
///
/// Called by an external AI:
///   curl http://localhost:9100/tools
///   curl -X POST http://localhost:9100/tools/read_source -d '{"file_path":"Program.cs"}'
///   curl -X POST http://localhost:9100/agent/run -d '{"system":"...","user":"..."}'
/// </summary>
public sealed class RestToolServer : IDisposable
{
    private readonly GrimLensAgent _agent;
    private readonly HttpListener _listener;
    private readonly int _port;

    public RestToolServer(GrimLensAgent agent, int port = 9100)
    {
        _agent = agent;
        _port = port;
        _listener = new HttpListener();
        _listener.Prefixes.Add($"http://+:{port}/");
    }

    /// <summary>
    /// Run the HTTP server — blocks until cancelled.
    /// </summary>
    public async Task RunAsync(CancellationToken ct = default)
    {
        try
        {
            _listener.Start();
        }
        catch (HttpListenerException)
        {
            // Fallback to localhost-only if permission denied
            _listener.Prefixes.Clear();
            _listener.Prefixes.Add($"http://localhost:{_port}/");
            _listener.Start();
        }

        Console.Error.WriteLine($"[REST] GrimLens Tool Server running on http://localhost:{_port}");
        Console.Error.WriteLine($"[REST] {_agent.AvailableTools.Count} tools registered");
        Console.Error.WriteLine($"[REST] Endpoints: GET /tools, POST /tools/{{name}}, POST /agent/run, GET /health");

        using var reg = ct.Register(() => _listener.Stop());

        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext context;
            try
            {
                context = await _listener.GetContextAsync();
            }
            catch (HttpListenerException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            // Fire and forget — handle each request independently
            _ = HandleRequestAsync(context, ct);
        }
    }

    private async Task HandleRequestAsync(HttpListenerContext context, CancellationToken ct)
    {
        var request = context.Request;
        var response = context.Response;

        // CORS headers
        response.Headers.Add("Access-Control-Allow-Origin", "*");
        response.Headers.Add("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        response.Headers.Add("Access-Control-Allow-Headers", "Content-Type, Authorization");

        if (request.HttpMethod == "OPTIONS")
        {
            response.StatusCode = 204;
            response.Close();
            return;
        }

        try
        {
            var path = request.Url?.AbsolutePath?.TrimEnd('/') ?? "";

            var result = (request.HttpMethod, path) switch
            {
                ("GET", "/health") => HandleHealth(),
                ("GET", "/tools") => HandleListTools(),
                ("POST", _) when path.StartsWith("/tools/") => await HandleToolCallAsync(path[7..], request, ct),
                ("POST", "/agent/run") => await HandleAgentRunAsync(request, ct),
                _ => (StatusCode: 404, Body: new { error = "Not found", endpoints = new[] {
                    "GET /health", "GET /tools", "POST /tools/{name}", "POST /agent/run" } })
            };

            await WriteJsonResponseAsync(response, result.StatusCode, result.Body);
        }
        catch (Exception ex)
        {
            await WriteJsonResponseAsync(response, 500, new { error = ex.Message });
        }
    }

    private (int StatusCode, object Body) HandleHealth()
    {
        return (200, new
        {
            status = "ok",
            server = "grimlens-agent",
            tools_count = _agent.AvailableTools.Count,
            tools = _agent.AvailableTools.ToList()
        });
    }

    private (int StatusCode, object Body) HandleListTools()
    {
        var specs = _agent.GetToolSpecs();
        var tools = specs.Select(s =>
        {
            JsonElement schema;
            try { schema = JsonDocument.Parse(s.ParameterSchemaJson).RootElement; }
            catch { schema = JsonDocument.Parse("{}").RootElement; }

            return new ToolInfo
            {
                Name = s.Name,
                Description = s.Description,
                Parameters = schema
            };
        }).ToList();

        return (200, new { tools });
    }

    private async Task<(int StatusCode, object Body)> HandleToolCallAsync(
        string toolName, HttpListenerRequest request, CancellationToken ct)
    {
        JsonElement arguments;
        try
        {
            using var reader = new StreamReader(request.InputStream, Encoding.UTF8);
            var body = await reader.ReadToEndAsync(ct);
            arguments = string.IsNullOrWhiteSpace(body)
                ? JsonDocument.Parse("{}").RootElement
                : JsonDocument.Parse(body).RootElement;
        }
        catch (JsonException ex)
        {
            return (400, new { error = $"Invalid JSON body: {ex.Message}" });
        }

        if (!_agent.AvailableTools.Contains(toolName))
        {
            return (404, new
            {
                error = $"Unknown tool: {toolName}",
                available_tools = _agent.AvailableTools.ToList()
            });
        }

        var result = await _agent.ExecuteToolAsync(toolName, arguments, ct);

        // Parse result to return as structured JSON if possible
        try
        {
            var parsed = JsonDocument.Parse(result).RootElement;
            return (200, parsed);
        }
        catch
        {
            return (200, new { result });
        }
    }

    private async Task<(int StatusCode, object Body)> HandleAgentRunAsync(
        HttpListenerRequest request, CancellationToken ct)
    {
        JsonElement body;
        try
        {
            using var reader = new StreamReader(request.InputStream, Encoding.UTF8);
            var raw = await reader.ReadToEndAsync(ct);
            body = JsonDocument.Parse(raw).RootElement;
        }
        catch (JsonException ex)
        {
            return (400, new { error = $"Invalid JSON: {ex.Message}" });
        }

        var systemPrompt = body.TryGetProperty("system", out var s) ? s.GetString() ?? "" : "";
        var userMessage = body.TryGetProperty("user", out var u) ? u.GetString() ?? "" : "";

        if (string.IsNullOrWhiteSpace(userMessage))
        {
            return (400, new { error = "Missing 'user' field in request body" });
        }

        var agentResult = await _agent.RunAsync(systemPrompt, userMessage, ct);

        return (200, new
        {
            success = agentResult.Success,
            response = agentResult.FinalText,
            iterations = agentResult.Iterations,
            tool_calls = agentResult.ToolCalls.Select(tc => new
            {
                iteration = tc.Iteration,
                tool = tc.ToolName,
                success = tc.Success
            }).ToList()
        });
    }

    private static async Task WriteJsonResponseAsync(HttpListenerResponse response, int statusCode, object body)
    {
        response.StatusCode = statusCode;
        response.ContentType = "application/json; charset=utf-8";

        var json = body is JsonElement element
            ? element.GetRawText()
            : JsonSerializer.Serialize(body, SerializerOptions);

        var bytes = Encoding.UTF8.GetBytes(json);
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes);
        response.Close();
    }

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    public void Dispose()
    {
        _listener.Close();
    }
}

internal sealed class ToolInfo
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("description")]
    public string Description { get; set; } = "";

    [JsonPropertyName("parameters")]
    public JsonElement Parameters { get; set; }
}
