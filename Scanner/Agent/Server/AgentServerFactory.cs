using OpenCodeReview.Scanner.Agent.Tools;

namespace OpenCodeReview.Scanner.Agent.Server;

/// <summary>
/// Factory tạo GrimLensAgent với default tools, sẵn sàng expose qua MCP hoặc REST.
///
/// Usage trong CLI:
///   // MCP mode (stdin/stdout — Claude gọi vào)
///   grimlens --serve-mcp /path/to/project
///
///   // REST mode (HTTP — bất kỳ AI nào gọi vào)
///   grimlens --serve-rest /path/to/project --port 9100
/// </summary>
public static class AgentServerFactory
{
    /// <summary>
    /// Tạo GrimLensAgent với tất cả built-in tools, scoped vào project directory.
    /// Brain = null → agent chỉ expose tools (ExecuteToolAsync), không chạy agent loop.
    /// Brain != null → expose cả tools lẫn full agent run.
    /// </summary>
    public static GrimLensAgent CreateAgent(string projectDirectory, ILlmBrain? brain = null)
    {
        var tools = CreateDefaultTools(projectDirectory);

        // If no brain, use a no-op brain that just returns tool descriptions
        var effectiveBrain = brain ?? new NoOpBrain();

        return new GrimLensAgent(effectiveBrain, tools);
    }

    /// <summary>
    /// Tạo và chạy MCP Server (stdin/stdout).
    /// </summary>
    public static async Task RunMcpServerAsync(string projectDirectory, ILlmBrain? brain = null, CancellationToken ct = default)
    {
        var agent = CreateAgent(projectDirectory, brain);
        var server = new McpToolServer(agent);
        await server.RunAsync(ct);
    }

    /// <summary>
    /// Tạo và chạy REST Server (HTTP).
    /// </summary>
    public static async Task RunRestServerAsync(string projectDirectory, int port = 9100, ILlmBrain? brain = null, CancellationToken ct = default)
    {
        var agent = CreateAgent(projectDirectory, brain);
        using var server = new RestToolServer(agent, port);
        await server.RunAsync(ct);
    }

    private static List<IAgentTool> CreateDefaultTools(string projectDirectory)
    {
        var tools = new List<IAgentTool>
        {
            new ReadSourceTool(projectDirectory),
            new SearchCodeTool(projectDirectory),
            new ListFilesTool(projectDirectory)
        };

        // Pattern lookup — optional, fails gracefully if patterns.json not found
        try
        {
            var patternService = new Scanner.Core.PatternService();
            tools.Add(new PatternLookupTool(patternService));
        }
        catch { /* pattern service optional */ }

        return tools;
    }
}

/// <summary>
/// No-op brain — dùng khi chỉ muốn expose tools mà không cần agent loop.
/// RunAsync sẽ trả "No brain configured" nếu gọi /agent/run.
/// </summary>
internal sealed class NoOpBrain : ILlmBrain
{
    public Task<BrainResponse> ThinkAsync(
        List<AgentMessage> messages,
        List<AgentToolSpec>? tools = null,
        CancellationToken ct = default)
    {
        return Task.FromResult(new BrainResponse
        {
            TextContent = "[Error] No LLM brain configured. This server exposes tools only. " +
                          "To use agent mode, provide an ILlmBrain implementation."
        });
    }
}
