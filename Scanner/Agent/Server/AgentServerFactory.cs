using OpenCodeReview.Scanner.Agent.Tools;

namespace OpenCodeReview.Scanner.Agent.Server;

/// <summary>
/// Factory that creates a GrimLensAgent with default tools, ready to expose over MCP or REST.
///
/// CLI usage:
///   // MCP mode (stdin/stdout — Claude calls in)
///   grimlens --serve-mcp /path/to/project
///
///   // REST mode (HTTP — any AI can call in)
///   grimlens --serve-rest /path/to/project --port 9100
/// </summary>
public static class AgentServerFactory
{
    /// <summary>
    /// Creates a GrimLensAgent with all built-in tools, scoped to the project directory.
    /// Brain = null → the agent only exposes tools (ExecuteToolAsync), no agent loop runs.
    /// Brain != null → exposes both tools and the full agent run.
    /// </summary>
    public static GrimLensAgent CreateAgent(string projectDirectory, ILlmBrain? brain = null)
    {
        var tools = CreateDefaultTools(projectDirectory);

        // If no brain, use a no-op brain that just returns tool descriptions
        var effectiveBrain = brain ?? new NoOpBrain();

        return new GrimLensAgent(effectiveBrain, tools);
    }

    /// <summary>
    /// Creates and runs the MCP Server (stdin/stdout).
    /// </summary>
    public static async Task RunMcpServerAsync(string projectDirectory, ILlmBrain? brain = null, CancellationToken ct = default)
    {
        var agent = CreateAgent(projectDirectory, brain);
        var server = new McpToolServer(agent);
        await server.RunAsync(ct);
    }

    /// <summary>
    /// Creates and runs the REST Server (HTTP).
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
/// No-op brain — use when you only want to expose tools without an agent loop.
/// RunAsync returns "No brain configured" if /agent/run is called.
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
