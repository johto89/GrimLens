# GrimLens Agent Architecture

## Overview

The GrimLens Agent turns the scanner into an agent system that can:
- **Run standalone** as a normal CLI scan tool
- **Expose tools over MCP** so Claude / MCP-compatible agents can call in
- **Expose tools over a REST API** so any AI / system can call it over HTTP

## Build & Run

```bash
# Requires: .NET SDK
dotnet build

# Interactive mode
dotnet run

# Non-interactive scan (Harness pipeline: Graph + Semgrep + CodeQL + RetireJS + DepCheck + LLM)
dotnet run -- scan ./my-project

# MCP Server (stdin/stdout — for Claude Desktop)
dotnet run -- serve ./my-project --mcp

# REST Server (HTTP — for any AI client)
dotnet run -- serve ./my-project --rest --port 9100
```

## File layout

```
Scanner/Agent/
├── IAgentTool.cs              # Pluggable tool interface
├── ILlmBrain.cs               # AI-agnostic brain interface
├── ChatClientBrain.cs         # Adapter: IChatClient → ILlmBrain
├── GrimLensAgent.cs           # Orchestrator: think → tool call → result loop
├── VerificationAgent.cs       # Phase 2 adversarial verification
├── Tools/
│   ├── ReadSourceTool.cs      # Read source code (path-traversal protected)
│   ├── SearchPatternTool.cs   # Regex/text search across the project
│   ├── ListFilesTool.cs       # List project files
│   └── PatternLookupTool.cs   # Query the vulnerability pattern database
├── Server/
│   ├── McpToolServer.cs       # MCP protocol server (JSON-RPC, stdin/stdout)
│   ├── RestToolServer.cs      # REST API server (HTTP)
│   └── AgentServerFactory.cs  # Factory: create agent + start servers
└── README.md
```

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    GrimLensAgent                         │
│                   (Orchestrator)                         │
│                                                         │
│  ┌──────────────┐    ┌──────────────────────────────┐   │
│  │   ILlmBrain  │    │      IAgentTool[]            │   │
│  │  (any LLM)   │    │  read_source, search_code,   │   │
│  │              │    │  list_files, pattern_lookup   │   │
│  └──────┬───────┘    └──────────────┬───────────────┘   │
│         │                           │                    │
│         ▼                           ▼                    │
│    ThinkAsync()              ExecuteAsync()              │
│    (text or tool calls)      (tool results)              │
│         │                           │                    │
│         └───────────┬───────────────┘                    │
│                     ▼                                    │
│              Agent Loop                                  │
│         (think → call → result)                          │
│              max N iterations                            │
└───────────────────┬─────────────────────────────────────┘
                    │
         ┌──────────┼──────────┐
         ▼          ▼          ▼
    CLI (scan)   MCP Server  REST API
                 (stdin/out)  (HTTP)
```

## Interfaces

### ILlmBrain — AI-agnostic brain

```csharp
public interface ILlmBrain
{
    Task<BrainResponse> ThinkAsync(
        List<AgentMessage> messages,
        List<AgentToolSpec>? tools = null,
        CancellationToken ct = default);
}
```

Any LLM can implement it: OpenAI, Anthropic, Ollama, vLLM, etc.
`ChatClientBrain` is a ready-made adapter over the existing IChatClient system.

### IAgentTool — Pluggable tool

```csharp
public interface IAgentTool
{
    string Name { get; }
    string Description { get; }
    JsonElement ParameterSchema { get; }
    Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct = default);
}
```

To add a tool: implement the interface → register it with the agent. No agent code changes required.

## Using it from code

### Call a tool directly (no brain needed)

```csharp
var agent = AgentServerFactory.CreateAgent("/path/to/project");

// List tools
var specs = agent.GetToolSpecs();

// Call a tool
var args = JsonDocument.Parse("{\"pattern\": \"password\"}").RootElement;
var result = await agent.ExecuteToolAsync("search_code", args);
```

### Run the full agent loop (requires a brain)

```csharp
var brain = new ChatClientBrain(chatClient, provider);
var agent = AgentServerFactory.CreateAgent("/path/to/project", brain);

var result = await agent.RunAsync(
    systemPrompt: "You are a security reviewer",
    userMessage: "Check this project for SQL injection",
    ct);

Console.WriteLine(result.FinalText);
Console.WriteLine($"Iterations: {result.Iterations}");
```

## REST API Endpoints

```bash
# Health check
GET /health

# List tools + parameter schemas
GET /tools

# Execute a specific tool
POST /tools/{tool_name}
Body: { "file_path": "Program.cs", "start_line": 1, "end_line": 50 }

# Run the full agent (brain + tool loop)
POST /agent/run
Body: { "system": "system prompt", "user": "user message" }
```

## MCP Config (Claude Desktop)

```json
{
  "mcpServers": {
    "grimlens": {
      "command": "dotnet",
      "args": ["run", "--project", "/path/to/GrimLens", "--", "serve", "/path/to/target-project", "--mcp"]
    }
  }
}
```

Or, if already built:

```json
{
  "mcpServers": {
    "grimlens": {
      "command": "/path/to/grimlens",
      "args": ["serve", "/path/to/target-project", "--mcp"]
    }
  }
}
```

## Adding a new tool

1. Create a class implementing `IAgentTool`:

```csharp
public sealed class MyCustomTool : IAgentTool
{
    public string Name => "my_tool";
    public string Description => "What this tool does";
    public JsonElement ParameterSchema { get; } = JsonDocument.Parse("""
        { "type": "object", "properties": { ... } }
        """).RootElement;

    public async Task<string> ExecuteAsync(JsonElement arguments, CancellationToken ct)
    {
        // ... implementation
        return JsonSerializer.Serialize(new { result = "..." });
    }
}
```

2. Register it in `AgentServerFactory.CreateDefaultTools()`:

```csharp
tools.Add(new MyCustomTool());
```

## Adding a new brain (different LLM provider)

```csharp
public sealed class OllamaBrain : ILlmBrain
{
    public async Task<BrainResponse> ThinkAsync(
        List<AgentMessage> messages,
        List<AgentToolSpec>? tools,
        CancellationToken ct)
    {
        // Call the Ollama API, convert the response to BrainResponse
    }
}
```

## Verification Agent Modes

| Mode | Flag | Description |
|------|------|-------------|
| Batch | `UseAgentMode = false` (default) | The LLM receives code context inline and returns a verdict. Fast. |
| Agent | `UseAgentMode = true` | The LLM uses tools to read, search, and trace code itself. Slower but deeper. |
