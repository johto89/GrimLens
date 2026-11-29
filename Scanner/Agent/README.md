# GrimLens Agent Architecture

## Overview

GrimLens Agent biến bộ scanner thành một hệ thống agent có thể:
- **Chạy độc lập** như CLI tool scan bình thường
- **Expose tools qua MCP** cho Claude / MCP-compatible agents gọi vào
- **Expose tools qua REST API** cho bất kỳ AI / hệ thống nào gọi qua HTTP

## Build & Run

```bash
# Yêu cầu: .NET 8 SDK
dotnet build

# Interactive mode
dotnet run

# Non-interactive scan
dotnet run -- scan ./my-project --scanner

# MCP Server (stdin/stdout — dùng cho Claude Desktop)
dotnet run -- serve ./my-project --mcp

# REST Server (HTTP — dùng cho bất kỳ AI nào)
dotnet run -- serve ./my-project --rest --port 9100
```

## Cấu trúc file

```
Scanner/Agent/
├── IAgentTool.cs              # Interface tool pluggable
├── ILlmBrain.cs               # Interface AI-agnostic (brain)
├── ChatClientBrain.cs          # Adapter: IChatClient → ILlmBrain
├── GrimLensAgent.cs            # Orchestrator: think → tool call → result loop
├── VerificationAgent.cs        # Phase 2 adversarial verification
├── Tools/
│   ├── ReadSourceTool.cs       # Đọc source code (path traversal protected)
│   ├── SearchPatternTool.cs    # Search regex/text xuyên project
│   ├── ListFilesTool.cs        # Liệt kê file project
│   └── PatternLookupTool.cs    # Query vulnerability patterns database
├── Server/
│   ├── McpToolServer.cs        # MCP protocol server (JSON-RPC, stdin/stdout)
│   ├── RestToolServer.cs       # REST API server (HTTP)
│   └── AgentServerFactory.cs   # Factory: tạo agent + khởi server
└── README.md
```

## Kiến trúc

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

Bất kỳ LLM nào đều implement được: OpenAI, Anthropic, Ollama, vLLM, v.v.
`ChatClientBrain` là adapter sẵn cho hệ thống IChatClient hiện có.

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

Tạo tool mới = implement interface → đăng ký vào agent. Không cần sửa code agent.

## Sử dụng từ code

### Gọi tool trực tiếp (không cần brain)

```csharp
var agent = AgentServerFactory.CreateAgent("/path/to/project");

// Liệt kê tools
var specs = agent.GetToolSpecs();

// Gọi tool
var args = JsonDocument.Parse("{\"pattern\": \"password\"}").RootElement;
var result = await agent.ExecuteToolAsync("search_code", args);
```

### Chạy full agent loop (cần brain)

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

# Run full agent (brain + tool loop)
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

Hoặc nếu đã build:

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

## Thêm tool mới

1. Tạo class implement `IAgentTool`:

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

2. Đăng ký trong `AgentServerFactory.CreateDefaultTools()`:

```csharp
tools.Add(new MyCustomTool());
```

## Thêm brain mới (LLM provider khác)

```csharp
public sealed class OllamaBrain : ILlmBrain
{
    public async Task<BrainResponse> ThinkAsync(
        List<AgentMessage> messages,
        List<AgentToolSpec>? tools,
        CancellationToken ct)
    {
        // Call Ollama API, convert response to BrainResponse
    }
}
```

## Verification Agent Modes

| Mode | Flag | Mô tả |
|------|------|--------|
| Batch | `UseAgentMode = false` (default) | LLM nhận code context inline, trả verdict. Nhanh. |
| Agent | `UseAgentMode = true` | LLM dùng tools tự đọc code, search, trace. Chậm hơn nhưng sâu hơn. |
