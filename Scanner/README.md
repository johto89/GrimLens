# GrimLens Scanner Module

Bộ scanner deterministic + AI agent cho GrimLens — hybrid code review tool.

## Tổng quan kiến trúc

```
Scanner/
├── Models/ScannerModels.cs          # Data models: ScannerFinding, ScannerReport, ...
├── Core/
│   ├── FileHelper.cs                # Duyệt file source code (loại bin/obj/node_modules)
│   ├── LanguageHelper.cs            # Nhận diện ngôn ngữ từ extension, comment syntax
│   ├── PatternService.cs            # Load & query patterns.json vulnerability database
│   └── SourceBeautifier.cs          # Format code snippet cho report (line numbers, highlight)
├── Engine/
│   ├── VulnerabilityScanner.cs      # Phase 1 core: regex pattern matching → ScannerFinding[]
│   └── SecretFileScanner.cs         # Phát hiện secret/credential trong file (API key, token, password)
├── Tools/
│   ├── RetireJsTool.cs              # Wrapper retire.js — scan JS vulnerable libraries
│   └── DependencyCheckTool.cs       # Wrapper OWASP Dependency-Check — scan NVD CVE
├── Report/
│   └── ScannerReportGenerator.cs    # Render HTML + JSON report từ scan results
├── Agent/
│   ├── IAgentTool.cs                # Interface tool pluggable
│   ├── ILlmBrain.cs                 # Interface AI-agnostic brain
│   ├── ChatClientBrain.cs           # Adapter: IChatClient → ILlmBrain
│   ├── GrimLensAgent.cs             # Orchestrator: think → tool call → result loop
│   ├── VerificationAgent.cs         # Phase 2 adversarial verification (batch/agent mode)
│   ├── Tools/
│   │   ├── ReadSourceTool.cs        # Đọc source code (path traversal protected)
│   │   ├── SearchPatternTool.cs     # Search regex/text xuyên project
│   │   ├── ListFilesTool.cs         # Liệt kê file project
│   │   └── PatternLookupTool.cs     # Query vulnerability patterns database
│   ├── Server/
│   │   ├── McpToolServer.cs         # MCP protocol (JSON-RPC, stdin/stdout)
│   │   ├── RestToolServer.cs        # REST API (HTTP)
│   │   └── AgentServerFactory.cs    # Factory: tạo agent + khởi server
│   └── README.md                    # Docs chi tiết Agent architecture + API
├── UnifiedScanner.cs                # Orchestrator chính: chạy toàn bộ pipeline
└── patterns.json                    # Vulnerability pattern database (~700+ patterns)
```

## Pipeline 2 pha

```
┌──────────────────────────── Phase 1: Deterministic ──────────────────────────┐
│                                                                              │
│  Source Files ──→ VulnerabilityScanner ──→ ScannerFinding[]                  │
│                  (regex patterns.json)                                        │
│                                                                              │
│  Source Files ──→ SecretFileScanner ──→ ScannerFinding[]                     │
│                  (secret/credential detection)                               │
│                                                                              │
│  package.json ──→ RetireJsTool ──→ ScannerFinding[]                         │
│                  (JS vulnerable libraries)                                   │
│                                                                              │
│  pom.xml/etc ──→ DependencyCheckTool ──→ ScannerFinding[]                   │
│                  (NVD CVE lookup)                                             │
│                                                                              │
│  Merge ──→ JSON + HTML Report                                                │
└──────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌──────────────────────── Phase 2: AI Verification ────────────────────────────┐
│                                                                              │
│  ScannerFinding[] ──→ VerificationAgent ──→ Verified/Dismissed findings      │
│                                                                              │
│  Batch mode: LLM nhận code context inline, verdict nhanh                     │
│  Agent mode: LLM dùng tools (read, search, trace) verification sâu          │
│                                                                              │
│  Output: Final Report (loại false positive, giữ true positive)               │
└──────────────────────────────────────────────────────────────────────────────┘
```

## Build & Run

```bash
# Yêu cầu: .NET 8 SDK
dotnet build

# Scan project (interactive CLI)
dotnet run
> scan ./target-project --scanner

# Scan trực tiếp (non-interactive)
dotnet run -- scan ./target-project --scanner

# MCP Server cho Claude Desktop
dotnet run -- serve ./target-project --mcp

# REST API Server cho bất kỳ AI nào
dotnet run -- serve ./target-project --rest --port 9100
```

## Thành phần chi tiết

### Models — `ScannerModels.cs`

```csharp
// Finding từ scanner
public class ScannerFinding
{
    public string RuleId { get; set; }         // Pattern ID (VN-CSHARP-001, ...)
    public string RuleName { get; set; }       // Tên rule
    public string Severity { get; set; }       // Critical, High, Medium, Low, Info
    public string FilePath { get; set; }       // File chứa finding
    public int LineNumber { get; set; }        // Dòng code
    public string CodeSnippet { get; set; }    // Đoạn code match
    public string Description { get; set; }    // Mô tả lỗ hổng
    public string Recommendation { get; set; } // Cách fix
    public string? CweId { get; set; }         // CWE mapping
    public string Language { get; set; }       // Ngôn ngữ source
    public string Source { get; set; }         // "pattern" | "retire.js" | "dependency-check" | "secret"
}

// Report tổng
public class ScannerReport
{
    public string ProjectPath { get; set; }
    public DateTime ScanTime { get; set; }
    public List<ScannerFinding> Findings { get; set; }
    public ScannerStatistics Statistics { get; set; }
    public Dictionary<string, int> LanguageBreakdown { get; set; }
}
```

### Core — Tiện ích nền

| File | Chức năng |
|------|-----------|
| `FileHelper.cs` | `GetSourceCodeFiles()` — duyệt file, bỏ bin/obj/node_modules/.git. `ReadFileContent()` — đọc file an toàn. |
| `LanguageHelper.cs` | Map extension → ngôn ngữ (.cs→C#, .py→Python, ...). Lấy comment syntax theo ngôn ngữ. |
| `PatternService.cs` | Load `patterns.json`, query theo language/severity/keyword. |
| `SourceBeautifier.cs` | Format code snippet: đánh số dòng, highlight dòng match, cắt context window. |

### Engine — Scanner core

| File | Chức năng |
|------|-----------|
| `VulnerabilityScanner.cs` | Regex matching từ patterns.json. Hỗ trợ multi-language, context-aware (loại comment/string). ~839 LOC. |
| `SecretFileScanner.cs` | Detect hardcoded secrets: API key, token, password, private key. Entropy analysis cho random string detection. |

### Tools — External tool wrappers

| File | Chức năng |
|------|-----------|
| `RetireJsTool.cs` | Wrapper `retire.js` CLI — scan package.json/bower.json cho vulnerable JS libraries. Auto-detect `IsAvailable()`. |
| `DependencyCheckTool.cs` | Wrapper OWASP Dependency-Check — NVD CVE lookup. `SkipNvdUpdate = true` mặc định (offline-first). |

### Report — Render kết quả

`ScannerReportGenerator.cs` — Tạo:
- **JSON report**: structured data cho CI/CD pipeline
- **HTML report**: dark theme, sortable table, severity badges, expandable code snippets

### UnifiedScanner — Orchestrator

```csharp
public class UnifiedScanner
{
    // Chạy full pipeline Phase 1
    public async Task<ScannerReport> ScanAsync(string projectPath, ScanOptions options, CancellationToken ct);
}
```

Tự động:
1. Duyệt file source → `FileHelper`
2. Chạy `VulnerabilityScanner` (regex patterns)
3. Chạy `SecretFileScanner` (secrets/credentials)
4. Chạy `RetireJsTool` nếu `IsAvailable()` + có package.json
5. Chạy `DependencyCheckTool` nếu `IsAvailable()`
6. Merge findings → dedup → sort by severity
7. Render JSON + HTML report

### Agent — AI verification layer

Xem chi tiết: [`Agent/README.md`](Agent/README.md)

Tóm tắt:
- **ILlmBrain** + **IAgentTool**: Pluggable AI + pluggable tools
- **GrimLensAgent**: Think → tool call → result loop (max N iterations)
- **VerificationAgent**: Dùng LLM verify Phase 1 findings — loại false positive
- **MCP Server**: Cho Claude Desktop gọi vào (JSON-RPC stdin/stdout)
- **REST Server**: Cho bất kỳ AI/hệ thống nào gọi qua HTTP

### patterns.json — Vulnerability database

~700+ pattern rules, cấu trúc:

```json
{
  "pattern_id": "VN-CSHARP-SQL-001",
  "name": "SQL Injection - String Concatenation",
  "language": "C#",
  "severity": "Critical",
  "regex": "\".*\\+.*\\b(command|query|sql)\\b.*\"",
  "description": "...",
  "recommendation": "Use parameterized queries",
  "cwe": "CWE-89"
}
```

Hỗ trợ ngôn ngữ: C#, Java, Python, JavaScript/TypeScript, PHP, Go, Ruby, Rust, C/C++, Kotlin, Swift, SQL, YAML.

## Dependency

Scanner module phụ thuộc:
- `Services/IChatClient.cs` — Interface LLM client (Phase 2)
- `Models/ScanOptions.cs` — Cấu hình scan
- `Models/ModelProviderConfig.cs` — Cấu hình LLM provider

External tools (optional, auto-detect):
- `retire.js` — `npm install -g retire` (scan JS libs)
- `dependency-check` — OWASP Dependency-Check CLI (scan NVD CVE)
- `semgrep` — Semgrep CLI (nếu có tool wrapper)

## Mở rộng

### Thêm pattern mới

Thêm vào `patterns.json`:

```json
{
  "pattern_id": "VN-PYTHON-CMD-999",
  "name": "Command Injection via subprocess",
  "language": "Python",
  "severity": "Critical",
  "regex": "subprocess\\.(call|run|Popen)\\(.*shell\\s*=\\s*True",
  "description": "Using shell=True with user input enables command injection",
  "recommendation": "Pass command as list without shell=True",
  "cwe": "CWE-78"
}
```

### Thêm agent tool mới

Implement `IAgentTool` → đăng ký trong `AgentServerFactory.CreateDefaultTools()`. Chi tiết: `Agent/README.md`.

### Thêm LLM provider mới

Implement `ILlmBrain` → pass vào `VerificationAgent` hoặc `AgentServerFactory.CreateAgent()`. Chi tiết: `Agent/README.md`.
