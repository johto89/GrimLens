# GrimLens Scanner Module

Deterministic scanner + AI agent for GrimLens — a hybrid code review tool.

## Architecture overview

```
Scanner/
├── Models/ScannerModels.cs          # Data models: ScannerFinding, ScannerReport, ...
├── Core/
│   ├── FileHelper.cs                # Source file walker (excludes bin/obj/node_modules)
│   ├── LanguageHelper.cs            # Language detection from extension, comment syntax
│   ├── PatternService.cs            # Load & query the patterns.json vulnerability database
│   └── SourceBeautifier.cs          # Format code snippets for reports (line numbers, highlight)
├── Engine/
│   ├── VulnerabilityScanner.cs      # Phase 1 core: regex pattern matching → ScannerFinding[]
│   └── SecretFileScanner.cs         # Secret/credential detection (API keys, tokens, passwords)
├── Tools/
│   ├── RetireJsTool.cs              # Wrapper for retire.js — vulnerable JS library scan
│   └── DependencyCheckTool.cs       # Wrapper for OWASP Dependency-Check — NVD CVE scan
├── Report/
│   └── ScannerReportGenerator.cs    # Render HTML + JSON reports from scan results
├── Agent/
│   ├── IAgentTool.cs                # Pluggable tool interface
│   ├── ILlmBrain.cs                 # AI-agnostic brain interface
│   ├── ChatClientBrain.cs           # Adapter: IChatClient → ILlmBrain
│   ├── GrimLensAgent.cs             # Orchestrator: think → tool call → result loop
│   ├── VerificationAgent.cs         # Phase 2 adversarial verification (batch/agent mode)
│   ├── Tools/
│   │   ├── ReadSourceTool.cs        # Read source code (path-traversal protected)
│   │   ├── SearchPatternTool.cs     # Regex/text search across the project
│   │   ├── ListFilesTool.cs         # List project files
│   │   └── PatternLookupTool.cs     # Query the vulnerability pattern database
│   ├── Server/
│   │   ├── McpToolServer.cs         # MCP protocol (JSON-RPC, stdin/stdout)
│   │   ├── RestToolServer.cs        # REST API (HTTP)
│   │   └── AgentServerFactory.cs    # Factory: create agent + start servers
│   └── README.md                    # Detailed Agent architecture + API docs
├── UnifiedScanner.cs                # Main orchestrator: runs the full pipeline
└── patterns.json                    # Vulnerability pattern database (~700+ patterns)
```

## Two-phase pipeline

```
┌──────────────────────────── Phase 1: Deterministic ──────────────────────────┐
│                                                                              │
│  Source Files ──→ VulnerabilityScanner ──→ ScannerFinding[]                  │
│                  (regex patterns.json)                                      │
│                                                                              │
│  Source Files ──→ SecretFileScanner ──→ ScannerFinding[]                    │
│                  (secret/credential detection)                              │
│                                                                              │
│  package.json ──→ RetireJsTool ──→ ScannerFinding[]                         │
│                  (JS vulnerable libraries)                                  │
│                                                                              │
│  pom.xml/etc ──→ DependencyCheckTool ──→ ScannerFinding[]                   │
│                  (NVD CVE lookup)                                            │
│                                                                              │
│  Merge ──→ JSON + HTML Report                                               │
└──────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌──────────────────────── Phase 2: AI Verification ────────────────────────────┐
│                                                                              │
│  ScannerFinding[] ──→ VerificationAgent ──→ Verified/Dismissed findings      │
│                                                                              │
│  Batch mode: LLM receives code context inline, fast verdict                  │
│  Agent mode: LLM uses tools (read, search, trace) for deep verification     │
│                                                                              │
│  Output: Final Report (drops false positives, keeps true positives)          │
└──────────────────────────────────────────────────────────────────────────────┘
```

## Build & Run

```bash
# Requires: .NET SDK
dotnet build

# Scan a project (interactive CLI)
dotnet run
> scan the source code in ./target-project for security issues
> scan ./target-project

# Direct scan (non-interactive)
dotnet run -- scan ./target-project --no-semgrep --no-graph

# MCP Server for Claude Desktop
dotnet run -- serve ./target-project --mcp

# REST API Server for any AI client
dotnet run -- serve ./target-project --rest --port 9100
```

## Components in detail

### Models — `ScannerModels.cs`

```csharp
// A finding produced by a scanner
public class ScannerFinding
{
    public string RuleId { get; set; }         // Pattern ID (GL-CSHARP-001, ...)
    public string RuleName { get; set; }       // Rule name
    public string Severity { get; set; }       // Critical, High, Medium, Low, Info
    public string FilePath { get; set; }       // File containing the finding
    public int LineNumber { get; set; }        // Code line
    public string CodeSnippet { get; set; }    // Matched code snippet
    public string Description { get; set; }    // Vulnerability description
    public string Recommendation { get; set; } // How to fix
    public string? CweId { get; set; }         // CWE mapping
    public string Language { get; set; }       // Source language
    public string Source { get; set; }         // "pattern" | "retire.js" | "dependency-check" | "secret"
}

// Aggregate report
public class ScannerReport
{
    public string ProjectPath { get; set; }
    public DateTime ScanTime { get; set; }
    public List<ScannerFinding> Findings { get; set; }
    public ScannerStatistics Statistics { get; set; }
    public Dictionary<string, int> LanguageBreakdown { get; set; }
}
```

### Core — shared utilities

| File | Function |
|------|----------|
| `FileHelper.cs` | `GetSourceCodeFiles()` — walks files, skips bin/obj/node_modules/.git. `ReadFileContent()` — safe file reads. |
| `LanguageHelper.cs` | Maps extensions → languages (.cs→C#, .py→Python, ...). Comment syntax per language. |
| `PatternService.cs` | Loads `patterns.json`, queries by language/severity/keyword. |
| `SourceBeautifier.cs` | Formats code snippets: line numbers, matched-line highlight, context window slicing. |

### Engine — scanner core

| File | Function |
|------|----------|
| `VulnerabilityScanner.cs` | Regex matching from patterns.json. Multi-language, context-aware (skips comments/strings). ~839 LOC. |
| `SecretFileScanner.cs` | Detects hardcoded secrets: API keys, tokens, passwords, private keys. Entropy analysis for random-string detection. |

### Tools — external tool wrappers

| File | Function |
|------|----------|
| `RetireJsTool.cs` | Wrapper for the `retire.js` CLI — scans package.json/bower.json for vulnerable JS libraries. Auto-detect via `IsAvailable()`. |
| `DependencyCheckTool.cs` | Wrapper for OWASP Dependency-Check — NVD CVE lookup. `SkipNvdUpdate = true` by default (offline-first). |

### Report — output rendering

`ScannerReportGenerator.cs` produces:
- **JSON report**: structured data for CI/CD pipelines
- **HTML report**: dark theme, sortable table, severity badges, expandable code snippets

### UnifiedScanner — orchestrator

```csharp
public class UnifiedScanner
{
    // Run the full Phase 1 pipeline
    public async Task<ScannerReport> ScanAsync(string projectPath, ScanOptions options, CancellationToken ct);
}
```

Automatically:
1. Walk source files → `FileHelper`
2. Run `VulnerabilityScanner` (regex patterns)
3. Run `SecretFileScanner` (secrets/credentials)
4. Run `RetireJsTool` if `IsAvailable()` + package.json present
5. Run `DependencyCheckTool` if `IsAvailable()`
6. Merge findings → dedup → sort by severity
7. Render JSON + HTML reports

### Agent — AI verification layer

See details: [`Agent/README.md`](Agent/README.md)

Summary:
- **ILlmBrain** + **IAgentTool**: pluggable AI + pluggable tools
- **GrimLensAgent**: think → tool call → result loop (max N iterations)
- **VerificationAgent**: uses an LLM to verify Phase 1 findings — removes false positives
- **MCP Server**: called by Claude Desktop (JSON-RPC over stdin/stdout)
- **REST Server**: callable by any AI/system over HTTP

### patterns.json — vulnerability database

~700+ pattern rules, structured as:

```json
{
  "Type": "SQL Injection - String Concatenation",
  "Severity": "Critical",
  "Description": "Detection of SQL injection vulnerabilities arising from string concatenation in database queries.",
  "SupportedLanguages": ["csharp"],
  "Patterns": [
    "\".*\\+.*\\b(command|query|sql)\\b.*\""
  ],
  "Whitelist": [
    "parameterized|SqlParameter|@param"
  ]
}
```

Supported languages: C#, Java, Python, JavaScript/TypeScript, PHP, Go, Ruby, Rust, C/C++, Kotlin, Swift, SQL, YAML.

## Dependencies

The Scanner module depends on:
- `Services/IChatClient.cs` — LLM client interface (Phase 2)
- `Models/ScanOptions.cs` — scan configuration
- `Models/ModelProviderConfig.cs` — LLM provider configuration

External tools (optional, auto-detected):
- `retire.js` — `npm install -g retire` (JS library scan)
- `dependency-check` — OWASP Dependency-Check CLI (NVD CVE scan)
- `semgrep` — Semgrep CLI (if the tool wrapper is present)

## Extending

### Adding a new pattern

Append to `patterns.json`:

```json
{
  "pattern_id": "GL-PYTHON-CMD-999",
  "name": "Command Injection via subprocess",
  "language": "Python",
  "severity": "Critical",
  "regex": "subprocess\\.(call|run|Popen)\\(.*shell\\s*=\\s*True",
  "description": "Using shell=True with user input enables command injection",
  "recommendation": "Pass command as list without shell=True",
  "cwe": "CWE-78"
}
```

### Adding a new agent tool

Implement `IAgentTool` → register in `AgentServerFactory.CreateDefaultTools()`. Details: `Agent/README.md`.

### Adding a new LLM provider

Implement `ILlmBrain` → pass into `VerificationAgent` or `AgentServerFactory.CreateAgent()`. Details: `Agent/README.md`.
