<p align="center">
  <img src="docs/banner.png" alt="GrimLens — AI Security Code Review Agent" width="100%">
</p>

<p align="center">
  <img alt=".NET 9" src="https://img.shields.io/badge/.NET-9-512BD4?style=flat-square">
  <img alt="CLI" src="https://img.shields.io/badge/interface-CLI-1a1a2e?style=flat-square">
  <img alt="OpenAI Compatible" src="https://img.shields.io/badge/OpenAI-compatible-10a37f?style=flat-square">
  <img alt="Anthropic Compatible" src="https://img.shields.io/badge/Anthropic-compatible-d4a574?style=flat-square">
  <img alt="License GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square">
</p>

# GrimLens — AI Security Code Review Agent

**[Introduction](#introduction) | [Features](#features) | [Architecture](#architecture) | [Scan Pipeline](#scan-pipeline) | [Requirements](#requirements) | [Build](#build) | [Usage](#usage) | [Configuration](#configuration) | [Supported Languages](#supported-languages) | [Tools](#llm-tools) | [Security](#security) | [License](#license)**

**GrimLens** is a conversational AI agent for security-focused code review. Talk to it in natural
language — describe what you want to analyze, and the agent understands your intent and executes
the appropriate scan. No need to memorize CLI commands; just chat.

Under the hood, GrimLens combines deterministic rule pipelines with an LLM agent loop, scanning
entire source files — not diffs — to produce precise line-level findings with severity, category,
and actionable suggestions. Built-in multi-language rulesets cover NPE, thread-safety, XSS,
SQL injection, path traversal and more.

Built on .NET 9 with an interactive CLI modeled after [RedTeamAgents](https://github.com/johto89/RedTeamAgents).
Originally ported from [open-code-review](https://github.com/AlibabaCloudDocs/open-code-review) (Go).

> This tool is intended for authorized security review, internal code audit and development workflow
> integration. Always review findings in context before acting on them.

---

## Introduction

GrimLens is a **conversational agent** — you describe what you want in natural language, and it
figures out the rest. No command syntax to remember:

```
You: scan the source code in ./src for security issues
GrimLens: I'll scan ./src for security vulnerabilities...
          [triggers scan automatically]

You: review login.cs for SQL injection
GrimLens: Let me check login.cs for SQL injection...
          [scans with focused context]
```

Under the hood, a thorough code review needs more than a single LLM pass. Small files get a focused
scan; large files (200+ lines) first receive a planning pass that identifies the riskiest regions.
The main review runs in a tool-use loop — the LLM can search the codebase, read related files, and
navigate the project before recording each finding.

GrimLens is built for:

- **security researchers** who need a fast first-pass vulnerability scan of a codebase;
- **red team operators** reviewing target source code for exploitable weaknesses;
- **development teams** wanting automated review with language-specific rule enforcement;
- **CI/CD pipelines** where a non-zero exit code gates the merge (exit 2 = critical/high findings).

All prompts, rules and output are in English.

---

## Features

### Scan engine

| Feature | Description |
|---|---|
| Hybrid architecture | Deterministic rule pipelines pre-filter + LLM agent for deep analysis. |
| Whole-file review | Reviews entire source files, not just diffs — catches latent bugs. |
| Multi-phase pipeline | Enumerate → Filter → Plan (large files) → Review (tool-use loop) → Dedup → Project Summary. |
| Line-level comments | Every finding pinpoints the exact file, line number, severity and category. |
| Concurrent scanning | Parallel file review with configurable concurrency (default: 4). |
| Per-file timeout | 5-minute default timeout per file prevents runaway reviews. |
| Binary detection | NUL-byte heuristic skips binary files automatically. |
| Language coverage | All 48 languages in `patterns.json` map to allowed extensions and pattern aliases; coverage audited in [pattern-language-coverage.md](docs/pattern-language-coverage.md). |
| Native memory flows | C/C++ buffer-overflow engine: source → size arithmetic → sink, multi-path + call-site enumeration, include-aware resolution, context-sensitive callback pairing, struct callbacks/tables, interprocedural return summaries, bounds-check bypass (`offset+len`, `len-offset`, `CheckAvailable`), guard/assert analysis, and deterministic exploit hints. |
| Managed/interop flows | C#/Java/Kotlin/Python tracing with the same model: managed copies are candidates; Unsafe/Marshal/NativeMemory/stackalloc/P-Invoke and ctypes paths are unmanaged corruption candidates. Project-wide interprocedural parameter expansion, symbolic allocation-size equality, and fixed/pinned pointer provenance are included ([standard](docs/memory-flow-standard.md)). |
| Deserialization gadgets | Project-wide .NET/Java/Kotlin pass: untrusted source → permissive deserializer/type resolver → object graph, with gadget-type and library indicators compiled from the public [ysoserial.net](https://github.com/pwntester/ysoserial.net) catalogue, dependency-manifest indexing (`pom.xml`, `packages.config`, `*.csproj`, Gradle) and cross-file deserialization-wrapper detection ([details](docs/deserialization-gadgets.md), [third-party notes](docs/third-party-notes.md)). |

### Models and providers

| Feature | Description |
|---|---|
| Dual protocol | OpenAI-compatible API and Anthropic Messages API. |
| 35+ providers | Anthropic, Codex, Copilot, Deep Hat, Groq, LM Studio, Ollama, OpenAI, OpenCode (free/local/Go), OpenRouter. |
| Provider groups | Providers sharing a group share one API key — `/apikey` shows status per group, `/apikey <group>` to set. |
| Free models | OpenCode free/Go models work without API key (beam-free, deepseek-v4-pro, gpt-6-luna, etc.). |
| Secure key storage | API keys stored at `~/.grimlens/model-settings.json` with Unix 0600 permissions. |
| Masked input | API key entry hides characters with asterisks. |

### Conversational CLI

| Feature | Description |
|---|---|
| **Agent mode** | Natural language input — describe what you want, GrimLens understands and executes. |
| Slash commands | `/models`, `/model <n>`, `/apikey`, `/clear`, `/help`, `/exit` — prefixed with `/` to distinguish from prompts. |
| Non-interactive mode | `grimlens scan <path> [--lang X] [--concurrency N]` for CI/CD. |
| RTA-style model list | Grouped providers with status markers (● available, ○ inactive), color per type. |
| 35+ model providers | Anthropic, Codex, Copilot, Groq, OpenAI, OpenCode, OpenRouter, Ollama, LM Studio. |
| ASCII banner | Dark fantasy themed startup banner. |
| Severity coloring | Findings color-coded: red = Critical, yellow = High, cyan = Medium, gray = Low. |
| Exit codes | 0 = clean/low, 2 = critical or high findings detected. |

### Rules and templates

| Feature | Description |
|---|---|
| 14 language rulesets | C, C++, C#, Go, Java, Kotlin, PHP, Python, Ruby, Rust, SQL, Swift, TypeScript/JavaScript, YAML. |
| Embedded defaults | Rule documents compiled as embedded resources — no external files needed. |
| Layered resolution | Project rules → Global user rules → Embedded defaults. |
| Template-driven prompts | JSON scan template with placeholder substitution for all LLM interactions. |

---

## Architecture

```text
GrimLens/
  Cli/              Interactive CLI: model picker, API key setup, scan command loop
  Config/
    Rules/           RuleResolver + 14 embedded language rule documents (.md)
    Templates/       TemplateEngine + scan_template.json (prompt templates)
  Graph/             Code knowledge graph — structural analysis + taint tracking
    Algorithms/      BFS, DFS, PageRank, DegreeCentrality
    CodeGraph/       CodeGraphBuilder (11 languages), CodeGraphModels
    Core/            GraphModels, InMemoryGraphStore
    DataFlow/        BacktrackingFlowService (taint analysis), DataFlowModels
  Harness/           HarnessBrain — advanced orchestrator with learning pipeline
    Core/            HarnessTree, Ledger, ExperienceLibrary, DefaultPromptPack
    Models/          HarnessModels (TaskFinding, SarifResult, ExperienceRecord, ...)
    Surface/         SurfaceSpec + SurfaceRegistry (uniform tool abstraction)
  Models/            Data models: providers, comments, scan items, templates, tools
  Scan/              ScanAgent (orchestrator), FileEnumerator (git-aware)
  Scanner/           Deterministic Phase 1 scanner + AI Phase 2 agent verification
    Agent/           GrimLensAgent, VerificationAgent, ILlmBrain, MCP/REST servers
    Core/            FileHelper, LanguageHelper, PatternService, SourceBeautifier
    Engine/          VulnerabilityScanner (regex), SecretFileScanner
    Models/          ScannerModels
    Report/          ScannerReportGenerator (JSON + HTML)
    Tools/           RetireJsTool, DependencyCheckTool
  Services/          UnifiedChatClient (OpenAI + Anthropic), ModelProviderStore
  Tools/             ToolDefinitions, ToolExecutor, CommentCollector
    External/        SemgrepTool, CodeqlTool, SarifParser (SARIF 2.1.0)
  Program.cs         Entry point: CLI arg parsing, non-interactive mode
```

### Component map — ScanAgent (classic pipeline)

```text
Program.cs ─────────────────────────────────────────────────────────┐
  │                                                                 │
  ├── [interactive] CliMode ──┬── ModelProviderStore                │
  │                           │     (load/save keys, model list)    │
  │                           │                                     │
  │                           └── ScanAgent ◄───────────────────────┘
  │                                 │          [non-interactive]
  │               ┌─────────────────┼──────────────────┐
  │               │                 │                  │
  │         FileEnumerator    RuleResolver       TemplateEngine
  │          (git ls-files)   (layered rules)    (prompt render)
  │               │                 │                  │
  │               v                 v                  v
  │         ┌─────────────── ScanAgent Pipeline ───────────────┐
  │         │  Enumerate → Filter → Plan → Review → Dedup      │
  │         │                         │                         │
  │         │              ┌──────────┴──────────┐              │
  │         │              │  Tool-Use Loop       │              │
  │         │              │  (UnifiedChatClient) │              │
  │         │              │       │              │              │
  │         │              │  ToolExecutor         │              │
  │         │              │  ├─ code_comment     │              │
  │         │              │  ├─ code_search      │              │
  │         │              │  ├─ file_read        │              │
  │         │              │  ├─ file_find        │              │
  │         │              │  └─ task_done        │              │
  │         │              └──────────────────────┘              │
  │         │                         │                         │
  │         │              CommentCollector                      │
  │         │              (thread-safe aggregation)             │
  │         └───────────────────────────────────────────────────┘
  │                                 │
  v                                 v
 Console output               Exit code 0 or 2
 (severity-colored)           (CI/CD gate)
```

### Component map — HarnessBrain (advanced pipeline)

```text
HarnessBrain ──────────────────────────────────────────────────────────────┐
  │                                                                        │
  ├── SurfaceRegistry ──┬── semgrep   (SemgrepTool → SARIF)               │
  │                     ├── codeql    (CodeqlTool  → SARIF)               │
  │                     ├── llm_review (UnifiedChatClient)                 │
  │                     ├── dataflow  (BacktrackingFlowService)            │
  │                     └── graph     (CodeGraphBuilder)                   │
  │                                                                        │
  ├── HarnessTree ─── recursive task decomposition                         │
  │   root_scan                                                            │
  │     ├── phase_enumerate                                                │
  │     ├── phase_graph_build                                              │
  │     ├── phase_static_analysis                                          │
  │     │     ├── semgrep_scan (file₁, file₂, ...)                        │
  │     │     └── codeql_scan  (file₁, file₂, ...)                        │
  │     ├── phase_llm_review                                               │
  │     │     ├── review_file₁ (priority: Critical)                       │
  │     │     ├── review_file₂ (priority: High)                           │
  │     │     └── ...                                                      │
  │     └── phase_summary                                                  │
  │                                                                        │
  ├── Ledger ─── progress tracking (task start/complete/fail/skip)         │
  │                                                                        │
  ├── ExperienceLibrary ─── learning from past scans                       │
  │   (~/.grimlens/experience.json)                                        │
  │                                                                        │
  ├── Graph Module ──┬── InMemoryGraphStore (nodes + edges)                │
  │                  ├── CodeGraphBuilder (11 languages)                    │
  │                  ├── GraphAlgorithms (BFS, DFS, PageRank)              │
  │                  └── BacktrackingFlowService (taint analysis)           │
  │                                                                        │
  ├── SarifParser ─── SARIF 2.1.0 parsing (Semgrep + CodeQL output)       │
  │                                                                        │
  └── PromptPack ──┬── Plan   (file priority + tool selection)             │
                   ├── Review (tool-use loop + SARIF triage)               │
                   ├── Triage (dedup + cross-reference)                    │
                   └── Summary (executive report)                          │
```

### HarnessBrain 6-phase pipeline

| Phase | Description |
|---|---|
| **1. Setup** | Register tool surfaces, detect Semgrep/CodeQL availability, load experience library |
| **2. Enumerate** | Discover files via `FileEnumerator`, determine priority using path heuristics + graph centrality |
| **3. Graph Build** | Build code knowledge graph from source (11 languages), compute PageRank + degree centrality |
| **4. Static Analysis** | Run Semgrep and/or CodeQL in parallel, parse SARIF output, map results to `TaskFinding` |
| **5. LLM Review** | For each file: build context (source + graph neighbors + prior SAST findings + experience hints) → LLM tool-use loop |
| **6. Dedup + Summary** | Deduplicate findings (file + lineRange + category), generate executive summary |

### Scanner module (deterministic + AI verification)

```text
Scanner Pipeline:
  Phase 1 (deterministic)                Phase 2 (AI verification)
  ┌────────────────────────┐             ┌────────────────────────┐
  │ VulnerabilityScanner   │             │ VerificationAgent      │
  │  (regex patterns)      │──findings──▶│  (agent or batch mode) │
  │ SecretFileScanner      │             │  ├─ read_source        │
  │ RetireJsTool           │             │  ├─ search_pattern     │
  │ DependencyCheckTool    │             │  ├─ list_files         │
  │                        │             │  └─ pattern_lookup     │
  └────────────────────────┘             └────────────────────────┘
         │                                        │
         v                                        v
  ScannerReportGenerator ─── JSON + HTML output
```

**Agent servers:** MCP Server (JSON-RPC stdin/stdout) | REST Server (HTTP port 9100)

---

## Scan Pipeline

### Phase 1 — Enumerate

`FileEnumerator` discovers files using `git ls-files` (falls back to `Directory.EnumerateFiles`
for non-git directories). Files are filtered by:

- **Extension allowlist** — 80+ supported extensions across 30+ language families.
- **Exclude patterns** — test files, vendor, node_modules, lock files, IDE configs, media.
- **Binary detection** — first 8KB scanned for NUL bytes.
- **Size limit** — files over 2MB are skipped (configurable).
- **Special files** — Dockerfile, Makefile, CMakeLists.txt recognized without extension.

### Phase 2 — Plan (optional)

Files exceeding 200 lines receive a planning pass. The LLM produces a JSON checklist
(`summary` + up to 5 `checkpoints`) identifying the highest-risk regions. This guidance
is injected into the main review prompt to focus the LLM's attention.

### Phase 3 — Main Review (tool-use loop)

Each file enters a tool-use loop with up to 60 tool calls:

1. The LLM receives the full file content, language-specific rules, and plan guidance.
2. It calls tools to investigate: `code_search` for patterns, `file_read` for context,
   `file_find` to locate related files.
3. Findings are recorded via `code_comment` (supports batching multiple comments per call).
4. The loop ends when the LLM calls `task_done` or hits the tool-call limit.

Files are processed concurrently via `SemaphoreSlim` (default concurrency: 4).

### Phase 4 — Dedup

When a scan produces 4+ comments, a dedup pass clusters near-duplicate findings.
The LLM groups comments that make the same claim, keeping one canonical comment per cluster.

### Phase 5 — Project Summary

After all files are reviewed, the LLM produces a project-level summary:

- **Top Issues** — 5-10 most consequential findings ranked by impact.
- **Module Hotspots** — directories with abnormally high comment density or severity.
- **Cross-Cutting Concerns** — patterns spanning many files.
- **Quick Wins** — low-effort, high-leverage fixes.

---

## Requirements

- [.NET 9 SDK](https://dotnet.microsoft.com/download) or later.
- Windows, Linux or macOS.
- At least one LLM provider (OpenCode free models work out of the box — no API key needed):
  - **Free (no key)**: OpenCode free/Go models (beam-free, deepseek-v4-pro, gpt-6-luna, etc.);
  - **API key**: OpenAI, Anthropic, Groq, OpenRouter, Deep Hat (Kindo);
  - **OAuth**: GitHub Codex, GitHub Copilot;
  - **Local**: Ollama, LM Studio (disabled by default).

---

## Build

```bash
git clone https://github.com/johto89/GrimLens.git
cd GrimLens

dotnet build
```

### Run directly

```bash
dotnet run
```

### Publish (portable)

```bash
# Windows x64
dotnet publish -c Release -r win-x64 --self-contained true -o publish

# Linux x64
dotnet publish -c Release -r linux-x64 --self-contained true -o publish-linux
```

The published binary is named `grimlens` (Linux) or `grimlens.exe` (Windows).

---

## Usage

### Interactive mode (conversational agent)

```bash
grimlens
```

```text
   ╔══════════════════════════════════════════════╗
   ║              G R I M L E N S                 ║
   ║     The Eye That Sees Through Code           ║
   ╚══════════════════════════════════════════════╝

  Model: OpenCode beam-free (beam-free)

  grimlens> scan the source code in ./src for security issues
  ⠋ I'll scan ./src for security vulnerabilities...
     [scan runs in the background, keep chatting]

  grimlens> review login.cs for SQL injection
  ⠋ Let me check login.cs...

  grimlens> /models          ← slash commands for CLI operations
  grimlens> /model 5         ← switch model by number
  grimlens> /apikey openai   ← set API key for a provider group
  grimlens> /help
  grimlens> /exit
```

Just type naturally — the agent understands your intent and triggers scans automatically.
Use `/` prefix for CLI operations (model switching, API keys, etc.).

### Non-interactive mode (CI/CD)

```bash
# Scan a directory
grimlens scan ./src

# Scan with language filter
grimlens scan ./src --lang python

# Scan with custom concurrency
grimlens scan ./src --concurrency 8

# Scan with requirement context
grimlens scan ./src --background "PCI DSS compliance review"
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No critical or high findings. |
| `2` | At least one Critical or High severity finding detected. |

Use in CI:

```yaml
# GitHub Actions example
- name: Security Review
  run: grimlens scan ./src
  continue-on-error: false  # exit 2 blocks the pipeline
```

### Output example

```text
╔══════════════════════════════════════════════════════╗
║                  SCAN RESULTS                        ║
╠══════════════════════════════════════════════════════╣

  ▸ CRITICAL (2)
    [Security] src/auth/login.cs:42
      SQL injection via string concatenation in login query.
      Suggestion: Use parameterized queries with SqlCommand.Parameters.

    [Bug] src/data/UserRepo.cs:118
      Null reference: GetUser() return value used without null check.
      Suggestion: Add null guard or use null-conditional operator.

  ▸ HIGH (1)
    [Security] src/api/FileController.cs:67
      Path traversal: user-controlled filename passed to File.ReadAllText.
      Suggestion: Validate with Path.GetFullPath and check StartsWith.

  ▸ MEDIUM (3)
    ...

╚══════════════════════════════════════════════════════╝
  Total: 6 findings across 12 files
  Critical: 2 | High: 1 | Medium: 3 | Low: 0
```

---

## Configuration

### Settings file

API keys and model preferences are stored at `~/.grimlens/model-settings.json`:

```json
{
  "enabled": {
    "gpt-4o": true,
    "claude-sonnet-4-20250514": true,
    "ollama": false
  },
  "apiKeys": {
    "openai": "sk-...",
    "anthropic": "sk-ant-..."
  },
  "lastSelectedProvider": "claude-sonnet-4-20250514"
}
```

The file is created automatically on first run. On Unix systems, permissions are set to
`0600` (owner read/write only) using atomic write (temp file + rename).

### Custom rules

Override or extend the built-in rules by placing markdown files in:

| Priority | Location | Scope |
|---|---|---|
| 1 (highest) | `<project>/.grimlens/rules/<lang>.md` | Project-specific rules. |
| 2 | `~/.grimlens/rules/<lang>.md` | Global user rules. |
| 3 (lowest) | Embedded resources | Built-in defaults (14 languages). |

Rule file names match the language identifier: `python.md`, `csharp.md`, `ts_js_tsx_jsx.md`, etc.

### Default providers (35+)

| Group | Model IDs | Needs Key | Default |
|---|---|---|---|
| **Anthropic** | `claude-sonnet` | API key | Disabled |
| **Codex** | `gpt-5.3-codex` | OAuth | Disabled |
| **Deep Hat (Kindo)** | `deepseek-v3` | API key | Disabled |
| **Copilot** | `gpt-5.4` | OAuth | Disabled |
| **Groq** | `llama-3.1-8b-instant` | API key | Disabled |
| **LM Studio** | `lm-studio` | Local | Disabled |
| **Ollama** | `qwen2.5:0.5b` | Local | Disabled |
| **OpenAI** | `gpt-4o-mini` | API key | Disabled |
| **OpenCode free** | `beam-free`, `claude-haiku-5-5`, `deepseek-v4-pro`, `gpt-6-luna`, `grok-4.7`, `kimi-k2.7-code` | Free | Enabled |
| **OpenCode local** | `codex`, `copilot` | Local | Enabled |
| **OpenCode Go** | `kimi-k3`, `longcat-2.0`, `phi-5-mini`, `qwen3-coder`, etc. | Free | Disabled |
| **OpenRouter** | `meta-llama/llama-3.1-8b-instruct:free` | API key | Disabled |

Use `/models` to see the full list with availability status. Use `/model <number>` to switch.

---

## Supported Languages

GrimLens recognizes 80+ file extensions across these language families:

| Language | Extensions | Built-in Rules |
|---|---|---|
| C | `.c`, `.h` | Yes |
| C++ | `.cpp`, `.hpp`, `.cc`, `.cxx` | Yes |
| C# | `.cs`, `.csx` | Yes |
| Go | `.go` | Yes |
| Java | `.java` | Yes |
| Kotlin | `.kt`, `.kts` | Yes |
| JavaScript/TypeScript | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | Yes |
| Python | `.py`, `.pyi`, `.pyw` | Yes |
| Ruby | `.rb`, `.erb` | Yes |
| Rust | `.rs` | Yes |
| PHP | `.php`, `.phtml` | Yes |
| Swift | `.swift` | Yes |
| SQL | `.sql` | Yes |
| YAML | `.yaml`, `.yml` | Yes |
| Scala | `.scala`, `.sc` | No (reviewed without rules) |
| Shell | `.sh`, `.bash`, `.zsh` | No |
| PowerShell | `.ps1`, `.psm1` | No |
| Dart | `.dart` | No |
| Elixir | `.ex`, `.exs` | No |
| Haskell | `.hs` | No |
| F# | `.fs`, `.fsi`, `.fsx` | No |
| Solidity | `.sol` | No |
| Terraform | `.tf`, `.hcl` | No |
| HTML/CSS | `.html`, `.css`, `.scss` | No |
| And more... | See `AllowedExtensions.cs` | — |

Languages without built-in rules are still reviewed by the LLM using its general knowledge.

---

## LLM Tools

During the review loop, the LLM has access to 5 tools:

| Tool | Purpose | Security |
|---|---|---|
| `task_done` | Signals review completion (DONE/FAILED). | — |
| `code_comment` | Records findings with path, line, severity, category, suggestion. Supports batch. | — |
| `code_search` | Searches codebase for patterns using `grep -F`. | Fixed-string only (no regex injection), 500-char query limit. |
| `file_read` | Reads a project file for context. | Path traversal prevention: `GetFullPath` + `StartsWith` check. 50KB truncation. |
| `file_find` | Finds files matching a name pattern. | Directory component stripped from pattern. Path boundary enforced. |

### Tool-call budget

- Maximum 60 tool calls per file review.
- Plan pass: no tools (JSON output only).
- Dedup pass: no tools (JSON output only).
- Project summary: no tools (markdown output only).

---

## Security

### Source code security

- **Command injection prevention** — `code_search` uses `grep -F` (fixed-string matching),
  shell-escapes all arguments, and limits query length to 500 characters.
- **Path traversal prevention** — `file_read` and `file_find` validate all paths with
  `Path.GetFullPath` + `StartsWith(projectRoot)`. `file_find` strips directory components
  from the search pattern.
- **API key protection** — settings file written with Unix 0600 permissions via atomic
  temp-file + rename. Keys never appear in scan output or error messages.
- **Error message sanitization** — API error response bodies truncated to 500 characters
  to prevent information leakage through exception messages.
- **Thread safety** — `CommentCollector` uses `lock` for concurrent access. `TemplateEngine`
  uses double-checked locking with `volatile` for the template cache.
- **File read limits** — files over 2MB are skipped; `file_read` tool truncates at 50KB.
- **No network egress from tools** — all tool operations are local filesystem only.

### Operational security

- API keys are entered interactively with masked input (asterisks).
- Settings file is not tracked by git (add `~/.grimlens/` to global `.gitignore`).
- The tool does not modify source files — it only reads and reports.
- Exit code 2 enables fail-fast in CI pipelines when critical issues are found.

---

## Project Structure

```text
GrimLens/
├── Cli/
│   └── CliMode.cs                    # Interactive CLI loop
├── Config/
│   ├── AllowedExtensions.cs          # 80+ supported file extensions
│   ├── ExcludePatterns.cs            # Default exclusion globs
│   ├── Rules/
│   │   ├── RuleResolver.cs           # Layered rule resolution
│   │   └── RuleDocs/                 # 14 embedded language rule files (.md)
│   └── Templates/
│       ├── TemplateEngine.cs         # Prompt template rendering
│       └── scan_template.json        # LLM conversation templates
├── Graph/
│   ├── Algorithms/
│   │   └── GraphAlgorithms.cs        # BFS, DFS, PageRank, DegreeCentrality
│   ├── CodeGraph/
│   │   ├── CodeGraphBuilder.cs       # Build graph from 11 languages
│   │   └── CodeGraphModels.cs        # CodeNode, CodeEdge, etc.
│   ├── Core/
│   │   ├── GraphModels.cs            # GraphNode, GraphEdge, GraphQuery
│   │   └── InMemoryGraphStore.cs     # In-memory graph with adjacency lists
│   └── DataFlow/
│       ├── BacktrackingFlowService.cs # Taint analysis (source → sink)
│       └── DataFlowModels.cs         # TaintSource, TaintSink, FlowPath
├── Harness/
│   ├── HarnessBrain.cs               # Main orchestrator — 6-phase pipeline
│   ├── Core/
│   │   ├── DefaultPromptPack.cs      # 4-phase prompt templates
│   │   ├── ExperienceLibrary.cs      # Learning from past scans
│   │   ├── HarnessTree.cs            # Recursive task decomposition tree
│   │   └── Ledger.cs                 # Progress tracking + aggregates
│   ├── Models/
│   │   └── HarnessModels.cs          # TaskFinding, SarifResult, ExperienceRecord, ...
│   └── Surface/
│       └── SurfaceSpec.cs            # SurfaceSpec + SurfaceRegistry
├── Models/
│   ├── ChatMessage.cs                # Chat message, tool calls, response
│   ├── LlmComment.cs                 # Finding model (severity, category)
│   ├── ModelProviderConfig.cs        # Provider configuration
│   ├── ScanItem.cs                   # File to scan
│   ├── ScanOptions.cs                # Scan parameters
│   ├── ScanTemplate.cs               # Template data model
│   └── ToolDefinition.cs             # LLM tool schema
├── Scan/
│   ├── FileEnumerator.cs             # Git-aware file discovery
│   └── ScanAgent.cs                  # Classic pipeline orchestrator
├── Scanner/
│   ├── UnifiedScanner.cs             # Phase 1 + Phase 2 coordinator
│   ├── patterns.json                 # Regex vulnerability patterns
│   ├── README.md                     # Scanner module documentation
│   ├── Agent/
│   │   ├── ILlmBrain.cs             # AI-agnostic brain interface
│   │   ├── IAgentTool.cs            # Pluggable tool interface
│   │   ├── ChatClientBrain.cs       # ILlmBrain → UnifiedChatClient
│   │   ├── GrimLensAgent.cs         # Agent orchestrator (tool loop)
│   │   ├── VerificationAgent.cs     # Phase 2 AI verification
│   │   ├── README.md                # Agent architecture docs
│   │   ├── Server/
│   │   │   ├── McpToolServer.cs     # MCP JSON-RPC stdin/stdout
│   │   │   ├── RestToolServer.cs    # REST HTTP port 9100
│   │   │   └── AgentServerFactory.cs
│   │   └── Tools/
│   │       ├── ReadSourceTool.cs
│   │       ├── SearchPatternTool.cs
│   │       ├── ListFilesTool.cs
│   │       └── PatternLookupTool.cs
│   ├── Core/
│   │   ├── FileHelper.cs
│   │   ├── LanguageHelper.cs
│   │   ├── PatternService.cs
│   │   └── SourceBeautifier.cs
│   ├── Engine/
│   │   ├── VulnerabilityScanner.cs  # Regex-based pattern matching
│   │   └── SecretFileScanner.cs     # Secret/credential file detection
│   ├── Models/
│   │   └── ScannerModels.cs
│   ├── Report/
│   │   └── ScannerReportGenerator.cs # JSON + HTML report output
│   └── Tools/
│       ├── RetireJsTool.cs           # Vulnerable JS library detection
│       └── DependencyCheckTool.cs    # OWASP Dependency-Check wrapper
├── Services/
│   ├── IChatClient.cs                # Chat client interface
│   ├── ModelProviderStore.cs         # API key & model persistence
│   └── UnifiedChatClient.cs          # OpenAI + Anthropic HTTP client
├── Tools/
│   ├── CommentCollector.cs           # Thread-safe comment aggregator
│   ├── ToolDefinitions.cs            # JSON Schema for 5 LLM tools
│   ├── ToolExecutor.cs               # Tool dispatch + security checks
│   └── External/
│       ├── SemgrepTool.cs            # Semgrep wrapper → SARIF output
│       ├── CodeqlTool.cs             # CodeQL wrapper → SARIF output
│       └── SarifParser.cs            # SARIF 2.1.0 parser
├── Program.cs                        # Entry point
├── OpenCodeReview.csproj             # Project file (output: grimlens)
└── docs/
    └── banner.svg                    # Dark fantasy banner
```

---

## Credits

- **[open-code-review](https://github.com/AlibabaCloudDocs/open-code-review)** — original Go
  implementation by Alibaba. Architecture, scan pipeline, rule documents and prompt templates
  ported to .NET 8.
- **[RedTeamAgents](https://github.com/johto89/RedTeamAgents)** — interactive CLI model selection
  pattern adapted from this project.
- **[ysoserial.net](https://github.com/pwntester/ysoserial.net)** by Alvaro Muñoz (MIT) — public
  .NET gadget-chain catalogue used as a reference for gadget type names, serializer coverage and
  exploitation methodology. No generator or payload code is copied; see
  [third-party notes](docs/third-party-notes.md).

---

## License

GrimLens is released under the **GNU General Public License v3.0**. See [LICENSE](LICENSE).

---

<p align="center">
  <sub>GrimLens — the eye that sees through code.</sub>
</p>
