using OpenCodeReview.Harness;
using OpenCodeReview.Harness.Models;
using OpenCodeReview.Models;
using OpenCodeReview.Services;
using OpenCodeReview.Scanner;
using OpenCodeReview.Scanner.Agent;
using OpenCodeReview.Scanner.Models;
using OpenCodeReview.Scanner.Report;

namespace OpenCodeReview.Cli;

/// <summary>
/// Interactive CLI mode — model selection, scan commands, results display.
/// Default pipeline: HarnessBrain (Graph + Static Analysis + LLM).
/// Legacy pipeline: ScanAgent (flat LLM-only) via --legacy flag.
/// </summary>
public static class CliMode
{
    public static async Task RunAsync(ModelProviderStore store, CancellationToken ct)
    {
        PrintBanner();

        var provider = await SelectModelAsync(store, ct);
        if (provider == null)
        {
            Console.WriteLine("  No model selected. Exiting.");
            return;
        }

        Console.WriteLine();
        Console.WriteLine($"  Selected: {provider.Name} ({provider.ModelId})");
        Console.WriteLine();

        await CommandLoopAsync(store, provider, ct);
    }

    // ── Banner ──────────────────────────────────────────────────────────────

    private static void PrintBanner()
    {
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine(@"
   ╔══════════════════════════════════════════════════════════╗
   ║                  G R I M L E N S                        ║
   ║          The Eye That Sees Through Code                 ║
   ║   Harness · Scanner · Graph · Semgrep · CodeQL · LLM   ║
   ╚══════════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();
    }

    // ── Model Selection ─────────────────────────────────────────────────────

    private static async Task<ModelProviderConfig?> SelectModelAsync(ModelProviderStore store, CancellationToken ct)
    {
        if (store.AvailableProviders.Count == 0)
        {
            Console.WriteLine("  No models available. Let's configure API keys.");
            Console.WriteLine("  (Local providers like Ollama/LM Studio are auto-detected when running)");
            Console.WriteLine();
            await SetupApiKeysAsync(store, ct);
        }

        var available = store.AvailableProviders;
        if (available.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  No models available. Configure API keys or start a local server (Ollama/LM Studio).");
            Console.ResetColor();
            return null;
        }

        Console.WriteLine("  Available models:");
        Console.WriteLine();

        for (int i = 0; i < available.Count; i++)
        {
            var p = available[i];
            var marker = p.Name == store.LastSelectedProvider ? " (last used)" : "";
            Console.Write($"    [{i + 1}] ");
            Console.ForegroundColor = p.Type switch
            {
                ProviderType.Anthropic => ConsoleColor.Magenta,
                ProviderType.Ollama or ProviderType.LmStudio or ProviderType.LlamaSharp => ConsoleColor.Cyan,
                ProviderType.OpenCode => ConsoleColor.Yellow,
                ProviderType.Codex or ProviderType.Copilot => ConsoleColor.Blue,
                _ => ConsoleColor.Green
            };
            Console.Write(p.Name);
            Console.ResetColor();
            Console.Write($"  ({p.ModelId})");
            if (marker.Length > 0)
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write(marker);
                Console.ResetColor();
            }
            Console.WriteLine();
        }

        Console.WriteLine();
        Console.Write("  Select model [1]: ");
        var input = Console.ReadLine()?.Trim();

        int index;
        if (string.IsNullOrEmpty(input))
        {
            var lastIdx = available.ToList()
                .FindIndex(p => p.Name == store.LastSelectedProvider);
            index = lastIdx >= 0 ? lastIdx : 0;
        }
        else if (!int.TryParse(input, out index) || index < 1 || index > available.Count)
        {
            Console.WriteLine("  Invalid selection.");
            return null;
        }
        else
        {
            index--;
        }

        var selected = available[index];
        store.SetLastSelected(selected.Name);
        return selected;
    }

    private static async Task SetupApiKeysAsync(ModelProviderStore store, CancellationToken ct)
    {
        // Only prompt for groups that actually need API keys
        var groups = store.GetApiKeyGroups();

        foreach (var group in groups)
        {
            var groupProviders = store.AllProviders.Where(p =>
                p.Group.Equals(group, StringComparison.OrdinalIgnoreCase)).ToList();

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write($"  {group}");
            Console.ResetColor();
            Console.Write($" API key (Enter to skip): ");

            var key = ReadSecureInput();
            Console.WriteLine();

            if (!string.IsNullOrWhiteSpace(key))
            {
                store.SetGroupKey(group, key);
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"    ✓ Saved key for {group} ({groupProviders.Count} model(s))");
                Console.ResetColor();
            }
        }

        await Task.CompletedTask;
    }

    private static string ReadSecureInput()
    {
        var sb = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && sb.Length > 0)
            {
                sb.Remove(sb.Length - 1, 1);
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
                Console.Write('*');
            }
        }
        return sb.ToString();
    }

    // ── Command Loop ────────────────────────────────────────────────────────

    private static async Task CommandLoopAsync(
        ModelProviderStore store,
        ModelProviderConfig provider,
        CancellationToken ct)
    {
        var chatClient = new UnifiedChatClient();

        PrintHelp();

        while (!ct.IsCancellationRequested)
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write("  GrimLens> ");
            Console.ResetColor();

            var line = Console.ReadLine()?.Trim();
            if (string.IsNullOrEmpty(line)) continue;

            // Parse command and flags
            var tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var command = tokens[0].ToLowerInvariant();

            switch (command)
            {
                case "scan":
                    await HandleScanCommand(chatClient, provider, tokens, ct);
                    break;

                case "model":
                    var newProvider = await SelectModelAsync(store, ct);
                    if (newProvider != null)
                    {
                        provider = newProvider;
                        Console.WriteLine($"  Switched to: {provider.Name}");
                    }
                    break;

                case "apikey":
                    await SetupApiKeysAsync(store, ct);
                    break;

                case "models":
                    await HandleModelsCommand(store, chatClient, ct);
                    break;

                case "help":
                    PrintHelp();
                    break;

                case "serve":
                    await HandleServeCommand(chatClient, provider, tokens, ct);
                    break;

                case "exit" or "quit" or "q":
                    Console.WriteLine("  Goodbye!");
                    return;

                default:
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine($"  Unknown command: {command}. Type 'help' for usage.");
                    Console.ResetColor();
                    break;
            }
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("  Commands:");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine("    scan <path> [flags]  - Scan directory/file for vulnerabilities");
        Console.WriteLine("    model               - Switch model");
        Console.WriteLine("    models              - List all providers with status");
        Console.WriteLine("    apikey              - Update API keys");
        Console.WriteLine("    help                - Show this help");
        Console.WriteLine("    exit                - Exit");
        Console.ResetColor();
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  Harness flags:");
        Console.WriteLine("    --codeql            Enable CodeQL analysis (slower, needs codeql CLI)");
        Console.WriteLine("    --no-semgrep        Disable Semgrep");
        Console.WriteLine("    --no-graph          Disable code graph building");
        Console.WriteLine("    --no-dataflow       Disable taint/dataflow analysis");
        Console.WriteLine("    --concurrency <n>   Max parallel files (default: 4)");
        Console.WriteLine("    --lang <language>   Filter by language");
        Console.WriteLine("    --legacy            Use old flat LLM-only pipeline");
        Console.ResetColor();
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine("  Scanner pipeline:");
        Console.ResetColor();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("    --scanner           Use Scanner pipeline (deterministic + Agent verify)");
        Console.WriteLine("    --scanner-only      Scanner only, skip Agent verification");
        Console.WriteLine("    -o, --output <dir>  Output directory (default: grimlens-output)");
        Console.WriteLine("    --nvd-update        Download/update NVD database (default: skip)");
        Console.WriteLine("    -v, --verbose       Verbose scanner output");
        Console.WriteLine("    Tools auto-detect: RetireJs, DependencyCheck, Semgrep");
        Console.ResetColor();
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine("  Agent server (expose tools for external AI):");
        Console.ResetColor();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("    serve <path> --mcp      Start MCP server (stdin/stdout, for Claude)");
        Console.WriteLine("    serve <path> --rest      Start REST API server (HTTP, for any AI)");
        Console.WriteLine("    serve <path> --rest --port 9100  Custom port (default: 9100)");
        Console.ResetColor();
        Console.WriteLine();
    }

    // ── Scan Command Handler ────────────────────────────────────────────────

    private static async Task HandleScanCommand(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        string[] tokens,
        CancellationToken ct)
    {
        // Find target path (first non-flag argument after "scan")
        string? targetPath = null;
        bool useCodeql = false;
        bool noSemgrep = false;
        bool noGraph = false;
        bool noDataflow = false;
        bool legacyMode = false;
        bool scannerMode = false;
        bool scannerOnly = false;
        bool skipNvdUpdate = true;
        bool verbose = false;
        int concurrency = 4;
        string? language = null;
        string? background = null;
        string outputDir = "grimlens-output";

        for (int i = 1; i < tokens.Length; i++)
        {
            switch (tokens[i])
            {
                case "--codeql":
                    useCodeql = true;
                    break;
                case "--no-semgrep":
                    noSemgrep = true;
                    break;
                case "--no-graph":
                    noGraph = true;
                    break;
                case "--no-dataflow":
                    noDataflow = true;
                    break;
                case "--legacy":
                    legacyMode = true;
                    break;
                case "--scanner":
                    scannerMode = true;
                    break;
                case "--scanner-only":
                    scannerMode = true;
                    scannerOnly = true;
                    break;
                case "--nvd-update":
                    skipNvdUpdate = false;
                    break;
                case "--verbose" or "-v":
                    verbose = true;
                    break;
                case "--output" or "-o" when i + 1 < tokens.Length:
                    outputDir = tokens[++i];
                    break;
                case "--concurrency" when i + 1 < tokens.Length:
                    if (int.TryParse(tokens[++i], out var c) && c > 0)
                        concurrency = c;
                    break;
                case "--lang" when i + 1 < tokens.Length:
                    language = tokens[++i];
                    break;
                case "--background" when i + 1 < tokens.Length:
                    background = tokens[++i];
                    break;
                default:
                    if (!tokens[i].StartsWith("--") && targetPath == null)
                        targetPath = tokens[i];
                    break;
            }
        }

        if (string.IsNullOrEmpty(targetPath))
        {
            Console.WriteLine("  Usage: scan <path> [--scanner|--scanner-only] [--codeql] [--no-semgrep] [--legacy]");
            return;
        }

        var fullPath = Path.GetFullPath(targetPath);
        if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Path not found: {fullPath}");
            Console.ResetColor();
            return;
        }

        var options = new ScanOptions
        {
            TargetPath = fullPath,
            Language = language,
            MaxConcurrency = concurrency,
            RequirementBackground = background,
            UseCodeql = useCodeql,
            UseSemgrep = !noSemgrep,
            UseGraph = !noGraph,
            UseHarness = !legacyMode,
            UseScanner = scannerMode,
            ScannerOnly = scannerOnly,
            OutputDirectory = outputDir,
            SkipNvdUpdate = skipNvdUpdate,
            Verbose = verbose
        };

        // Print scan config
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($"  Target   : {fullPath}");
        Console.Write($"  Pipeline : ");
        if (scannerMode)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Write("Scanner");
            Console.ResetColor();

            var tools = new List<string> { "Pattern", "Secrets", "RetireJs*", "DepCheck*", "Semgrep*" };
            if (useCodeql) tools.Add("CodeQL");
            if (!scannerOnly) tools.Add("Agent ✦");
            // * = auto-detected at runtime

            Console.Write($" ({string.Join(" + ", tools)})");
            Console.WriteLine();
        }
        else if (legacyMode)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("Legacy (LLM-only)");
        }
        else
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.Write("Harness2");
            Console.ResetColor();

            var features = new List<string>();
            if (!noGraph) features.Add("Graph");
            if (!noSemgrep) features.Add("Semgrep");
            if (useCodeql) features.Add("CodeQL");
            if (!noDataflow) features.Add("DataFlow");
            features.Add("LLM");

            Console.Write($" ({string.Join(" + ", features)})");
            Console.WriteLine();
        }
        Console.ResetColor();
        Console.WriteLine();

        try
        {
            if (scannerMode)
            {
                await RunScannerPipeline(chatClient, provider, options, ct);
            }
            else if (legacyMode)
            {
                await RunLegacyScan(chatClient, provider, options, ct);
            }
            else
            {
                await RunHarnessScan(chatClient, provider, options, ct);
            }
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("  Scan cancelled.");
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Scan error: {ex.Message}");
            Console.ResetColor();
        }
    }

    // ── Serve Command (Agent Server) ───────────────────────────────────────

    private static async Task HandleServeCommand(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        string[] tokens,
        CancellationToken ct)
    {
        string? targetPath = null;
        bool useMcp = false;
        bool useRest = false;
        int port = 9100;

        for (int i = 1; i < tokens.Length; i++)
        {
            switch (tokens[i])
            {
                case "--mcp":
                    useMcp = true;
                    break;
                case "--rest":
                    useRest = true;
                    break;
                case "--port" when i + 1 < tokens.Length:
                    if (int.TryParse(tokens[++i], out var p) && p > 0)
                        port = p;
                    break;
                default:
                    if (!tokens[i].StartsWith("--") && targetPath == null)
                        targetPath = tokens[i];
                    break;
            }
        }

        if (string.IsNullOrEmpty(targetPath))
        {
            Console.WriteLine("  Usage: serve <path> --mcp|--rest [--port <port>]");
            return;
        }

        var fullPath = Path.GetFullPath(targetPath);
        if (!Directory.Exists(fullPath))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Directory not found: {fullPath}");
            Console.ResetColor();
            return;
        }

        if (!useMcp && !useRest)
        {
            Console.WriteLine("  Specify --mcp or --rest. Example: serve ./project --rest");
            return;
        }

        // Create brain from current model (optional — tools work without it)
        var brain = new Scanner.Agent.ChatClientBrain(chatClient, provider);

        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ┌─────────────────────────────────────────────┐");
        Console.WriteLine("  │  GrimLens Agent Server                      │");
        Console.WriteLine("  └─────────────────────────────────────────────┘");
        Console.ResetColor();
        Console.WriteLine($"  Project: {fullPath}");
        Console.WriteLine($"  Brain  : {provider.Name} ({provider.ModelId})");
        Console.WriteLine();

        try
        {
            if (useMcp)
            {
                Console.WriteLine("  Mode: MCP (stdin/stdout)");
                Console.WriteLine("  Press Ctrl+C to stop.");
                Console.WriteLine();
                await Scanner.Agent.Server.AgentServerFactory.RunMcpServerAsync(fullPath, brain, ct);
            }
            else
            {
                Console.WriteLine($"  Mode: REST (http://localhost:{port})");
                Console.WriteLine("  Press Ctrl+C to stop.");
                Console.WriteLine();
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine("  Endpoints:");
                Console.WriteLine("    GET  /health        — Health check");
                Console.WriteLine("    GET  /tools         — List tools + schema");
                Console.WriteLine("    POST /tools/{name}  — Execute tool");
                Console.WriteLine("    POST /agent/run     — Run full agent");
                Console.ResetColor();
                Console.WriteLine();
                await Scanner.Agent.Server.AgentServerFactory.RunRestServerAsync(fullPath, port, brain, ct);
            }
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("  Server stopped.");
        }
    }

    // ── Scanner Pipeline ─────────────────────────────────────────────────────

    private static async Task RunScannerPipeline(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        ScanOptions options,
        CancellationToken ct)
    {
        // Tools auto-detect availability at runtime (IsAvailable())
        var scannerOptions = new UnifiedScannerOptions
        {
            EnableCodeql = options.UseCodeql,
            SkipNvdUpdate = options.SkipNvdUpdate,
            Verbose = options.Verbose
        };

        // ── Phase 1: Deterministic scan ──
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ┌─────────────────────────────────────────────┐");
        Console.WriteLine("  │  Phase 1 — Deterministic Scanner            │");
        Console.WriteLine("  └─────────────────────────────────────────────┘");
        Console.ResetColor();

        var scanner = new UnifiedScanner(options.TargetPath, scannerOptions);
        var report = await scanner.RunAsync(ct);

        // Generate initial report (JSON + HTML)
        var outputDir = Path.GetFullPath(options.OutputDirectory);
        var (jsonPath, htmlPath) = ScannerReportGenerator.Generate(report, outputDir);

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"  ✓ Phase 1 complete — {report.Findings.Count} findings");
        Console.ResetColor();
        Console.WriteLine($"    JSON : {jsonPath}");
        Console.WriteLine($"    HTML : {htmlPath}");
        Console.WriteLine();

        // ── Phase 2: Agent adversarial verification ──
        if (!options.ScannerOnly && report.Findings.Count > 0)
        {
            Console.ForegroundColor = ConsoleColor.DarkMagenta;
            Console.WriteLine("  ┌─────────────────────────────────────────────┐");
            Console.WriteLine("  │  Phase 2 — Agent Adversarial Verification   │");
            Console.WriteLine("  └─────────────────────────────────────────────┘");
            Console.ResetColor();

            // Wrap IChatClient → ILlmBrain (AI-agnostic)
            var brain = new ChatClientBrain(chatClient, provider);
            var agent = new VerificationAgent(brain);
            report = await agent.VerifyAsync(report, ct);

            // Re-generate final report with verdicts
            var (finalJsonPath, finalHtmlPath) = ScannerReportGenerator.Generate(report, outputDir);

            var confirmed = report.Findings.Count(f =>
                "confirmed".Equals(f.AgentVerdict, StringComparison.OrdinalIgnoreCase));
            var falsePositive = report.Findings.Count(f =>
                "false_positive".Equals(f.AgentVerdict, StringComparison.OrdinalIgnoreCase));
            var needsReview = report.Findings.Count(f =>
                "needs_review".Equals(f.AgentVerdict, StringComparison.OrdinalIgnoreCase));

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ Phase 2 complete — verified {report.Findings.Count(f => f.Verified)} findings");
            Console.ResetColor();
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Write($"    Confirmed: {confirmed}");
            Console.ResetColor();
            Console.Write("  |  ");
            Console.ForegroundColor = ConsoleColor.Green;
            Console.Write($"False positive: {falsePositive}");
            Console.ResetColor();
            Console.Write("  |  ");
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"Needs review: {needsReview}");
            Console.ResetColor();
            Console.WriteLine($"    Final JSON : {finalJsonPath}");
            Console.WriteLine($"    Final HTML : {finalHtmlPath}");
            Console.WriteLine();
        }
        else if (options.ScannerOnly)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("  Scanner-only mode — Agent verification skipped.");
            Console.ResetColor();
            Console.WriteLine();
        }
        else if (report.Findings.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  No findings — Agent verification skipped.");
            Console.ResetColor();
            Console.WriteLine();
        }

        PrintScannerResults(report);
    }

    private static void PrintScannerResults(UnifiedScanReport report)
    {
        // ── Stats box ──
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╔══════════════════════════════════════════════════════════╗");
        Console.WriteLine("  ║  GrimLens Scanner — Scan Complete                       ║");
        Console.WriteLine("  ╠══════════════════════════════════════════════════════════╣");
        Console.ResetColor();

        WriteStatLine("Files scanned", $"{report.TotalFilesScanned}",
                       "Duration", $"{report.TotalDuration.TotalSeconds:F1}s");
        WriteStatLine("Total findings", $"{report.Findings.Count}",
                       "Tools", $"{report.ToolResults.Count}");

        // Per-severity breakdown
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.Write("  ║  ");
        Console.ForegroundColor = ConsoleColor.Red;
        Console.Write($"Critical: {report.CriticalCount}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("  |  ");
        Console.ForegroundColor = ConsoleColor.DarkYellow;
        Console.Write($"High: {report.HighCount}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("  |  ");
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.Write($"Medium: {report.MediumCount}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("  |  ");
        Console.ForegroundColor = ConsoleColor.Blue;
        Console.Write($"Low: {report.LowCount}");
        var padding = 55 - $"Critical: {report.CriticalCount}  |  High: {report.HighCount}  |  Medium: {report.MediumCount}  |  Low: {report.LowCount}".Length;
        Console.ResetColor();
        Console.Write(new string(' ', Math.Max(1, padding)));
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("║");
        Console.ResetColor();

        // Tool results
        foreach (var (toolName, meta) in report.ToolResults.OrderByDescending(kv => kv.Value.FindingsCount))
        {
            var status = meta.Success ? "✓" : "✗";
            var statusColor = meta.Success ? ConsoleColor.Green : ConsoleColor.Red;

            Console.ForegroundColor = ConsoleColor.DarkMagenta;
            Console.Write("  ║  ");
            Console.ForegroundColor = statusColor;
            Console.Write($"  {status} ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write($"{toolName,-20}");
            Console.ResetColor();
            Console.Write($" {meta.FindingsCount,3} findings  {meta.Duration.TotalSeconds,5:F1}s");

            if (!meta.Success && meta.ErrorMessage != null)
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                var msg = meta.ErrorMessage.Length > 25
                    ? meta.ErrorMessage[..25] + "…"
                    : meta.ErrorMessage;
                Console.Write($"  ({msg})");
            }

            Console.ResetColor();
            padding = 57 - $"  {status} {toolName,-20} {meta.FindingsCount,3} findings  {meta.Duration.TotalSeconds,5:F1}s".Length;
            Console.Write(new string(' ', Math.Max(1, padding)));
            Console.ForegroundColor = ConsoleColor.DarkMagenta;
            Console.WriteLine("║");
            Console.ResetColor();
        }

        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╚══════════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();

        // ── Top findings ──
        var topFindings = report.Findings
            .Where(f => !"false_positive".Equals(f.AgentVerdict, StringComparison.OrdinalIgnoreCase))
            .Take(20)
            .ToList();

        if (topFindings.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  No confirmed findings.");
            Console.ResetColor();
            return;
        }

        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($"  Top {topFindings.Count} findings (excluding false positives):");
        Console.ResetColor();
        Console.WriteLine();

        foreach (var f in topFindings)
        {
            var sevColor = f.Severity.ToUpperInvariant() switch
            {
                "CRITICAL" => ConsoleColor.Red,
                "HIGH" => ConsoleColor.DarkYellow,
                "MEDIUM" => ConsoleColor.Yellow,
                "LOW" => ConsoleColor.Blue,
                _ => ConsoleColor.Gray
            };

            Console.ForegroundColor = sevColor;
            Console.Write($"  [{f.Severity,-8}] ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write(f.Title);
            Console.ResetColor();

            // Verdict badge
            if (f.Verified && f.AgentVerdict != null)
            {
                var verdictColor = f.AgentVerdict switch
                {
                    "confirmed" => ConsoleColor.Red,
                    "needs_review" => ConsoleColor.Yellow,
                    _ => ConsoleColor.Gray
                };
                Console.ForegroundColor = verdictColor;
                Console.Write($"  [{f.AgentVerdict}]");
                Console.ResetColor();
            }
            Console.WriteLine();

            // File path + line
            var relPath = f.FilePath;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine($"             {relPath}:{f.LineNumber}  ({f.Source}, conf: {f.Confidence:F2})");
            Console.ResetColor();

            // Agent reasoning (truncated)
            if (!string.IsNullOrEmpty(f.AgentReasoning))
            {
                var reasoning = f.AgentReasoning.Length > 100
                    ? f.AgentReasoning[..100] + "…"
                    : f.AgentReasoning;
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine($"             → {reasoning}");
                Console.ResetColor();
            }
        }

        Console.WriteLine();
    }

    // ── Harness2 Scan ───────────────────────────────────────────────────────

    private static async Task RunHarnessScan(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        ScanOptions options,
        CancellationToken ct)
    {
        var brain = new HarnessBrain(chatClient, provider, options);
        var result = await brain.RunAsync(options.TargetPath, ct);

        PrintHarnessResults(result);
    }

    private static void PrintHarnessResults(HarnessScanResult result)
    {
        // ── Stats box ──
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╔══════════════════════════════════════════════════════════╗");
        Console.WriteLine("  ║  GrimLens — Scan Complete                               ║");
        Console.WriteLine("  ╠══════════════════════════════════════════════════════════╣");
        Console.ResetColor();

        WriteStatLine("Files scanned", $"{result.FilesScanned}", "Duration", $"{result.Duration.TotalSeconds:F1}s");
        WriteStatLine("Total findings", $"{result.TotalFindings}", "Tools", string.Join(", ", result.ToolsUsed));
        WriteStatLine("Semgrep", $"{result.SemgrepFindings}", "Graph", result.GraphStats ?? "off");
        WriteStatLine("CodeQL", $"{result.CodeqlFindings}", "", "");

        if (result.TokenUsage is { TotalTokens: > 0 })
            WriteStatLine("Tokens", $"{result.TokenUsage.TotalTokens:N0}", "", "");

        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╚══════════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();

        // ── Findings ──
        if (result.Findings.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  ✓ No vulnerabilities found.");
            Console.ResetColor();
            Console.WriteLine();
            return;
        }

        // Group by severity for display
        var severityOrder = new[] { "critical", "high", "medium", "low", "info" };
        var grouped = result.Findings
            .GroupBy(f => f.Severity ?? "info")
            .OrderBy(g => Array.IndexOf(severityOrder, g.Key))
            .ToList();

        foreach (var group in grouped)
        {
            var sevColor = GetSeverityColor(group.Key);

            foreach (var finding in group)
            {
                // Severity tag
                Console.ForegroundColor = sevColor;
                Console.Write($"  [{finding.Severity?.ToUpper() ?? "INFO",-8}] ");
                Console.ResetColor();

                // Detection method tag
                if (!string.IsNullOrEmpty(finding.DetectionMethod))
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.Write($"[{finding.DetectionMethod}] ");
                    Console.ResetColor();
                }

                // Category
                if (!string.IsNullOrEmpty(finding.Category))
                {
                    Console.ForegroundColor = ConsoleColor.DarkYellow;
                    Console.Write($"[{finding.Category}] ");
                    Console.ResetColor();
                }

                // Location
                Console.ForegroundColor = ConsoleColor.White;
                Console.Write(finding.FilePath ?? "unknown");
                Console.ResetColor();

                if (finding.LineNumber > 0)
                {
                    Console.Write($":{finding.LineNumber}");
                    if (finding.EndLineNumber > finding.LineNumber)
                        Console.Write($"-{finding.EndLineNumber}");
                }

                Console.WriteLine();

                // Message
                Console.ForegroundColor = ConsoleColor.Gray;
                Console.WriteLine($"    {finding.Message}");
                Console.ResetColor();

                // Rule ID
                if (!string.IsNullOrEmpty(finding.RuleId))
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.WriteLine($"    Rule: {finding.RuleId}");
                    Console.ResetColor();
                }

                // Code snippet
                if (!string.IsNullOrEmpty(finding.CodeSnippet))
                {
                    Console.ForegroundColor = ConsoleColor.DarkCyan;
                    var snippet = finding.CodeSnippet.Length > 120
                        ? finding.CodeSnippet[..117] + "..."
                        : finding.CodeSnippet;
                    Console.WriteLine($"    > {snippet}");
                    Console.ResetColor();
                }

                // Data flow trace
                if (!string.IsNullOrEmpty(finding.DataFlowTrace))
                {
                    Console.ForegroundColor = ConsoleColor.DarkMagenta;
                    Console.WriteLine($"    Flow: {finding.DataFlowTrace}");
                    Console.ResetColor();
                }

                // Source tool
                if (!string.IsNullOrEmpty(finding.SourceTool))
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.WriteLine($"    Source: {finding.SourceTool} (confidence: {finding.Confidence:P0})");
                    Console.ResetColor();
                }

                Console.WriteLine();
            }
        }

        // ── Severity summary ──
        var critical = result.Findings.Count(f => f.Severity == "critical");
        var high = result.Findings.Count(f => f.Severity == "high");
        var medium = result.Findings.Count(f => f.Severity == "medium");
        var low = result.Findings.Count(f => f.Severity == "low");

        Console.Write("  Totals: ");
        if (critical > 0) { Console.ForegroundColor = ConsoleColor.Red; Console.Write($"{critical} critical  "); }
        if (high > 0) { Console.ForegroundColor = ConsoleColor.DarkRed; Console.Write($"{high} high  "); }
        if (medium > 0) { Console.ForegroundColor = ConsoleColor.Yellow; Console.Write($"{medium} medium  "); }
        if (low > 0) { Console.ForegroundColor = ConsoleColor.DarkGray; Console.Write($"{low} low"); }
        Console.ResetColor();
        Console.WriteLine();

        // ── LLM Summary ──
        if (!string.IsNullOrEmpty(result.Summary))
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.DarkMagenta;
            Console.WriteLine("  ── Analysis Summary ─────────────────────────────────────────");
            Console.ResetColor();
            // Indent each line of summary
            foreach (var summaryLine in result.Summary.Split('\n'))
            {
                Console.WriteLine($"  {summaryLine}");
            }
        }

        // ── Ledger summary ──
        if (!string.IsNullOrEmpty(result.LedgerSummary))
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine($"  Ledger: {result.LedgerSummary}");
            Console.ResetColor();
        }

        Console.WriteLine();
    }

    private static void WriteStatLine(string label1, string value1, string label2, string value2)
    {
        Console.Write("  ║  ");
        Console.ForegroundColor = ConsoleColor.Gray;
        Console.Write($"{label1,-15}");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write($"{value1,-10}");

        if (!string.IsNullOrEmpty(label2))
        {
            Console.ForegroundColor = ConsoleColor.Gray;
            Console.Write($"{label2}: ");
            Console.ForegroundColor = ConsoleColor.White;
            var maxLen = 28 - label2.Length;
            Console.Write(value2.Length > maxLen ? value2[..(maxLen - 1)] + "…" : value2.PadRight(maxLen));
        }
        else
        {
            Console.Write(new string(' ', 32));
        }

        Console.ResetColor();
        Console.WriteLine("║");
    }

    private static ConsoleColor GetSeverityColor(string severity) => severity switch
    {
        "critical" => ConsoleColor.Red,
        "high" => ConsoleColor.DarkRed,
        "medium" => ConsoleColor.Yellow,
        "low" => ConsoleColor.Cyan,
        "info" => ConsoleColor.DarkGray,
        _ => ConsoleColor.Gray
    };

    // ── Legacy Scan ─────────────────────────────────────────────────────────

    private static async Task RunLegacyScan(
        IChatClient chatClient,
        ModelProviderConfig provider,
        ScanOptions options,
        CancellationToken ct)
    {
        var agent = new ScanAgent(chatClient, provider, options);
        var results = await agent.RunAsync(ct);
        PrintLegacyResults(results);
    }

    internal static void PrintResults(List<LlmComment> comments) => PrintLegacyResults(comments);

    private static void PrintLegacyResults(List<LlmComment> comments)
    {
        if (comments.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  ✓ No issues found.");
            Console.ResetColor();
            return;
        }

        var grouped = comments
            .GroupBy(c => c.Severity)
            .OrderBy(g => g.Key)
            .ToList();

        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($"  Found {comments.Count} issue(s):");
        Console.ResetColor();
        Console.WriteLine();

        foreach (var group in grouped)
        {
            var color = group.Key switch
            {
                CommentSeverity.Critical => ConsoleColor.Red,
                CommentSeverity.High => ConsoleColor.DarkYellow,
                CommentSeverity.Medium => ConsoleColor.Yellow,
                CommentSeverity.Low => ConsoleColor.Gray,
                _ => ConsoleColor.White
            };

            foreach (var comment in group)
            {
                Console.ForegroundColor = color;
                Console.Write($"  [{comment.Severity}]");
                Console.ResetColor();
                Console.Write($" [{comment.Category}] ");
                Console.ForegroundColor = ConsoleColor.White;
                Console.Write(comment.Path);
                Console.ResetColor();

                if (comment.StartLine > 0)
                {
                    Console.Write($":{comment.StartLine}");
                    if (comment.EndLine > comment.StartLine)
                        Console.Write($"-{comment.EndLine}");
                }
                Console.WriteLine();

                Console.WriteLine($"    {comment.Content}");

                if (!string.IsNullOrEmpty(comment.ExistingCode))
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"    - {comment.ExistingCode.Replace("\n", "\n    - ")}");
                    Console.ResetColor();
                }

                if (!string.IsNullOrEmpty(comment.SuggestionCode))
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine($"    + {comment.SuggestionCode.Replace("\n", "\n    + ")}");
                    Console.ResetColor();
                }

                Console.WriteLine();
            }
        }

        var critical = comments.Count(c => c.Severity == CommentSeverity.Critical);
        var high = comments.Count(c => c.Severity == CommentSeverity.High);
        var medium = comments.Count(c => c.Severity == CommentSeverity.Medium);
        var low = comments.Count(c => c.Severity == CommentSeverity.Low);

        Console.WriteLine($"  Summary: {critical} critical, {high} high, {medium} medium, {low} low");
        Console.WriteLine();
    }

    // ── /models command ────────────────────────────────────────────────────

    private static async Task HandleModelsCommand(ModelProviderStore store, UnifiedChatClient chatClient, CancellationToken ct)
    {
        // Scan for local GGUF models first
        var localModels = store.ScanLocalModels();
        if (localModels.Count > 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  Found {localModels.Count} local GGUF model(s)");
            Console.ResetColor();
        }

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine("  ╔═══════════════════════════════════════════════╗");
        Console.WriteLine("  ║           GrimLens Model Providers            ║");
        Console.WriteLine("  ╚═══════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();

        // Group by provider type
        var groups = store.AllProviders
            .GroupBy(p => p.Type)
            .OrderBy(g => g.Key);

        foreach (var group in groups)
        {
            var typeName = group.Key switch
            {
                ProviderType.OpenAi => "OpenAI-compatible",
                ProviderType.Anthropic => "Anthropic Claude",
                ProviderType.Ollama => "Ollama (local)",
                ProviderType.LmStudio => "LM Studio (local)",
                ProviderType.LlamaSharp => "Local GGUF (LLamaSharp)",
                ProviderType.OpenCode => "OpenCode",
                ProviderType.Codex => "Codex (OAuth)",
                ProviderType.Copilot => "GitHub Copilot (OAuth)",
                _ => group.Key.ToString()
            };

            Console.ForegroundColor = ConsoleColor.White;
            Console.WriteLine($"  ── {typeName} ──");
            Console.ResetColor();

            foreach (var provider in group)
            {
                var available = store.AvailableProviders.Any(a =>
                    a.Name.Equals(provider.Name, StringComparison.OrdinalIgnoreCase));

                // Status marker
                Console.Write("    ");
                if (available)
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.Write("● ");
                }
                else if (provider.Enabled)
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Write("○ ");
                }
                else
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.Write("○ ");
                }

                // Name
                Console.Write($"{provider.Name,-30}");
                Console.ResetColor();

                // Model ID
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write($" {provider.ModelId}");
                Console.ResetColor();

                // Status labels
                if (!provider.Enabled)
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.Write(" [disabled]");
                    Console.ResetColor();
                }
                else if (provider.IsOAuth && string.IsNullOrEmpty(provider.ApiKey))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Write(" [needs login]");
                    Console.ResetColor();
                }
                else if (provider.RequiresApiKey && string.IsNullOrEmpty(provider.ApiKey))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Write(" [needs key]");
                    Console.ResetColor();
                }

                Console.WriteLine();
            }
            Console.WriteLine();
        }

        // Show legend
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  Legend: ● available  ○ configured but inactive");
        Console.WriteLine("  Commands: 'model' to switch, 'apikey' to set keys");
        Console.ResetColor();
        Console.WriteLine();

        await Task.CompletedTask;
    }
}
