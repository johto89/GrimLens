using OpenCodeReview.Cli;
using OpenCodeReview.Harness;
using OpenCodeReview.Harness.Skills;
using OpenCodeReview.Models;
using OpenCodeReview.Services;

namespace OpenCodeReview;

internal static class Program
{
    static async Task<int> Main(string[] args)
    {
        // Ensure Vietnamese/Unicode text renders correctly in the console
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Console.InputEncoding = System.Text.Encoding.UTF8;

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            if (!CliMode.TryCancelCurrentOperation())
            {
                // Second Ctrl+C when no operation is running exits the app.
                cts.Cancel();
            }
        };

        var store = new ModelProviderStore();

        // Detect which local providers are actually reachable
        await store.DetectLocalProvidersAsync(cts.Token);

        // Apply stored OAuth tokens to Codex/Copilot providers
        {
            using var oauthService = new OAuthService();
            foreach (var provider in store.AllProviders.Where(p => p.IsOAuth))
            {
                oauthService.ApplyToken(provider);
            }
        }

        // ── Primary mode: CLI scan ──────────────────────────────────
        // grimlens scan <path> [--skill security-review|memory-safety|code-quality|threat-model]
        //               [--codeql|--no-codeql] [--no-semgrep] [--no-graph] [--no-dataflow] [options]
        if (args.Length >= 2 && string.Equals(args[0], "scan", StringComparison.OrdinalIgnoreCase))
        {
            return await RunNonInteractive(store, args, cts.Token);
        }

        // ── Secondary mode: agent server for external tools ─────────
        // Exposes GrimLens as MCP/REST server for Claude Code, Codex, OpenCode, etc.
        // grimlens serve <path> --mcp|--rest [--port N]
        if (args.Length >= 2 && string.Equals(args[0], "serve", StringComparison.OrdinalIgnoreCase))
        {
            return await RunServer(store, args, cts.Token);
        }

        // ── Auth commands ───────────────────────────────────────────
        // grimlens --login copilot|codex
        // grimlens --logout copilot|codex
        // grimlens --auth-status
        if (args.Length >= 1)
        {
            using var oauthService = new OAuthService();
            switch (args[0].ToLowerInvariant())
            {
                case "--login" when args.Length >= 2:
                    var loginType = args[1].ToLowerInvariant();
                    if (loginType == "copilot")
                    {
                        var success = await oauthService.LoginCopilotAsync(cts.Token);
                        if (success)
                        {
                            oauthService.ApplyToken(
                                store.GetProvider("copilot") ?? new ModelProviderConfig { Type = ProviderType.Copilot });
                        }
                        return success ? 0 : 1;
                    }
                    if (loginType == "codex")
                    {
                        Console.WriteLine("Codex login requires browser-based OAuth callback flow.");
                        Console.WriteLine("Use 'grimlens serve --auth-callback' to start the callback server.");
                        return 1;
                    }
                    Console.Error.WriteLine($"Unknown auth provider: {args[1]}. Use 'copilot' or 'codex'.");
                    return 1;

                case "--logout" when args.Length >= 2:
                    var logoutType = args[1].ToLowerInvariant() switch
                    {
                        "copilot" => ProviderType.Copilot,
                        "codex" => ProviderType.Codex,
                        _ => (ProviderType?)null
                    };
                    if (logoutType == null)
                    {
                        Console.Error.WriteLine($"Unknown auth provider: {args[1]}. Use 'copilot' or 'codex'.");
                        return 1;
                    }
                    var removed = oauthService.Logout(logoutType.Value);
                    Console.WriteLine(removed
                        ? $"  ✓ Logged out from {args[1]}"
                        : $"  No active session for {args[1]}");
                    return 0;

                case "--auth-status":
                    var status = oauthService.GetAuthStatus();
                    Console.WriteLine("  OAuth Status:");
                    foreach (var (name, auth) in status)
                    {
                        Console.Write($"    {name,-12} ");
                        Console.ForegroundColor = auth ? ConsoleColor.Green : ConsoleColor.DarkGray;
                        Console.WriteLine(auth ? "● authenticated" : "○ not authenticated");
                        Console.ResetColor();
                    }
                    return 0;
            }
        }

        // ── Interactive CLI mode (default) ──────────────────────────
        // Apply OAuth tokens to providers before entering interactive mode
        {
            using var oauthService = new OAuthService();
            foreach (var provider in store.AllProviders.Where(p => p.IsOAuth))
            {
                oauthService.ApplyToken(provider);
            }
        }

        await CliMode.RunAsync(store, cts.Token);
        return 0;
    }

    private static async Task<int> RunNonInteractive(ModelProviderStore store, string[] args, CancellationToken ct)
    {
        var targetPath = args[1];
        if (!File.Exists(targetPath) && !Directory.Exists(targetPath))
        {
            Console.Error.WriteLine($"Error: path not found: {targetPath}");
            return 1;
        }

        // Parse optional flags
        string? language = null;
        string? background = null;
        string? skillId = null;
        int concurrency = 4;
        bool useCodeql = false;
        bool noCodeql = false;
        bool noSemgrep = false;
        bool noGraph = false;
        bool noDataflow = false;
        bool legacyMode = false;

        for (int i = 2; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--lang" when i + 1 < args.Length:
                    language = args[++i];
                    break;
                case "--concurrency" when i + 1 < args.Length:
                    if (int.TryParse(args[++i], out var c) && c > 0)
                        concurrency = c;
                    break;
                case "--background" when i + 1 < args.Length:
                    background = args[++i];
                    break;
                case "--skill" when i + 1 < args.Length:
                    skillId = args[++i];
                    break;
                case "--codeql":
                    useCodeql = true;
                    break;
                case "--no-codeql":
                    noCodeql = true;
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
                case "--list-skills":
                    var registry = new SkillRegistry();
                    Console.WriteLine("Available skills:");
                    foreach (var s in registry.GetAll())
                        Console.WriteLine($"  {s.Id,-20} {s.Description}");
                    return 0;
            }
        }

        if (store.AvailableProviders.Count == 0)
        {
            Console.Error.WriteLine("No models available. Run 'grimlens' in interactive mode to set up API keys,");
            Console.Error.WriteLine("or start a local server (Ollama/LM Studio/OpenCode).");
            return 1;
        }

        // Pick last selected, then default order, then first available
        var provider = store.AvailableProviders
            .FirstOrDefault(p => p.Name == store.LastSelectedProvider)
            ?? store.GetDefaultProvider()
            ?? store.AvailableProviders.First();

        Console.WriteLine($"Using model: {provider.Name} ({provider.ModelId})");

        var options = new ScanOptions
        {
            TargetPath = Path.GetFullPath(targetPath),
            Language = language,
            MaxConcurrency = concurrency,
            RequirementBackground = background,
            UseCodeql = useCodeql,
            NoCodeql = noCodeql,
            UseSemgrep = !noSemgrep,
            UseGraph = !noGraph,
            UseDataFlow = !noDataflow,
            UseHarness = !legacyMode
        };

        var chatClient = new UnifiedChatClient();

        try
        {
            if (options.UseHarness)
            {
                // ── Harness2 brain pipeline ─────────────────────────────
                var skillRegistry = new SkillRegistry();
                var skill = skillRegistry.GetOrDefault(skillId);
                Console.WriteLine($"Skill: {skill.Name} — {skill.Description}");

                var brain = new HarnessBrain(chatClient, provider, options, skill: skill);
                var harnessResult = await brain.RunAsync(options.TargetPath, ct);

                Console.WriteLine();
                Console.WriteLine($"╔══════════════════════════════════════════════════════════════╗");
                Console.WriteLine($"║  GrimLens Scan Complete                                      ║");
                Console.WriteLine($"╠══════════════════════════════════════════════════════════════╣");
                Console.WriteLine($"║  Files scanned : {harnessResult.FilesScanned,-6}  Duration: {harnessResult.Duration.TotalSeconds:F1}s{new string(' ', 15)}║");
                Console.WriteLine($"║  Total findings: {harnessResult.TotalFindings,-6}  Tools: {string.Join(", ", harnessResult.ToolsUsed),-20}║");
                Console.WriteLine($"║  Semgrep       : {harnessResult.SemgrepFindings,-6}  Graph: {harnessResult.GraphStats ?? "off",-20}║");
                Console.WriteLine($"║  CodeQL        : {harnessResult.CodeqlFindings,-6}{new string(' ', 36)}║");
                Console.WriteLine($"╚══════════════════════════════════════════════════════════════╝");
                Console.WriteLine();

                // Print findings
                foreach (var finding in harnessResult.Findings)
                {
                    var sevColor = finding.Severity switch
                    {
                        "critical" => ConsoleColor.Red,
                        "high" => ConsoleColor.DarkRed,
                        "medium" => ConsoleColor.Yellow,
                        "low" => ConsoleColor.Cyan,
                        _ => ConsoleColor.Gray
                    };
                    Console.ForegroundColor = sevColor;
                    Console.Write($"  [{finding.Severity.ToUpper(),-8}] ");
                    Console.ResetColor();
                    Console.WriteLine($"{finding.FilePath}:{finding.LineNumber} — {finding.Message}");
                    if (!string.IsNullOrEmpty(finding.DataFlowTrace))
                        Console.WriteLine($"             ↳ Flow: {finding.DataFlowTrace}");
                    if (finding.Exploit is { } hint)
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"             ↳ Exploit: {hint.Title} [{hint.Cwe}] — {hint.Primitive}");
                        if (!string.IsNullOrEmpty(hint.PocShape))
                            Console.WriteLine($"             ↳ PoC: {hint.PocShape}");
                        Console.ResetColor();
                    }
                    if (finding.Flows.Count > 1)
                    {
                        Console.ForegroundColor = ConsoleColor.DarkMagenta;
                        foreach (var flow in finding.Flows.Take(6))
                            Console.WriteLine($"             ↳ Path: {flow.Source.Kind} L{flow.Source.Line} ({flow.Source.Variable})" +
                                (flow.FieldOrigin is { } fo ? $" field={fo.Variable}" : "") +
                                (flow.Caller.Length > 0 ? $" via {flow.Caller}:{flow.CallerLine}" : "") +
                                $" → L{flow.SinkLine}");
                        Console.ResetColor();
                    }
                }

                // Print summary
                if (!string.IsNullOrEmpty(harnessResult.Summary))
                {
                    Console.WriteLine();
                    Console.WriteLine("── Summary ────────────────────────────────────────────────────");
                    Console.WriteLine(harnessResult.Summary);
                }

                return harnessResult.Findings.Any(f => f.Severity is "critical" or "high") ? 2 : 0;
            }
            else
            {
                // ── Legacy flat pipeline ────────────────────────────────
                var agent = new Scanner.ScanAgent(chatClient, provider, options);
                var results = await agent.RunAsync(ct);
                CliMode.PrintResults(results);
                return results.Any(r => r.Severity is CommentSeverity.Critical or CommentSeverity.High) ? 2 : 0;
            }
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Scan cancelled.");
            return 130;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Scan failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunServer(ModelProviderStore store, string[] args, CancellationToken ct)
    {
        string? targetPath = null;
        bool useMcp = false;
        bool useRest = false;
        int port = 9100;

        for (int i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--mcp": useMcp = true; break;
                case "--rest": useRest = true; break;
                case "--port" when i + 1 < args.Length:
                    if (int.TryParse(args[++i], out var p) && p > 0) port = p;
                    break;
                default:
                    if (!args[i].StartsWith("--") && targetPath == null)
                        targetPath = args[i];
                    break;
            }
        }

        if (string.IsNullOrEmpty(targetPath) || !Directory.Exists(Path.GetFullPath(targetPath)))
        {
            Console.Error.WriteLine("Usage: grimlens serve <project-dir> --mcp|--rest [--port <port>]");
            return 1;
        }

        if (!useMcp && !useRest)
        {
            Console.Error.WriteLine("Specify --mcp or --rest");
            return 1;
        }

        var fullPath = Path.GetFullPath(targetPath);

        // Brain is optional — tools work without it
        Scanner.Agent.ILlmBrain? brain = null;
        if (store.AvailableProviders.Count > 0)
        {
            var provider = store.AvailableProviders
                .FirstOrDefault(p => p.Name == store.LastSelectedProvider)
                ?? store.GetDefaultProvider()
                ?? store.AvailableProviders.First();
            brain = new Scanner.Agent.ChatClientBrain(new UnifiedChatClient(), provider);
            Console.Error.WriteLine($"Brain: {provider.Name} ({provider.ModelId})");
        }
        else
        {
            Console.Error.WriteLine("No API keys — serving tools only (no agent/run)");
        }

        try
        {
            if (useMcp)
            {
                await Scanner.Agent.Server.AgentServerFactory.RunMcpServerAsync(fullPath, brain, ct);
            }
            else
            {
                await Scanner.Agent.Server.AgentServerFactory.RunRestServerAsync(fullPath, port, brain, ct);
            }
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Server error: {ex.Message}");
            return 1;
        }
    }
}
