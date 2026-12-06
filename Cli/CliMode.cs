using System.Threading.Channels;
using OpenCodeReview.Harness;
using OpenCodeReview.Harness.Models;
using OpenCodeReview.Harness.Skills;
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
    /// <summary>Maximum LLM tool-use rounds per file review. Default 3. Set via /loop.</summary>
    private static int _maxLlmRounds = 3;
    private static bool _deepReview = false;

    private static CancellationTokenSource? _currentOperationCts;
    private static readonly object _consoleLock = new();
    private static readonly List<CancellationTokenSource> _scanCtsList = new();
    private static int _scanCounter;

    /// <summary>Code graph from the most recent harness scan, kept for graph-based Q&A.</summary>
    private static OpenCodeReview.Graph.Core.IGraphStore? _graphStore;
    private static string? _graphProjectPath;
    private static DateTime? _graphBuiltAt;

    /// <summary>Cancels the running chat request, or any running background scans.</summary>
    public static bool TryCancelCurrentOperation()
    {
        var op = _currentOperationCts;
        if (op != null)
        {
            op.Cancel();
            return true;
        }
        lock (_scanCtsList)
        {
            if (_scanCtsList.Count == 0) return false;
            foreach (var c in _scanCtsList) c.Cancel();
            return true;
        }
    }

    public static int ActiveScanCount
    {
        get { lock (_scanCtsList) return _scanCtsList.Count; }
    }

    private static void WriteProgress(string message)
    {
        lock (_consoleLock)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine(message);
            Console.ResetColor();
        }
    }

    private static void PromptForInput()
    {
        lock (_consoleLock)
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write("  GrimLens> ");
            Console.ResetColor();
        }
    }

    public static async Task RunAsync(ModelProviderStore store, CancellationToken ct)
    {
        PrintBanner();

        if (store.AvailableProviders.Count == 0)
        {
            Console.WriteLine("  No models available. Let's configure API keys.");
            Console.WriteLine("  (Local providers like Ollama/LM Studio/OpenCode are auto-detected when running)");
            Console.WriteLine();
            await SetupApiKeysAsync(store, ct);
        }

        var provider = store.GetDefaultProvider();
        if (provider == null)
        {
            Console.WriteLine("  No model available. Exiting.");
            return;
        }
        if (string.IsNullOrEmpty(store.LastSelectedProvider))
        {
            store.SetLastSelected(provider.Name);
        }

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  Model: ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"{provider.Name} ({provider.ModelId})");
        Console.ResetColor();
        Console.WriteLine();

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  Quick start:");
        Console.WriteLine("    Type a prompt to chat.");
        Console.WriteLine("    /models      list models (then /model <number>)");
        Console.WriteLine("    /model       switch model");
        Console.WriteLine("    /loop <n>    set LLM loop rounds");
        Console.WriteLine("    /deep        enable slow cross-check rounds 2-3");
        Console.WriteLine("    /help        all commands");
        Console.WriteLine("    /exit        leave the CLI");
        Console.ResetColor();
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

    private static async Task ShowApiKeyStatusAsync(ModelProviderStore store, CancellationToken ct)
    {
        var groups = store.GetApiKeyGroups();
        if (groups.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("  No providers require API keys.");
            Console.ResetColor();
            return;
        }

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╔═══════════════════════════════════════════════════════════╗");
        Console.WriteLine("  ║              GrimLens — API Key Status                    ║");
        Console.WriteLine("  ╚═══════════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();

        foreach (var group in groups)
        {
            var groupProviders = store.AllProviders.Where(p =>
                p.Group.Equals(group, StringComparison.OrdinalIgnoreCase)).ToList();

            var hasKey = groupProviders.Any(p => !string.IsNullOrEmpty(p.ApiKey));
            var modelNames = string.Join(", ", groupProviders.Select(p => p.ModelId).Take(3));
            if (groupProviders.Count > 3) modelNames += $" +{groupProviders.Count - 3} more";

            Console.Write("    ");
            if (hasKey)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.Write("● ");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Write("○ ");
            }

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write($"{group,-18}");
            Console.ResetColor();

            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write($"  {modelNames}");
            Console.ResetColor();

            if (hasKey)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.Write("  [configured]");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("  [no key]");
            }

            Console.ResetColor();
            Console.WriteLine();
        }

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  Use /apikey <group> to set a key. Example: /apikey openai");
        Console.ResetColor();
        Console.WriteLine();

        await Task.CompletedTask;
    }

    private static async Task SetupApiKeyForGroupAsync(ModelProviderStore store, string targetGroup, CancellationToken ct)
    {
        var groups = store.GetApiKeyGroups();
        var matchedGroup = groups.FirstOrDefault(g =>
            g.Equals(targetGroup, StringComparison.OrdinalIgnoreCase));

        if (matchedGroup == null)
        {
            // Fuzzy match
            matchedGroup = groups.FirstOrDefault(g =>
                g.Contains(targetGroup, StringComparison.OrdinalIgnoreCase));
        }

        if (matchedGroup == null)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"  Unknown group: {targetGroup}");
            Console.Write("  Available: ");
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(string.Join(", ", groups));
            Console.ResetColor();
            return;
        }

        var groupProviders = store.AllProviders.Where(p =>
            p.Group.Equals(matchedGroup, StringComparison.OrdinalIgnoreCase)).ToList();

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write($"  {matchedGroup}");
        Console.ResetColor();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write($" ({groupProviders.Count} model(s): {string.Join(", ", groupProviders.Select(p => p.ModelId).Take(3))})");
        Console.ResetColor();
        Console.WriteLine();

        Console.Write("  Enter API key: ");
        var key = ReadSecureInput();
        Console.WriteLine();

        if (!string.IsNullOrWhiteSpace(key))
        {
            store.SetGroupKey(matchedGroup, key);
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ Key saved for {matchedGroup} — {groupProviders.Count} model(s) activated");
            Console.ResetColor();
        }
        else
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("  Skipped.");
            Console.ResetColor();
        }

        await Task.CompletedTask;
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

    // ── Agent System Prompt ────────────────────────────────────────────────

    private const string AgentSystemPrompt = """
        You are GrimLens — a security-focused code review agent. You help users analyze source code for vulnerabilities, security issues, and code quality problems.

        ## Your Capabilities
        - **Source code scanning**: Analyze directories or files for security vulnerabilities using multiple detection engines (Semgrep, CodeQL, pattern matching, taint analysis, dependency checking)
        - **Security review**: Review code for OWASP Top 10, injection flaws, authentication issues, cryptographic weaknesses, and more
        - **Code quality**: Identify code smells, complexity issues, and maintainability problems
        - **Threat modeling**: Analyze attack surfaces and potential threat vectors in codebases

        ## How to Trigger a Scan
        When the user asks you to scan, review, or analyze source code, you MUST respond with a JSON tool call block at the END of your message:

        ```grimlens-action
        {"action":"scan","path":"<absolute_or_relative_path>","pipeline":"harness","options":{}}
        ```

        Pipeline options: "harness" (default, Graph+BuiltInVulnScan+Semgrep+CodeQL+LLM), "legacy" (LLM-only)
        Options: "codeql":true, "no_semgrep":true, "no_graph":true, "no_dataflow":true, "scanner_only":true, "verbose":true, "language":"csharp"

        ## Rules
        - If the user mentions a path, use it in the scan action
        - If no path is given but context suggests scanning, ask which directory
        - For general security questions (not about a specific codebase), answer directly without triggering a scan
        - When a "Code graph context" block is provided, answer structure questions (who calls what, where is X defined, cross-file relations) FROM THE GRAPH — never trigger a scan just to re-read the code
        - Only trigger a scan when the user explicitly asks for a NEW vulnerability scan or when the question needs code content the graph does not contain
        - Always respond in English by default (GrimLens is an international tool); switch language only if the user explicitly asks for another language
        - Be concise and direct — you are a security tool, not a chatbot
        - When introducing yourself, mention your scanning capabilities briefly
        """;

    // ── Conversational Agent Loop ───────────────────────────────────────

    private static async Task CommandLoopAsync(
        ModelProviderStore store,
        ModelProviderConfig provider,
        CancellationToken ct)
    {
        var chatClient = new UnifiedChatClient();
        var conversationHistory = new List<ChatMessage>
        {
            ChatMessage.System(AgentSystemPrompt)
        };
        var historyLock = new object();
        void AppendHistory(ChatMessage msg) { lock (historyLock) conversationHistory.Add(msg); }

        // Async input queue so the user can keep typing while a scan runs.
        var inputQueue = System.Threading.Channels.Channel.CreateUnbounded<string>();

        async Task ProcessNaturalLanguageAsync(string queuedLine)
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _currentOperationCts = opCts;
            var ct2 = opCts.Token;

            List<ChatMessage> snapshot;
            lock (historyLock)
            {
                conversationHistory.Add(ChatMessage.User(queuedLine));
                if (conversationHistory.Count > 41)
                {
                    var system = conversationHistory[0];
                    conversationHistory = [system, .. conversationHistory.Skip(conversationHistory.Count - 40)];
                }
                snapshot = conversationHistory.ToList();
            }

            // Graph-based Q&A: if a code graph exists from a previous scan, inject a compact
            // context block so the model answers structure questions without re-reading files.
            var graphStore = _graphStore;
            if (graphStore != null && graphStore.NodeCount > 0)
            {
                try
                {
                    var graphCtx = GraphQa.BuildContext(graphStore, queuedLine);
                    if (!string.IsNullOrEmpty(graphCtx))
                    {
                        snapshot =
                        [
                            .. snapshot,
                            ChatMessage.System(
                                $"Project graph index ({_graphBuiltAt:HH:mm}, {_graphStore?.NodeCount ?? 0} nodes, built from {_graphProjectPath}):\n{graphCtx}")
                        ];
                    }
                }
                catch
                {
                    // Graph Q&A is best-effort; fall through to normal chat
                }
            }

            try
            {
                var responseTask = chatClient.CompleteAsync(snapshot, provider, cancellationToken: ct2);
                var spinnerFrames = new[] { "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };
                int spinnerIndex = 0;
                while (!responseTask.IsCompleted)
                {
                    lock (_consoleLock) Console.Write($"\r  {spinnerFrames[spinnerIndex % spinnerFrames.Length]} ");
                    spinnerIndex++;
                    try { await Task.Delay(80, ct2); }
                    catch (OperationCanceledException) { break; }
                }
                lock (_consoleLock) Console.Write("\r     \r");

                var response = await responseTask;
                var content = response.Content?.Trim() ?? "";
                AppendHistory(ChatMessage.Assistant(content));

                var (displayText, action) = ExtractAgentAction(content);

                lock (_consoleLock)
                {
                    Console.WriteLine();
                    if (!string.IsNullOrEmpty(displayText))
                    {
                        Console.ForegroundColor = ConsoleColor.White;
                        foreach (var responseLine in displayText.Split('\n'))
                            Console.WriteLine($"  {responseLine}");
                        Console.ResetColor();
                    }
                }

                if (action != null)
                {
                    // Scan runs in the background; the CLI loop stays responsive for chat.
                    LaunchScanInBackground(chatClient, provider, action, ct2,
                        onFinished: summary =>
                        {
                            if (summary != null)
                                AppendHistory(ChatMessage.Assistant($"[background scan result] {summary}"));
                        });
                }
                Console.WriteLine();
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("  Cancelled.");
                lock (historyLock)
                {
                    if (conversationHistory.Count > 1 && conversationHistory[^1].Role == "user")
                        conversationHistory.RemoveAt(conversationHistory.Count - 1);
                }
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"  Error: {ex.Message}");
                Console.ResetColor();
                lock (historyLock)
                {
                    if (conversationHistory.Count > 1 && conversationHistory[^1].Role == "user")
                        conversationHistory.RemoveAt(conversationHistory.Count - 1);
                }
                Console.WriteLine();
            }
            finally
            {
                _currentOperationCts = null;
            }
        }

        // Worker: processes queued input (slash commands + prompts) sequentially.
        var worker = Task.Run(async () =>
        {
            await foreach (var queued in inputQueue.Reader.ReadAllAsync(ct))
            {
                var trimmed = queued.Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;

                if (trimmed.StartsWith('/'))
                {
                    var tokens = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    var cmd = tokens[0].ToLowerInvariant();
                    switch (cmd)
                    {
                        case "/model" when tokens.Length > 1:
                            if (int.TryParse(tokens[1], out var modelIdx))
                            {
                                var orderedModels = GetOrderedProviderList(store);
                                if (modelIdx >= 1 && modelIdx <= orderedModels.Count)
                                {
                                    provider = orderedModels[modelIdx - 1];
                                    store.SetLastSelected(provider.Name);
                                    Console.ForegroundColor = ConsoleColor.Green;
                                    Console.WriteLine($"  ✓ Switched to: {provider.Name} ({provider.ModelId})");
                                    Console.ResetColor();
                                }
                                else
                                {
                                    Console.ForegroundColor = ConsoleColor.Yellow;
                                    Console.WriteLine($"  Invalid index. Use /models to see providers (1-{orderedModels.Count}).");
                                    Console.ResetColor();
                                }
                            }
                            else
                            {
                                var searchTerm = string.Join(' ', tokens.Skip(1));
                                var match = store.AllProviders.FirstOrDefault(p =>
                                    p.Name.Contains(searchTerm, StringComparison.OrdinalIgnoreCase) ||
                                    p.ModelId.Contains(searchTerm, StringComparison.OrdinalIgnoreCase));
                                if (match != null)
                                {
                                    provider = match;
                                    store.SetLastSelected(provider.Name);
                                    Console.ForegroundColor = ConsoleColor.Green;
                                    Console.WriteLine($"  ✓ Switched to: {provider.Name} ({provider.ModelId})");
                                    Console.ResetColor();
                                }
                                else
                                {
                                    Console.ForegroundColor = ConsoleColor.Yellow;
                                    Console.WriteLine($"  Model not found: {searchTerm}. Use /models to see all.");
                                    Console.ResetColor();
                                }
                            }
                            break;
                        case "/model":
                            // Listing here avoids fighting the input reader for stdin.
                            Console.WriteLine("  Use /model <number>. Current models:");
                            await HandleModelsCommand(store, chatClient, ct);
                            break;
                        case "/models":
                            await HandleModelsCommand(store, chatClient, ct);
                            break;
                        case "/models-refresh" or "/refresh":
                            Console.ForegroundColor = ConsoleColor.DarkGray;
                            Console.WriteLine("  Refreshing provider status...");
                            Console.ResetColor();
                            await HandleModelsCommand(store, chatClient, ct);
                            break;
                        case "/apikey" when tokens.Length > 2:
                            // /apikey <group> <key> — set key inline (stdin is owned by the input reader)
                            var grpName = tokens[1].Trim().ToLowerInvariant();
                            var keyArg = tokens[2];
                            store.SetGroupKey(grpName, keyArg);
                            Console.ForegroundColor = ConsoleColor.Green;
                            Console.WriteLine($"  ✓ Key saved for group '{grpName}'.");
                            Console.ResetColor();
                            break;
                        case "/apikey" when tokens.Length > 1:
                            var targetGroup = string.Join(' ', tokens.Skip(1)).Trim().ToLowerInvariant();
                            Console.WriteLine($"  Usage: /apikey {targetGroup} <key>   (pass the key inline; it is saved to ~/.grimlens/model-settings.json)");
                            break;
                        case "/apikey":
                            await ShowApiKeyStatusAsync(store, ct);
                            break;
                        case "/serve":
                            _ = Task.Run(async () =>
                            {
                                try { await HandleServeCommand(chatClient, provider, tokens, ct); }
                                catch (Exception ex) { WriteProgress($"  Server error: {ex.Message}"); }
                            });
                            Console.WriteLine("  Agent server starting in background (see messages above). You can keep chatting.");
                            break;
                        case "/clear":
                            lock (historyLock)
                            {
                                conversationHistory.Clear();
                                conversationHistory.Add(ChatMessage.System(AgentSystemPrompt));
                            }
                            Console.ForegroundColor = ConsoleColor.Green;
                            Console.WriteLine("  ✓ Conversation cleared.");
                            Console.ResetColor();
                            break;
                        case "/status":
                            var g = _graphStore;
                            var gInfo = g == null || g.NodeCount == 0
                                ? "no graph indexed yet (run a scan first)"
                                : $"{g.NodeCount} nodes / {g.EdgeCount} edges from {_graphProjectPath}";
                            Console.WriteLine($"  Active background scans: {ActiveScanCount} | loop={_maxLlmRounds} | deep={(_deepReview ? "on" : "off")}");
                            Console.WriteLine($"  Code graph: {gInfo}");
                            break;
                        case "/help":
                            PrintAgentHelp();
                            break;
                        case "/loop" when tokens.Length > 1:
                            if (int.TryParse(tokens[1], out var loopN) && loopN > 0)
                            {
                                _maxLlmRounds = loopN;
                                Console.ForegroundColor = ConsoleColor.Green;
                                Console.WriteLine($"  ✓ LLM loop set to {_maxLlmRounds} rounds per file.");
                                Console.ResetColor();
                            }
                            else
                            {
                                Console.ForegroundColor = ConsoleColor.Yellow;
                                Console.WriteLine("  Usage: /loop <positive number>");
                                Console.ResetColor();
                            }
                            break;
                        case "/loop":
                            Console.WriteLine($"  Current LLM loop: {_maxLlmRounds} rounds per file.");
                            break;
                        case "/deep":
                            _deepReview = !_deepReview;
                            Console.ForegroundColor = _deepReview ? ConsoleColor.Green : ConsoleColor.DarkGray;
                            Console.WriteLine($"  Deep review rounds 2-3: {(_deepReview ? "ON" : "OFF")}");
                            Console.ResetColor();
                            break;
                        case "/exit" or "/quit" or "/q":
                            int scans = ActiveScanCount;
                            if (scans > 0)
                                Console.WriteLine($"  NOTE: {scans} background scan(s) will be cancelled on exit.");
                            Console.WriteLine("  Goodbye!");
                            try { inputQueue.Writer.Complete(); } catch (ChannelClosedException) { }
                            return;
                        default:
                            Console.ForegroundColor = ConsoleColor.Yellow;
                            Console.WriteLine($"  Unknown command: {cmd}. Type /help for usage.");
                            Console.ResetColor();
                            break;
                    }
                    Console.WriteLine();
                }
                else
                {
                    await ProcessNaturalLanguageAsync(trimmed);
                }

                PromptForInput();
            }
        }, ct);

        // Input reader: keeps accepting input while worker processes.
        PromptForInput();

        var reader = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var input = Console.ReadLine();
                if (input == null)
                {
                    try { inputQueue.Writer.Complete(); } catch (ChannelClosedException) { }
                    return;
                }
                var trimmedInput = input.Trim();
                if (string.IsNullOrEmpty(trimmedInput)) continue;
                await inputQueue.Writer.WriteAsync(trimmedInput, ct);
            }
        }, ct);

        try
        {
            await worker;
        }
        catch (OperationCanceledException)
        {
            // ignore
        }
        try { inputQueue.Writer.Complete(); } catch (ChannelClosedException) { }
        try { await reader; } catch (OperationCanceledException) { }
    }

    // ── Agent Action Parsing ────────────────────────────────────────────

    private static (string displayText, AgentAction? action) ExtractAgentAction(string content)
    {
        const string actionStart = "```grimlens-action";
        const string actionEnd = "```";

        var startIdx = content.IndexOf(actionStart, StringComparison.OrdinalIgnoreCase);
        if (startIdx < 0)
            return (content, null);

        var jsonStart = startIdx + actionStart.Length;
        var endIdx = content.IndexOf(actionEnd, jsonStart, StringComparison.Ordinal);
        if (endIdx < 0)
            return (content, null);

        var jsonStr = content[jsonStart..endIdx].Trim();
        var displayText = content[..startIdx].TrimEnd();

        try
        {
            var action = System.Text.Json.JsonSerializer.Deserialize<AgentAction>(jsonStr,
                new System.Text.Json.JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });
            return (displayText, action);
        }
        catch
        {
            return (content, null);
        }
    }

    private static async Task<string?> ExecuteAgentAction(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        AgentAction action,
        CancellationToken ct)
    {
        // Accept "review"/"analyze" as aliases for "scan"
        if (!string.Equals(action.Action, "scan", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(action.Action, "review", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(action.Action, "analyze", StringComparison.OrdinalIgnoreCase))
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"  Unknown action: {action.Action}");
            Console.ResetColor();
            return null;
        }

        if (string.IsNullOrEmpty(action.Path))
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  No path specified for scan.");
            Console.ResetColor();
            return null;
        }

        var fullPath = Path.GetFullPath(action.Path);
        if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Path not found: {fullPath}");
            Console.ResetColor();
            return null;
        }

        var opts = action.Options ?? new AgentActionOptions();
        var pipeline = action.Pipeline?.ToLowerInvariant() ?? "harness";

        var scanOptions = new ScanOptions
        {
            TargetPath = fullPath,
            Language = opts.Language,
            MaxConcurrency = 4,
            UseCodeql = opts.Codeql,
            UseSemgrep = !opts.NoSemgrep,
            UseGraph = !opts.NoGraph,
            UseHarness = pipeline == "harness",
            OutputDirectory = "grimlens-output",
            SkipNvdUpdate = true,
            Verbose = opts.Verbose,
            MaxLlmRounds = _maxLlmRounds,
            DeepReview = _deepReview
        };

        Console.WriteLine($"  Scanning: {fullPath}");
        Console.WriteLine();

        // Build scan tokens for HandleScanCommand compatibility
        var tokenList = new List<string> { "scan", fullPath };
        if (opts.Codeql) tokenList.Add("--codeql");
        if (opts.NoCodeql) tokenList.Add("--no-codeql");
        if (opts.NoSemgrep) tokenList.Add("--no-semgrep");
        if (opts.NoGraph) tokenList.Add("--no-graph");
        if (opts.NoDataflow) tokenList.Add("--no-dataflow");
        if (opts.Verbose) tokenList.Add("--verbose");
        if (pipeline == "legacy") tokenList.Add("--legacy");
        if (!string.IsNullOrEmpty(opts.Language)) { tokenList.Add("--lang"); tokenList.Add(opts.Language); }
        if (!string.IsNullOrEmpty(opts.Skill)) { tokenList.Add("--skill"); tokenList.Add(opts.Skill); }

        return await HandleScanCommand(chatClient, provider, tokenList.ToArray(), ct);
    }

    /// <summary>Launches an agent scan action in the background so the CLI stays responsive.</summary>
    private static void LaunchScanInBackground(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        AgentAction action,
        CancellationToken ct,
        Action<string?> onFinished)
    {
        var scanCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int scanId;
        lock (_scanCtsList)
        {
            _scanCtsList.Add(scanCts);
            scanId = ++_scanCounter;
        }
        WriteProgress($"  ▶ Scan #{scanId} started in background — you can keep chatting; progress streams here.");
        PromptForInput();

        _ = Task.Run(async () =>
        {
            string? result = null;
            try
            {
                result = await ExecuteAgentAction(chatClient, provider, action, scanCts.Token);
            }
            catch (OperationCanceledException)
            {
                WriteProgress($"  ◀ Scan #{scanId} cancelled.");
            }
            catch (Exception ex)
            {
                WriteProgress($"  ◀ Scan #{scanId} error: {ex.Message}");
            }
            finally
            {
                lock (_scanCtsList) _scanCtsList.Remove(scanCts);
                scanCts.Dispose();
                if (result != null)
                    WriteProgress($"  ◀ Scan #{scanId} done — {result}");
                try { onFinished(result); } catch { }
                if (ActiveScanCount == 0)
                    PromptForInput();
            }
        });
    }

    // ── Agent Action Models ──────────────────────────────────────────────

    private sealed class AgentAction
    {
        public string Action { get; set; } = "";
        public string? Path { get; set; }
        public string? Pipeline { get; set; }
        public AgentActionOptions? Options { get; set; }
    }

    private sealed class AgentActionOptions
    {
        public bool Codeql { get; set; }
        public bool NoCodeql { get; set; }
        public bool NoSemgrep { get; set; }
        public bool NoGraph { get; set; }
        public bool NoDataflow { get; set; }
        public bool ScannerOnly { get; set; }
        public bool Verbose { get; set; }
        public string? Language { get; set; }
        public string? Skill { get; set; }
    }

    private static void PrintAgentHelp()
    {
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  ╭──────────────────────────────────────────────────╮");
        Console.WriteLine("  │  Commands (prefix with /)                       │");
        Console.WriteLine("  ├──────────────────────────────────────────────────┤");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/models");
        Console.ResetColor();
        Console.WriteLine("      list all models with status           │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/model <n>");
        Console.ResetColor();
        Console.WriteLine("   switch model by number or name        │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/apikey");
        Console.ResetColor();
        Console.WriteLine("      show API key status per group        │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/apikey <grp>");
        Console.ResetColor();
        Console.WriteLine("  set key for a provider group       │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/clear");
        Console.ResetColor();
        Console.WriteLine("       clear conversation history           │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/loop <n>");
        Console.ResetColor();
        Console.WriteLine("  set LLM loop rounds per file (def 3) │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/deep");
        Console.ResetColor();
        Console.WriteLine("         enable slow cross-check rounds    │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/help");
        Console.ResetColor();
        Console.WriteLine("        show this help                      │");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("  │  ");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write("/exit");
        Console.ResetColor();
        Console.WriteLine("        exit GrimLens                       │");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  ╰──────────────────────────────────────────────────╯");
        Console.ResetColor();
        Console.WriteLine();
    }

    // ── Scan Command Handler ────────────────────────────────────────────────

    private static async Task<string?> HandleScanCommand(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        string[] tokens,
        CancellationToken ct)
    {
        // Find target path (first non-flag argument after "scan")
        string? targetPath = null;
        bool useCodeql = false;
        bool noCodeql = false;
        bool noSemgrep = false;
        bool noGraph = false;
        bool noDataflow = false;
        bool legacyMode = false;
        bool skipNvdUpdate = true;
        bool verbose = false;
        int concurrency = 4;
        string? language = null;
        string? background = null;
        string? skillId = null;
        string outputDir = "grimlens-output";

        for (int i = 1; i < tokens.Length; i++)
        {
            switch (tokens[i])
            {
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
                case "--skill" when i + 1 < tokens.Length:
                    skillId = tokens[++i];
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
            Console.WriteLine("  Usage: scan <path> [--codeql|--no-codeql] [--no-semgrep] [--no-graph] [--no-dataflow] [--legacy] [--skill security-review|memory-safety|code-quality|threat-model]");
            return null;
        }

        var fullPath = Path.GetFullPath(targetPath);
        if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Path not found: {fullPath}");
            Console.ResetColor();
            return null;
        }

        var options = new ScanOptions
        {
            TargetPath = fullPath,
            Language = language,
            MaxConcurrency = concurrency,
            RequirementBackground = background,
            UseCodeql = useCodeql,
            NoCodeql = noCodeql,
            UseSemgrep = !noSemgrep,
            UseGraph = !noGraph,
            UseDataFlow = !noDataflow,
            UseHarness = !legacyMode,
            OutputDirectory = outputDir,
            SkipNvdUpdate = skipNvdUpdate,
            Verbose = verbose,
            MaxLlmRounds = _maxLlmRounds,
            DeepReview = _deepReview
        };

        // Scan starts immediately; detailed config is shown in the final report.

        try
        {
            if (legacyMode)
            {
                return await RunLegacyScan(chatClient, provider, options, ct);
            }
            else
            {
                return await RunHarnessScan(chatClient, provider, options, skillId, ct);
            }
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("  Scan cancelled.");
            return null;
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Scan error: {ex.Message}");
            Console.ResetColor();
            return null;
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

    private static async Task<string> RunHarnessScan(
        UnifiedChatClient chatClient,
        ModelProviderConfig provider,
        ScanOptions options,
        string? skillId,
        CancellationToken ct)
    {
        var skill = new SkillRegistry().GetOrDefault(skillId);
        Console.WriteLine($"  Skill: {skill.Name} — {skill.Description}");

        var brain = new HarnessBrain(chatClient, provider, options, skill: skill)
        {
            Progress = WriteProgress
        };
        var result = await brain.RunAsync(options.TargetPath, ct);

        // Keep the code graph for graph-based Q&A (no re-scan needed to answer structure questions)
        _graphStore = brain.GraphStore;
        _graphProjectPath = options.TargetPath;
        _graphBuiltAt = DateTime.UtcNow;

        // Generate JSON + HTML report
        var outputDir = Path.GetFullPath(options.OutputDirectory);
        var scannerReport = new OpenCodeReview.Scanner.Models.UnifiedScanReport
        {
            ScanDate = DateTime.UtcNow,
            SourceDirectory = options.TargetPath,
            TotalDuration = result.Duration,
            TotalFilesScanned = result.FilesScanned,
            Findings = result.Findings.Select(f => new OpenCodeReview.Scanner.Models.ScannerFinding
            {
                Source = f.SourceTool,
                Title = f.Category,
                Severity = f.Severity,
                Description = f.Message,
                FilePath = f.FilePath,
                LineNumber = f.LineNumber,
                CodeSnippet = f.CodeSnippet ?? "",
                Confidence = f.Confidence,
                RuleId = f.RuleId,
                Flows = f.Flows,
                Exploit = f.Exploit
            }).ToList()
        };

        var (jsonPath, htmlPath) = ScannerReportGenerator.Generate(scannerReport, outputDir);
        result.OutputDirectory = outputDir;

        PrintHarnessResults(result, jsonPath, htmlPath);

        return $"Scan of {options.TargetPath} finished: {result.TotalFindings} findings " +
               $"(pattern: {Math.Max(result.PatternFindings, 0)}, secrets: {Math.Max(result.SecretFindings, 0)}, " +
               $"llm: {result.Findings.Count(f => f.DetectionMethod == "llm_review")}). " +
               $"Report: {jsonPath} / {htmlPath}";
    }

    private static void PrintHarnessResults(HarnessScanResult result, string? jsonPath = null, string? htmlPath = null)
    {
        // ── Stats box ──
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╔══════════════════════════════════════════════════════════╗");
        Console.WriteLine("  ║  GrimLens — Scan Complete                               ║");
        Console.WriteLine("  ╠══════════════════════════════════════════════════════════╣");
        Console.ResetColor();

        WriteStatLine("Files scanned", $"{result.FilesScanned}", "Duration", $"{result.Duration.TotalSeconds:F1}s");
        WriteStatLine("Total findings", $"{result.TotalFindings}", "Graph", result.GraphStats ?? "off");

        if (result.SemgrepFindings >= 0)
            WriteStatLine("Semgrep", $"{result.SemgrepFindings}", "LLM", $"{result.Findings.Count(f => f.DetectionMethod == "llm_review")}");
        if (result.CodeqlFindings >= 0)
            WriteStatLine("CodeQL", $"{result.CodeqlFindings}", "", "");
        if (result.RetireJsFindings >= 0)
            WriteStatLine("RetireJS", $"{result.RetireJsFindings}", "", "");
        if (result.DependencyCheckFindings >= 0)
            WriteStatLine("DepCheck", $"{result.DependencyCheckFindings}", "", "");
        if (result.PatternFindings >= 0)
            WriteStatLine("Pattern", $"{result.PatternFindings}", "Secrets", $"{Math.Max(result.SecretFindings, 0)}");

        if (!string.IsNullOrEmpty(jsonPath) || !string.IsNullOrEmpty(htmlPath))
        {
            WriteStatLine("JSON", jsonPath ?? "", "HTML", htmlPath ?? "");
        }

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

                // Native exploit hint + multi-path detail
                if (finding.Exploit is { } hint)
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine($"    Exploit: {hint.Title} [{hint.Cwe}] — {hint.Primitive}");
                    if (!string.IsNullOrEmpty(hint.PocShape))
                        Console.WriteLine($"    PoC: {hint.PocShape}");
                    Console.ResetColor();
                }
                if (finding.Flows.Count > 1)
                {
                    Console.ForegroundColor = ConsoleColor.DarkMagenta;
                    foreach (var flow in finding.Flows.Take(6))
                    {
                        Console.WriteLine(
                            $"    Path: {flow.Source.Kind} L{flow.Source.Line} ({flow.Source.Variable})" +
                            (flow.FieldOrigin is { } fo ? $" field={fo.Variable}" : "") +
                            (flow.Caller.Length > 0 ? $" via {flow.Caller}:{flow.CallerLine}" : "") +
                            $" → L{flow.SinkLine} size={flow.SizeExpression} conf={flow.Confidence:P0}");
                    }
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

    private static async Task<string> RunLegacyScan(
        IChatClient chatClient,
        ModelProviderConfig provider,
        ScanOptions options,
        CancellationToken ct)
    {
        var agent = new ScanAgent(chatClient, provider, options);
        var results = await agent.RunAsync(ct);
        PrintLegacyResults(results);
        return $"Legacy scan of {options.TargetPath} finished: {results.Count} issue(s).";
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
        Console.ForegroundColor = ConsoleColor.DarkMagenta;
        Console.WriteLine("  ╔═══════════════════════════════════════════════════════════╗");
        Console.WriteLine("  ║              GrimLens — Model Providers                   ║");
        Console.WriteLine("  ╚═══════════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();

        // Use shared ordered list for consistent numbering with /model <number>
        var groupOrder = new[]
        {
            ("Anthropic", ProviderType.Anthropic, (string?)null),
            ("Codex", ProviderType.Codex, null),
            ("Deep Hat V3 (Kindo)", ProviderType.OpenAi, "kindo"),
            ("GitHub Copilot", ProviderType.Copilot, null),
            ("Groq", ProviderType.OpenAi, "groq"),
            ("LM Studio", ProviderType.LmStudio, null),
            ("Local GGUF", ProviderType.LlamaSharp, null),
            ("Ollama", ProviderType.Ollama, null),
            ("OpenAI", ProviderType.OpenAi, "openai"),
            ("OpenCode free", ProviderType.OpenCode, "opencode-free"),
            ("OpenCode local", ProviderType.OpenCode, "opencode-local"),
            ("OpenCode Go", ProviderType.OpenCode, "opencode-go"),
            ("OpenRouter", ProviderType.OpenAi, "openrouter"),
        };

        int globalIdx = 1;
        var allProviders = store.AllProviders;
        var availableSet = new HashSet<string>(
            store.AvailableProviders.Select(p => p.Name), StringComparer.OrdinalIgnoreCase);

        foreach (var (groupLabel, type, groupFilter) in groupOrder)
        {
            IEnumerable<ModelProviderConfig> groupProviders;

            if (groupFilter != null)
            {
                groupProviders = allProviders.Where(p =>
                    p.Type == type &&
                    p.Group.Equals(groupFilter, StringComparison.OrdinalIgnoreCase));
            }
            else
            {
                groupProviders = allProviders.Where(p => p.Type == type);
            }

            var list = groupProviders.ToList();
            if (list.Count == 0) continue;

            // Group header
            var typeColor = type switch
            {
                ProviderType.Anthropic => ConsoleColor.Magenta,
                ProviderType.Ollama or ProviderType.LmStudio or ProviderType.LlamaSharp => ConsoleColor.Cyan,
                ProviderType.OpenCode => ConsoleColor.Yellow,
                ProviderType.Codex or ProviderType.Copilot => ConsoleColor.Blue,
                _ => ConsoleColor.Green
            };

            Console.ForegroundColor = typeColor;
            Console.WriteLine($"  ── {groupLabel} ──");
            Console.ResetColor();

            foreach (var provider in list)
            {
                var isAvailable = availableSet.Contains(provider.Name);

                // Number + status marker
                Console.Write("    ");
                if (isAvailable)
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.Write($"[{globalIdx,2}] ● ");
                }
                else
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.Write($"[{globalIdx,2}] ○ ");
                }

                // Name
                Console.ForegroundColor = typeColor;
                Console.Write($"{provider.Name,-32}");
                Console.ResetColor();

                // Model ID
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write(provider.ModelId);
                Console.ResetColor();

                // Status labels
                if (!provider.Enabled)
                {
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.Write("  [disabled]");
                    Console.ResetColor();
                }
                else if (provider.IsOAuth && string.IsNullOrEmpty(provider.ApiKey))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Write("  [needs login]");
                    Console.ResetColor();
                }
                else if (provider.RequiresApiKey && string.IsNullOrEmpty(provider.ApiKey))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Write("  [needs key]");
                    Console.ResetColor();
                }

                Console.WriteLine();
                globalIdx++;
            }
            Console.WriteLine();
        }

        // Legend
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"  Total: {globalIdx - 1} providers  ● = available  ○ = inactive");
        Console.WriteLine("  Use /model <number> or /model <name> to switch");
        Console.ResetColor();
        Console.WriteLine();

        await Task.CompletedTask;
    }

    /// <summary>
    /// Returns providers in the same grouped order as /models displays them.
    /// Used by both /models (display) and /model <number> (selection) to ensure consistent numbering.
    /// </summary>
    private static List<ModelProviderConfig> GetOrderedProviderList(ModelProviderStore store)
    {
        var groupOrder = new[]
        {
            ("Anthropic", ProviderType.Anthropic, (string?)null),
            ("Codex", ProviderType.Codex, null),
            ("Deep Hat V3 (Kindo)", ProviderType.OpenAi, "kindo"),
            ("GitHub Copilot", ProviderType.Copilot, null),
            ("Groq", ProviderType.OpenAi, "groq"),
            ("LM Studio", ProviderType.LmStudio, null),
            ("Local GGUF", ProviderType.LlamaSharp, null),
            ("Ollama", ProviderType.Ollama, null),
            ("OpenAI", ProviderType.OpenAi, "openai"),
            ("OpenCode free", ProviderType.OpenCode, "opencode-free"),
            ("OpenCode local", ProviderType.OpenCode, "opencode-local"),
            ("OpenCode Go", ProviderType.OpenCode, "opencode-go"),
            ("OpenRouter", ProviderType.OpenAi, "openrouter"),
        };

        var allProviders = store.AllProviders;
        var result = new List<ModelProviderConfig>();

        foreach (var (_, type, groupFilter) in groupOrder)
        {
            IEnumerable<ModelProviderConfig> groupProviders;

            if (groupFilter != null)
            {
                groupProviders = allProviders.Where(p =>
                    p.Type == type &&
                    p.Group.Equals(groupFilter, StringComparison.OrdinalIgnoreCase));
            }
            else
            {
                groupProviders = allProviders.Where(p => p.Type == type);
            }

            result.AddRange(groupProviders);
        }

        return result;
    }
}
