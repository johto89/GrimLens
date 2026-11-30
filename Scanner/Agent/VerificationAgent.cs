using System.Text.Json;
using OpenCodeReview.Scanner.Models;
using OpenCodeReview.Scanner.Agent.Tools;

namespace OpenCodeReview.Scanner.Agent;

/// <summary>
/// Phase 2 — adversarial-review LLM Agent.
///
/// Input: UnifiedScanReport JSON from Phase 1.
/// Process: A GrimLensAgent with pluggable tools reads each finding, reads the actual source code,
///          cross-references patterns, and issues a verdict: confirmed / false_positive / needs_review.
/// Output: Updated UnifiedScanReport (findings now carry AgentVerdict + AgentReasoning).
///
/// Architecture:
///  - Uses GrimLensAgent internally (ILlmBrain + IAgentTool[])
///  - Brain is AI-agnostic — any LLM can power the verification
///  - Tools: read_source, search_code, pattern_lookup, list_files
///  - Also supports batch mode (direct LLM call without tools) for speed
/// </summary>
public sealed class VerificationAgent
{
    private readonly ILlmBrain _brain;
    private readonly VerificationOptions _options;

    /// <summary>
    /// Create verification agent with an AI-agnostic brain.
    /// </summary>
    public VerificationAgent(ILlmBrain brain, VerificationOptions? options = null)
    {
        _brain = brain;
        _options = options ?? new VerificationOptions();
    }

    /// <summary>
    /// Verify all findings in the report. Updates findings in-place.
    /// Returns the same report with agent verdicts populated.
    /// </summary>
    public async Task<UnifiedScanReport> VerifyAsync(
        UnifiedScanReport report,
        CancellationToken ct = default)
    {
        ScanTrace.Write($"[Agent] Starting verification of {report.Findings.Count} findings");

        if (_options.UseAgentMode)
        {
            await VerifyWithAgentAsync(report, ct);
        }
        else
        {
            await VerifyWithBatchAsync(report, ct);
        }

        return report;
    }

    /// <summary>
    /// Agent mode: GrimLensAgent with tools does deep analysis per finding group.
    /// Slower but more thorough — agent can read source, search patterns, trace data flow.
    /// </summary>
    private async Task VerifyWithAgentAsync(UnifiedScanReport report, CancellationToken ct)
    {
        // Build tools scoped to this project
        var tools = new List<IAgentTool>
        {
            new ReadSourceTool(report.SourceDirectory),
            new SearchCodeTool(report.SourceDirectory),
            new ListFilesTool(report.SourceDirectory)
        };

        // Add pattern lookup if PatternService available
        try
        {
            var patternService = new Scanner.Core.PatternService();
            tools.Add(new PatternLookupTool(patternService));
        }
        catch { /* pattern service optional */ }

        var agent = new GrimLensAgent(_brain, tools, _options.MaxAgentIterations);

        // Group findings by file
        var byFile = report.Findings
            .GroupBy(f => f.FilePath)
            .ToList();

        int verified = 0;
        int confirmed = 0;
        int falsePositive = 0;
        int needsReview = 0;

        foreach (var fileGroup in byFile)
        {
            if (ct.IsCancellationRequested) break;

            var filePath = fileGroup.Key;
            var findings = fileGroup.ToList();

            // Build findings description for agent
            var findingsText = new System.Text.StringBuilder();
            for (int i = 0; i < findings.Count; i++)
            {
                var f = findings[i];
                findingsText.AppendLine($"""
                    === Finding #{i + 1} ===
                    Source: {f.Source}
                    Title: {f.Title}
                    Severity: {f.Severity}
                    Line: {f.LineNumber}
                    Description: {f.Description}
                    Code snippet: {f.CodeSnippet}
                    Evidence: {f.Evidence ?? "none"}
                    CVEs: {(f.Cves.Count > 0 ? string.Join(", ", f.Cves) : "none")}
                    Confidence: {f.Confidence:P0}
                    """);
            }

            var userMessage = $$"""
                Verify these {{findings.Count}} finding(s) in file: {{filePath}}

                {{findingsText}}

                Use the available tools to:
                1. Read the actual source code around each finding (read_source)
                2. Search for sanitizers, validators, or related security patterns (search_code)
                3. Look up vulnerability pattern details if needed (pattern_lookup)

                After analysis, provide your final verdict for each finding in this JSON format:
                ```json
                [
                  {
                    "index": 1,
                    "verdict": "confirmed" | "false_positive" | "needs_review",
                    "reasoning": "Brief explanation"
                  }
                ]
                ```
                """;

            var result = await agent.RunAsync(VerificationSystemPrompt, userMessage, ct);

            if (result.Success)
            {
                ParseAndApplyVerdicts(result.FinalText, findings);
            }
            else
            {
                MarkAllNeedsReview(findings, $"Agent failed: {result.FinalText}");
            }

            foreach (var f in findings)
            {
                verified++;
                switch (f.AgentVerdict)
                {
                    case "confirmed": confirmed++; break;
                    case "false_positive": falsePositive++; break;
                    default: needsReview++; break;
                }
            }

            ScanTrace.Write($"[Agent] Verified {verified}/{report.Findings.Count} " +
                $"(confirmed: {confirmed}, fp: {falsePositive}, review: {needsReview})");
        }

        ScanTrace.Write($"[Agent] Verification complete: " +
            $"{confirmed} confirmed, {falsePositive} false positive, {needsReview} needs review");
    }

    /// <summary>
    /// Batch mode: Direct LLM calls with code context embedded.
    /// Faster — no tool calling loop, but less thorough.
    /// </summary>
    private async Task VerifyWithBatchAsync(UnifiedScanReport report, CancellationToken ct)
    {
        var byFile = report.Findings
            .GroupBy(f => f.FilePath)
            .ToList();

        int verified = 0;
        int confirmed = 0;
        int falsePositive = 0;
        int needsReview = 0;

        foreach (var fileGroup in byFile)
        {
            if (ct.IsCancellationRequested) break;

            var filePath = fileGroup.Key;
            var findings = fileGroup.ToList();

            // Read source file once
            var fullPath = Path.IsPathRooted(filePath)
                ? filePath
                : Path.Combine(report.SourceDirectory, filePath);

            string[] sourceLines;
            try
            {
                if (!File.Exists(fullPath))
                {
                    ScanTrace.Write($"[Agent] File not found: {fullPath}");
                    MarkAllNeedsReview(findings, "Source file not found for verification.");
                    needsReview += findings.Count;
                    verified += findings.Count;
                    continue;
                }
                sourceLines = await File.ReadAllLinesAsync(fullPath, ct);
            }
            catch (Exception ex)
            {
                ScanTrace.Write($"[Agent] Error reading {fullPath}: {ex.Message}");
                MarkAllNeedsReview(findings, $"Error reading source: {ex.Message}");
                needsReview += findings.Count;
                verified += findings.Count;
                continue;
            }

            // Process in batches
            for (int i = 0; i < findings.Count; i += _options.BatchSize)
            {
                if (ct.IsCancellationRequested) break;

                var batch = findings.Skip(i).Take(_options.BatchSize).ToList();
                await VerifyBatchDirectAsync(batch, sourceLines, filePath, ct);

                foreach (var f in batch)
                {
                    verified++;
                    switch (f.AgentVerdict)
                    {
                        case "confirmed": confirmed++; break;
                        case "false_positive": falsePositive++; break;
                        default: needsReview++; break;
                    }
                }

                ScanTrace.Write($"[Agent] Verified {verified}/{report.Findings.Count} " +
                    $"(confirmed: {confirmed}, fp: {falsePositive}, review: {needsReview})");
            }
        }

        ScanTrace.Write($"[Agent] Verification complete: " +
            $"{confirmed} confirmed, {falsePositive} false positive, {needsReview} needs review");
    }

    /// <summary>
    /// Direct LLM call for a batch — no tool calling, code context embedded inline.
    /// </summary>
    private async Task VerifyBatchDirectAsync(
        List<ScannerFinding> findings,
        string[] sourceLines,
        string filePath,
        CancellationToken ct)
    {
        var findingsContext = new List<string>();
        for (int idx = 0; idx < findings.Count; idx++)
        {
            var f = findings[idx];
            var context = ExtractCodeContext(sourceLines, f.LineNumber, _options.ContextLines);
            findingsContext.Add($"""
                === Finding #{idx + 1} ===
                Source: {f.Source}
                Title: {f.Title}
                Severity: {f.Severity}
                Line: {f.LineNumber}
                Description: {f.Description}
                Code snippet from scanner: {f.CodeSnippet}
                Evidence: {f.Evidence ?? "none"}
                CVEs: {(f.Cves.Count > 0 ? string.Join(", ", f.Cves) : "none")}
                Confidence: {f.Confidence:P0}

                Code context (lines {Math.Max(1, f.LineNumber - _options.ContextLines)}-{Math.Min(sourceLines.Length, f.LineNumber + _options.ContextLines)}):
                ```
                {context}
                ```
                """);
        }

        var messages = new List<AgentMessage>
        {
            new() { Role = "system", Content = VerificationSystemPrompt },
            new()
            {
                Role = "user",
                Content = $"""
                    File: {filePath}

                    Verify these {findings.Count} finding(s). For each one, determine if it's a real vulnerability
                    or a false positive by analyzing the actual code context.

                    {string.Join("\n\n", findingsContext)}

                    Respond with JSON array only, no markdown fences.
                    """
            }
        };

        try
        {
            var response = await _brain.ThinkAsync(messages, tools: null, ct);
            var content = response.TextContent?.Trim() ?? "";

            // Strip markdown fences if present
            if (content.StartsWith("```"))
            {
                var firstNewline = content.IndexOf('\n');
                var lastFence = content.LastIndexOf("```");
                if (firstNewline > 0 && lastFence > firstNewline)
                    content = content[(firstNewline + 1)..lastFence].Trim();
            }

            ParseAndApplyVerdicts(content, findings);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[Agent] Brain error for {filePath}: {ex.Message}");
            MarkAllNeedsReview(findings, $"Agent error: {ex.Message}");
        }
    }

    private static void ParseAndApplyVerdicts(string json, List<ScannerFinding> findings)
    {
        // Extract JSON array from text if agent returned prose + JSON
        var arrayStart = json.IndexOf('[');
        var arrayEnd = json.LastIndexOf(']');
        if (arrayStart >= 0 && arrayEnd > arrayStart)
        {
            json = json[arrayStart..(arrayEnd + 1)];
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                MarkAllNeedsReview(findings, "Agent returned non-array response");
                return;
            }

            foreach (var item in doc.RootElement.EnumerateArray())
            {
                var index = item.TryGetProperty("index", out var idx) ? idx.GetInt32() - 1 : -1;
                if (index < 0 || index >= findings.Count) continue;

                var verdict = item.TryGetProperty("verdict", out var v) ? v.GetString() ?? "" : "";
                var reasoning = item.TryGetProperty("reasoning", out var r) ? r.GetString() ?? "" : "";

                verdict = verdict.ToLowerInvariant() switch
                {
                    "confirmed" or "true_positive" or "real" => "confirmed",
                    "false_positive" or "fp" or "safe" or "benign" => "false_positive",
                    _ => "needs_review"
                };

                findings[index].Verified = true;
                findings[index].AgentVerdict = verdict;
                findings[index].AgentReasoning = reasoning;
            }

            // Any finding not covered
            foreach (var f in findings.Where(f => !f.Verified))
            {
                f.Verified = true;
                f.AgentVerdict = "needs_review";
                f.AgentReasoning = "Not covered in agent response.";
            }
        }
        catch (JsonException)
        {
            MarkAllNeedsReview(findings, "Failed to parse agent JSON response");
        }
    }

    private static void MarkAllNeedsReview(List<ScannerFinding> findings, string reason)
    {
        foreach (var f in findings)
        {
            f.Verified = true;
            f.AgentVerdict = "needs_review";
            f.AgentReasoning = reason;
        }
    }

    private static string ExtractCodeContext(string[] lines, int lineNumber, int contextLines)
    {
        if (lines.Length == 0 || lineNumber <= 0)
            return "(no code context available)";

        var start = Math.Max(0, lineNumber - 1 - contextLines);
        var end = Math.Min(lines.Length, lineNumber + contextLines);

        var sb = new System.Text.StringBuilder();
        for (int i = start; i < end; i++)
        {
            var marker = (i == lineNumber - 1) ? ">>>" : "   ";
            sb.AppendLine($"{marker} {i + 1,4}: {lines[i]}");
        }

        return sb.ToString();
    }

    private const string VerificationSystemPrompt = """
        You are a senior security code reviewer performing ADVERSARIAL VERIFICATION.
        Your job is to CHALLENGE each finding — actively look for reasons it might be a false positive.

        For each finding, determine:
        - "confirmed": The vulnerability is real. Code is exploitable or violates security best practices.
        - "false_positive": Finding is incorrect. Code is safe due to sanitization, validation, framework protection, or benign pattern match.
        - "needs_review": Cannot determine with confidence. Needs manual human review.

        CHECK FOR FALSE POSITIVE PATTERNS:
        1. Input is sanitized/validated before use (parameterized queries, HTML encoding, etc.)
        2. Pattern matched in test file, comment, documentation, or dead code
        3. Framework-level protection (CSRF tokens, ORM parameterization, etc.)
        4. Variable contains safe/hardcoded value, not user input
        5. Code behind authentication/authorization checks
        6. Dependency vulnerability doesn't apply to used version/features

        When using tools, follow this workflow:
        1. Read source code around each finding (read_source) to see full context
        2. Search for sanitizers/validators related to the finding (search_code)
        3. Check pattern database for details about the detection rule (pattern_lookup)
        4. Make your verdict based on evidence gathered

        RESPOND with final verdicts in JSON format — an array of objects:
        [
          {
            "index": 1,
            "verdict": "confirmed" | "false_positive" | "needs_review",
            "reasoning": "Brief explanation (1-2 sentences)"
          }
        ]

        Be skeptical — many scanner findings are false positives.
        But do NOT dismiss real vulnerabilities — if code has no protection, confirm it.
        """;
}

/// <summary>
/// Configuration for the verification agent.
/// </summary>
public sealed class VerificationOptions
{
    /// <summary>Number of findings to verify per LLM call (batch mode).</summary>
    public int BatchSize { get; set; } = 5;

    /// <summary>Lines of code context above/below each finding.</summary>
    public int ContextLines { get; set; } = 20;

    /// <summary>Skip verification for low-confidence findings below this threshold.</summary>
    public float MinConfidenceToVerify { get; set; } = 0.3f;

    /// <summary>
    /// true = Agent mode (tool-calling loop, deeper analysis but slower).
    /// false = Batch mode (direct LLM calls with embedded context, faster).
    /// </summary>
    public bool UseAgentMode { get; set; } = false;

    /// <summary>Max tool-calling iterations per file group in agent mode.</summary>
    public int MaxAgentIterations { get; set; } = 10;
}
