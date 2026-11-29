using System.Diagnostics;
using OpenCodeReview.Graph.DataFlow;
using OpenCodeReview.Scanner.Core;
using OpenCodeReview.Scanner.Engine;
using OpenCodeReview.Scanner.Models;
using OpenCodeReview.Scanner.Tools;

namespace OpenCodeReview.Scanner;

/// <summary>
/// Phase 1 orchestrator — runs all deterministic scanners in parallel,
/// merges results into a UnifiedScanReport (JSON + HTML).
///
/// Tools executed:
///  1. VulnerabilityScanner  (pattern-based source scan)
///  2. SecretFileScanner     (credential/secret detection)
///  3. RetireJsTool          (JS vulnerable library detection)
///  4. DependencyCheckTool   (OWASP dependency CVE scan)
///  5. SemgrepTool           (semgrep SAST — existing GrimLens tool)
///  6. CodeqlTool            (CodeQL SAST — existing GrimLens tool)
///
/// Phase 2 (agent verification) is external — receives the JSON output.
/// </summary>
public sealed class UnifiedScanner
{
    private readonly string _targetDirectory;
    private readonly UnifiedScannerOptions _options;

    public UnifiedScanner(string targetDirectory, UnifiedScannerOptions? options = null)
    {
        _targetDirectory = Path.GetFullPath(targetDirectory);
        _options = options ?? new UnifiedScannerOptions();
    }

    /// <summary>
    /// Run all scanners and produce a unified report.
    /// </summary>
    public async Task<UnifiedScanReport> RunAsync(CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var report = new UnifiedScanReport
        {
            ScanDate = DateTime.UtcNow,
            SourceDirectory = _targetDirectory
        };

        ScanTrace.Enabled = _options.Verbose;
        ScanTrace.Write($"Starting unified scan: {_targetDirectory}");

        // Discover source files once — shared across pattern scanner + secret scanner
        var files = FileHelper.GetSourceCodeFiles(_targetDirectory, _options.MaxFiles);
        report.TotalFilesScanned = files.Count;
        ScanTrace.Write($"Discovered {files.Count} source files");

        // Launch all scanners concurrently
        var tasks = new List<Task<(string ToolName, List<ScannerFinding> Findings, bool Success, string? Error)>>();

        // 1. Pattern scanner
        if (_options.EnablePatternScanner)
            tasks.Add(RunPatternScannerAsync(files, ct));

        // 2. Secret scanner
        if (_options.EnableSecretScanner)
            tasks.Add(RunSecretScannerAsync(files, ct));

        // 3. retire.js
        if (_options.EnableRetireJs)
            tasks.Add(RunRetireJsAsync(ct));

        // 4. OWASP Dependency-Check
        if (_options.EnableDependencyCheck)
            tasks.Add(RunDependencyCheckAsync(ct));

        // 5. Semgrep (via existing GrimLens tool)
        if (_options.EnableSemgrep)
            tasks.Add(RunSemgrepAsync(ct));

        // 6. CodeQL (via existing GrimLens tool)
        if (_options.EnableCodeql)
            tasks.Add(RunCodeqlAsync(ct));

        // Await all
        var results = await Task.WhenAll(tasks);

        // Merge results
        foreach (var (toolName, findings, success, error) in results)
        {
            report.ToolResults[toolName] = new ToolScanMeta
            {
                ToolName = toolName,
                FindingsCount = findings.Count,
                Success = success,
                ErrorMessage = error
            };

            if (success || findings.Count > 0)
                report.Findings.AddRange(findings);
        }

        // Dedup by FilePath + LineNumber + Title (keep highest confidence)
        report.Findings = DeduplicateFindings(report.Findings);

        // Sort: Critical → High → Medium → Low → Info, then by file path
        report.Findings = report.Findings
            .OrderBy(f => SeverityRank(f.Severity))
            .ThenBy(f => f.FilePath)
            .ThenBy(f => f.LineNumber)
            .ToList();

        sw.Stop();
        report.TotalDuration = sw.Elapsed;

        // Set per-tool durations (approximate from overall)
        ScanTrace.Write($"Scan complete: {report.Findings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");

        return report;
    }

    // ── Individual tool runners ─────────────────────────────────────

    private async Task<(string, List<ScannerFinding>, bool, string?)> RunPatternScannerAsync(
        List<string> files, CancellationToken ct)
    {
        var toolName = "PatternScanner";
        try
        {
            var sw = Stopwatch.StartNew();
            var patternService = new PatternService();

            BacktrackingFlowService? backtracking = null;
            if (_options.EnableDataFlow)
            {
                backtracking = new BacktrackingFlowService();
                backtracking.BuildFunctionCache(files);
            }

            var scanner = new VulnerabilityScanner(patternService, backtracking);
            var scanResult = await scanner.ScanDirectoryAsync(_targetDirectory, cancellationToken: ct);

            var findings = scanResult.Vulnerabilities
                .Select(ScannerFinding.FromVulnerabilityResult)
                .ToList();

            sw.Stop();
            ScanTrace.Write($"[{toolName}] {findings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");
            return (toolName, findings, true, null);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[{toolName}] Failed: {ex.Message}");
            return (toolName, new List<ScannerFinding>(), false, ex.Message);
        }
    }

    private async Task<(string, List<ScannerFinding>, bool, string?)> RunSecretScannerAsync(
        List<string> files, CancellationToken ct)
    {
        var toolName = "SecretScanner";
        try
        {
            var sw = Stopwatch.StartNew();
            var scanner = new SecretFileScanner();
            var allFindings = new List<ScannerFinding>();

            foreach (var file in files)
            {
                ct.ThrowIfCancellationRequested();
                var results = scanner.ScanFile(file);
                allFindings.AddRange(results.Select(vr => new ScannerFinding
                {
                    Source = "SecretScanner",
                    Title = vr.Type,
                    Severity = vr.Severity,
                    Description = vr.Description,
                    FilePath = Path.GetRelativePath(_targetDirectory, vr.FilePath),
                    LineNumber = vr.LineNumber,
                    CodeSnippet = vr.CodeSnippet,
                    Confidence = vr.Confidence,
                    Language = vr.Language
                }));
            }

            sw.Stop();
            ScanTrace.Write($"[{toolName}] {allFindings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");
            return (toolName, allFindings, true, null);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[{toolName}] Failed: {ex.Message}");
            return (toolName, new List<ScannerFinding>(), false, ex.Message);
        }
    }

    private async Task<(string, List<ScannerFinding>, bool, string?)> RunRetireJsAsync(CancellationToken ct)
    {
        var toolName = "RetireJs";
        try
        {
            var tool = new RetireJsTool();
            if (!tool.IsAvailable())
            {
                ScanTrace.Write($"[{toolName}] Not installed, skipping");
                return (toolName, new List<ScannerFinding>(), true, "Not installed — skipped");
            }

            var sw = Stopwatch.StartNew();
            var findings = await tool.ScanAsync(_targetDirectory, ct);
            sw.Stop();
            ScanTrace.Write($"[{toolName}] {findings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");
            return (toolName, findings, true, null);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[{toolName}] Failed: {ex.Message}");
            return (toolName, new List<ScannerFinding>(), false, ex.Message);
        }
    }

    private async Task<(string, List<ScannerFinding>, bool, string?)> RunDependencyCheckAsync(CancellationToken ct)
    {
        var toolName = "DependencyCheck";
        try
        {
            var tool = new DependencyCheckTool(skipUpdate: _options.SkipNvdUpdate);
            if (!tool.IsAvailable())
            {
                ScanTrace.Write($"[{toolName}] Not installed, skipping");
                return (toolName, new List<ScannerFinding>(), true, "Not installed — skipped");
            }

            var sw = Stopwatch.StartNew();
            var findings = await tool.ScanAsync(_targetDirectory, ct);
            sw.Stop();
            ScanTrace.Write($"[{toolName}] {findings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");
            return (toolName, findings, true, null);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[{toolName}] Failed: {ex.Message}");
            return (toolName, new List<ScannerFinding>(), false, ex.Message);
        }
    }

    private async Task<(string, List<ScannerFinding>, bool, string?)> RunSemgrepAsync(CancellationToken ct)
    {
        var toolName = "Semgrep";
        try
        {
            var semgrep = new OpenCodeReview.Tools.External.SemgrepTool();
            if (!semgrep.IsAvailable())
            {
                ScanTrace.Write($"[{toolName}] Not installed, skipping");
                return (toolName, new List<ScannerFinding>(), true, "Not installed — skipped");
            }

            var sw = Stopwatch.StartNew();
            var taskFindings = await semgrep.ScanAsync(_targetDirectory);

            // Convert TaskFinding → ScannerFinding
            var findings = taskFindings.Select(tf => new ScannerFinding
            {
                Source = "Semgrep",
                Title = !string.IsNullOrEmpty(tf.Category) ? tf.Category : tf.RuleId,
                Severity = tf.Severity,
                Description = tf.Message,
                FilePath = tf.FilePath,
                LineNumber = tf.LineNumber,
                CodeSnippet = tf.CodeSnippet,
                Confidence = MapSemgrepConfidence(tf.Severity),
                RuleId = tf.RuleId
            }).ToList();

            sw.Stop();
            ScanTrace.Write($"[{toolName}] {findings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");
            return (toolName, findings, true, null);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[{toolName}] Failed: {ex.Message}");
            return (toolName, new List<ScannerFinding>(), false, ex.Message);
        }
    }

    private async Task<(string, List<ScannerFinding>, bool, string?)> RunCodeqlAsync(CancellationToken ct)
    {
        var toolName = "CodeQL";
        try
        {
            var codeql = new OpenCodeReview.Tools.External.CodeqlTool();
            if (!codeql.IsAvailable())
            {
                ScanTrace.Write($"[{toolName}] Not installed, skipping");
                return (toolName, new List<ScannerFinding>(), true, "Not installed — skipped");
            }

            var sw = Stopwatch.StartNew();

            // Detect dominant language for CodeQL database creation
            var lang = DetectDominantLanguage();
            if (string.IsNullOrEmpty(lang))
            {
                ScanTrace.Write($"[{toolName}] Could not detect language, skipping");
                return (toolName, new List<ScannerFinding>(), true, "Could not detect project language — skipped");
            }

            var taskFindings = await codeql.ScanAsync(_targetDirectory, lang);

            var findings = taskFindings.Select(tf => new ScannerFinding
            {
                Source = "CodeQL",
                Title = !string.IsNullOrEmpty(tf.Category) ? tf.Category : tf.RuleId,
                Severity = tf.Severity,
                Description = tf.Message,
                FilePath = tf.FilePath,
                LineNumber = tf.LineNumber,
                CodeSnippet = tf.CodeSnippet,
                Confidence = MapSemgrepConfidence(tf.Severity),
                RuleId = tf.RuleId
            }).ToList();

            sw.Stop();
            ScanTrace.Write($"[{toolName}] {findings.Count} findings in {sw.Elapsed.TotalSeconds:F1}s");
            return (toolName, findings, true, null);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[{toolName}] Failed: {ex.Message}");
            return (toolName, new List<ScannerFinding>(), false, ex.Message);
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private static List<ScannerFinding> DeduplicateFindings(List<ScannerFinding> findings)
    {
        return findings
            .GroupBy(f => (f.FilePath, f.LineNumber, f.Title))
            .Select(g => g.OrderByDescending(f => f.Confidence).First())
            .ToList();
    }

    private static int SeverityRank(string severity) =>
        severity.ToLowerInvariant() switch
        {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            "info" => 4,
            _ => 5
        };

    /// <summary>
    /// Detect the most common language in the target directory for CodeQL.
    /// Maps to CodeQL language identifiers: csharp, java, javascript, python, go, ruby, cpp, swift.
    /// </summary>
    private string? DetectDominantLanguage()
    {
        try
        {
            var files = FileHelper.GetSourceCodeFiles(_targetDirectory, 500);
            var langCounts = files
                .Select(f => LanguageHelper.DetectLanguage(f))
                .Where(l => !string.IsNullOrEmpty(l))
                .GroupBy(l => MapToCodeqlLanguage(l))
                .Where(g => g.Key != null)
                .OrderByDescending(g => g.Count())
                .FirstOrDefault();

            return langCounts?.Key;
        }
        catch { return null; }
    }

    private static string? MapToCodeqlLanguage(string lang) =>
        lang.ToLowerInvariant() switch
        {
            "csharp" or "c#" => "csharp",
            "java" or "kotlin" => "java",
            "javascript" or "typescript" or "jsx" or "tsx" => "javascript",
            "python" => "python",
            "go" or "golang" => "go",
            "ruby" => "ruby",
            "c" or "cpp" or "c++" => "cpp",
            "swift" => "swift",
            _ => null
        };

    private static float MapSemgrepConfidence(string? severity) =>
        severity?.ToLowerInvariant() switch
        {
            "error" or "critical" or "high" => 0.9f,
            "warning" or "medium" => 0.75f,
            "info" or "low" => 0.5f,
            _ => 0.7f
        };
}

// ─────────────────────────────────────────────────────────────
// Configuration options for UnifiedScanner
// ─────────────────────────────────────────────────────────────

public sealed class UnifiedScannerOptions
{
    // Tool toggles
    public bool EnablePatternScanner { get; set; } = true;
    public bool EnableSecretScanner { get; set; } = true;
    public bool EnableRetireJs { get; set; } = true;
    public bool EnableDependencyCheck { get; set; } = true;
    public bool EnableSemgrep { get; set; } = true;
    public bool EnableCodeql { get; set; } = true;
    public bool EnableDataFlow { get; set; } = true;

    // Limits
    public int MaxFiles { get; set; } = 2000;

    // Dependency-Check specific
    public bool SkipNvdUpdate { get; set; } = false;

    // Output
    public bool Verbose { get; set; } = false;
}
