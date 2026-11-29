using System.Diagnostics;
using OpenCodeReview.Harness.Models;
using OpenCodeReview.Harness.Surface;

namespace OpenCodeReview.Tools.External;

/// <summary>
/// CodeQL integration — invokes codeql CLI to create databases and run queries.
/// CodeQL: deep semantic analysis (data flow, taint tracking) with query packs.
///
/// Workflow: create database → analyze with queries → parse SARIF output.
/// </summary>
public sealed class CodeqlTool
{
    private readonly string _binaryPath;
    private readonly TimeSpan _timeout;

    public CodeqlTool(string? binaryPath = null, TimeSpan? timeout = null)
    {
        _binaryPath = binaryPath ?? FindBinary();
        _timeout = timeout ?? TimeSpan.FromSeconds(300);
    }

    /// <summary>Check if codeql CLI is available.</summary>
    public bool IsAvailable()
    {
        try
        {
            var psi = new ProcessStartInfo(_binaryPath, "version")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return false;
            proc.WaitForExit(5000);
            return proc.ExitCode == 0;
        }
        catch { return false; }
    }

    /// <summary>Get codeql version.</summary>
    public string GetVersion()
    {
        try
        {
            var psi = new ProcessStartInfo(_binaryPath, "version --format=terse")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return "unknown";
            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(5000);
            return output.Trim();
        }
        catch { return "unknown"; }
    }

    /// <summary>
    /// Full scan: create database + analyze.
    /// For compiled languages, the source must be buildable.
    /// </summary>
    public async Task<List<TaskFinding>> ScanAsync(
        string targetPath,
        string language,
        string? queryPack = null,
        CancellationToken ct = default)
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"codeql-db-{Guid.NewGuid():N}");
        var sarifFile = Path.GetTempFileName();

        try
        {
            // Step 1: Create CodeQL database
            if (!await CreateDatabaseAsync(targetPath, dbPath, language, ct))
                return new List<TaskFinding>();

            // Step 2: Run analysis
            var pack = queryPack ?? GetDefaultQueryPack(language);
            if (!await AnalyzeDatabaseAsync(dbPath, sarifFile, pack, ct))
                return new List<TaskFinding>();

            // Step 3: Parse SARIF output
            if (!File.Exists(sarifFile)) return new List<TaskFinding>();

            var sarifResults = SarifParser.ParseFile(sarifFile, "codeql");
            return SarifParser.ToTaskFindings(sarifResults, targetPath);
        }
        finally
        {
            try { if (Directory.Exists(dbPath)) Directory.Delete(dbPath, true); } catch { }
            try { File.Delete(sarifFile); } catch { }
        }
    }

    /// <summary>Analyze an existing CodeQL database.</summary>
    public async Task<List<TaskFinding>> AnalyzeExistingDbAsync(
        string dbPath,
        string? queryPack = null,
        string? rootPath = null,
        CancellationToken ct = default)
    {
        var sarifFile = Path.GetTempFileName();
        try
        {
            // Detect language from database metadata
            var language = DetectDbLanguage(dbPath);
            var pack = queryPack ?? GetDefaultQueryPack(language);

            if (!await AnalyzeDatabaseAsync(dbPath, sarifFile, pack, ct))
                return new List<TaskFinding>();

            var sarifResults = SarifParser.ParseFile(sarifFile, "codeql");
            return SarifParser.ToTaskFindings(sarifResults, rootPath ?? "");
        }
        finally
        {
            try { File.Delete(sarifFile); } catch { }
        }
    }

    // ── Database operations ─────────────────────────────────────────────

    private async Task<bool> CreateDatabaseAsync(
        string sourcePath, string dbPath, string language, CancellationToken ct)
    {
        var args = $"database create \"{dbPath}\" --language={language} " +
                   $"--source-root=\"{sourcePath}\" --overwrite " +
                   $"--threads=0"; // 0 = use all available cores

        return await RunCodeqlAsync(args, sourcePath, ct);
    }

    private async Task<bool> AnalyzeDatabaseAsync(
        string dbPath, string outputPath, string queryPack, CancellationToken ct)
    {
        var args = $"database analyze \"{dbPath}\" {queryPack} " +
                   $"--format=sarifv2.1.0 --output=\"{outputPath}\" " +
                   $"--threads=0 --no-print-diagnostics-summary";

        return await RunCodeqlAsync(args, null, ct);
    }

    private async Task<bool> RunCodeqlAsync(string args, string? workDir, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(_binaryPath, args)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        if (!string.IsNullOrEmpty(workDir))
            psi.WorkingDirectory = workDir;

        using var proc = Process.Start(psi);
        if (proc == null) return false;

        var stderr = await proc.StandardError.ReadToEndAsync(ct);

        try
        {
            await proc.WaitForExitAsync(ct).WaitAsync(_timeout, ct);
        }
        catch (TimeoutException)
        {
            try { proc.Kill(true); } catch { }
            Console.Error.WriteLine("[codeql] Timeout exceeded");
            return false;
        }

        if (proc.ExitCode != 0)
        {
            Console.Error.WriteLine($"[codeql] Error (exit {proc.ExitCode}): {stderr}");
            return false;
        }

        return true;
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /// <summary>Map source language to CodeQL query pack.</summary>
    private static string GetDefaultQueryPack(string language) => language.ToLowerInvariant() switch
    {
        "csharp" => "codeql/csharp-queries:codeql-suites/csharp-security-extended.qls",
        "java" => "codeql/java-queries:codeql-suites/java-security-extended.qls",
        "javascript" or "typescript" => "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
        "python" => "codeql/python-queries:codeql-suites/python-security-extended.qls",
        "go" => "codeql/go-queries:codeql-suites/go-security-extended.qls",
        "ruby" => "codeql/ruby-queries:codeql-suites/ruby-security-extended.qls",
        "cpp" or "c" => "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
        "swift" => "codeql/swift-queries:codeql-suites/swift-security-extended.qls",
        _ => $"codeql/{language}-queries"
    };

    /// <summary>Detect language from CodeQL database.</summary>
    private string DetectDbLanguage(string dbPath)
    {
        // CodeQL databases have a codeql-database.yml with language info
        var ymlPath = Path.Combine(dbPath, "codeql-database.yml");
        if (File.Exists(ymlPath))
        {
            var content = File.ReadAllText(ymlPath);
            var match = System.Text.RegularExpressions.Regex.Match(content, @"primaryLanguage:\s*(\w+)");
            if (match.Success) return match.Groups[1].Value;
        }
        return "unknown";
    }

    /// <summary>Map file extension to CodeQL language identifier.</summary>
    public static string? DetectLanguage(string filePath) =>
        Path.GetExtension(filePath).ToLowerInvariant() switch
        {
            ".cs" => "csharp",
            ".java" => "java",
            ".js" or ".jsx" or ".ts" or ".tsx" or ".mjs" => "javascript",
            ".py" => "python",
            ".go" => "go",
            ".rb" => "ruby",
            ".c" or ".cpp" or ".cc" or ".h" or ".hpp" => "cpp",
            ".swift" => "swift",
            _ => null
        };

    /// <summary>Register this tool as a Surface in the harness.</summary>
    public static SurfaceSpec CreateSurface(string? binaryPath = null) => new()
    {
        Name = "codeql",
        Description = "CodeQL — deep semantic SAST with data flow and taint analysis. " +
                      "High precision, finds complex vulnerability patterns. Outputs SARIF 2.1.0. " +
                      "Requires database creation step (slower than Semgrep).",
        RequiresExternalBinary = true,
        BinaryPath = binaryPath ?? FindBinary(),
        SupportedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".cs", ".java", ".js", ".ts", ".jsx", ".tsx", ".py", ".go",
            ".rb", ".c", ".cpp", ".cc", ".h", ".hpp", ".swift"
        },
        MaxConcurrency = 1, // DB creation is resource-heavy
        Timeout = TimeSpan.FromSeconds(300),
        CostWeight = 0.8f // expensive but thorough
    };

    private static string FindBinary()
    {
        var candidates = new[]
        {
            "codeql",
            "/usr/local/bin/codeql",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "codeql", "codeql"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".codeql", "codeql")
        };

        foreach (var path in candidates)
        {
            try
            {
                var psi = new ProcessStartInfo(path, "version")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using var proc = Process.Start(psi);
                if (proc != null)
                {
                    proc.WaitForExit(3000);
                    if (proc.ExitCode == 0) return path;
                }
            }
            catch { }
        }

        return "codeql";
    }
}
