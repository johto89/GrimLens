using System.Diagnostics;
using OpenCodeReview.Harness.Models;
using OpenCodeReview.Harness.Surface;

namespace OpenCodeReview.Tools.External;

/// <summary>
/// Semgrep integration — invokes semgrep CLI and parses SARIF output.
/// Semgrep: lightweight static analysis with pattern-based rules.
/// </summary>
public sealed class SemgrepTool
{
    private readonly string _binaryPath;
    private readonly TimeSpan _timeout;

    public SemgrepTool(string? binaryPath = null, TimeSpan? timeout = null)
    {
        _binaryPath = binaryPath ?? FindBinary();
        _timeout = timeout ?? TimeSpan.FromSeconds(120);
    }

    /// <summary>Check if semgrep is available on the system.</summary>
    public bool IsAvailable()
    {
        try
        {
            var psi = new ProcessStartInfo(_binaryPath, "--version")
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

    /// <summary>Get semgrep version string.</summary>
    public string GetVersion()
    {
        try
        {
            var psi = new ProcessStartInfo(_binaryPath, "--version")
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
    /// Run semgrep scan and return findings.
    /// Uses --sarif output format for unified parsing.
    /// </summary>
    public async Task<List<TaskFinding>> ScanAsync(
        string targetPath,
        string? configPath = null,
        CancellationToken ct = default)
    {
        // Default config: use semgrep's auto detection or p/default ruleset
        var config = configPath ?? "auto";

        var sarifFile = Path.GetTempFileName();
        try
        {
            var args = $"scan --sarif --output {sarifFile} --config {config} " +
                       $"--timeout {(int)_timeout.TotalSeconds} " +
                       $"--max-target-bytes 5000000 " +  // 5MB max per file
                       $"--no-git-ignore " +
                       $"{targetPath}";

            var psi = new ProcessStartInfo(_binaryPath, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(targetPath) ?? "."
            };

            using var proc = Process.Start(psi);
            if (proc == null) return new List<TaskFinding>();

            var stderr = await proc.StandardError.ReadToEndAsync(ct);

            // Semgrep may take a while for large codebases
            await proc.WaitForExitAsync(ct);

            // Exit codes: 0 = no findings, 1 = findings found, other = error
            if (proc.ExitCode > 1)
            {
                Console.Error.WriteLine($"[semgrep] Error (exit {proc.ExitCode}): {stderr}");
                return new List<TaskFinding>();
            }

            if (!File.Exists(sarifFile)) return new List<TaskFinding>();

            var sarifResults = SarifParser.ParseFile(sarifFile, "semgrep");
            return SarifParser.ToTaskFindings(sarifResults, targetPath);
        }
        finally
        {
            try { File.Delete(sarifFile); } catch { }
        }
    }

    /// <summary>Scan a single file.</summary>
    public Task<List<TaskFinding>> ScanFileAsync(
        string filePath, string? configPath = null, CancellationToken ct = default) =>
        ScanAsync(filePath, configPath, ct);

    /// <summary>Register this tool as a Surface in the harness.</summary>
    public static SurfaceSpec CreateSurface(string? binaryPath = null) => new()
    {
        Name = "semgrep",
        Description = "Semgrep — lightweight pattern-based SAST. Fast, low false-positive rate. " +
                      "Supports 30+ languages. Outputs SARIF 2.1.0.",
        RequiresExternalBinary = true,
        BinaryPath = binaryPath ?? FindBinary(),
        SupportedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".cs", ".go", ".rb",
            ".php", ".rs", ".swift", ".kt", ".scala", ".c", ".cpp", ".h",
            ".sol", ".yaml", ".yml", ".json", ".tf", ".hcl"
        },
        MaxConcurrency = 2,
        Timeout = TimeSpan.FromSeconds(120),
        CostWeight = 0.3f // relatively cheap
    };

    private static string FindBinary()
    {
        // Check common locations
        var candidates = new[]
        {
            "semgrep",
            "/usr/local/bin/semgrep",
            "/usr/bin/semgrep",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "bin", "semgrep")
        };

        foreach (var path in candidates)
        {
            try
            {
                var psi = new ProcessStartInfo(path, "--version")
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

        return "semgrep"; // fallback to PATH
    }
}
