using System.Diagnostics;
using System.Text.Json;
using OpenCodeReview.Scanner.Models;

namespace OpenCodeReview.Scanner.Tools;

/// <summary>
/// OWASP Dependency-Check CLI wrapper — scans project dependencies for known CVEs.
/// Output: JSON report parsed into ScannerFinding list.
/// CLI: dependency-check --scan {targetPath} --format JSON --out {outputDir} --noupdate (optional)
/// Install: https://owasp.org/www-project-dependency-check/
/// </summary>
public sealed class DependencyCheckTool
{
    private readonly string _binaryPath;
    private readonly TimeSpan _timeout;
    private readonly bool _skipUpdate;

    /// <param name="binaryPath">Path to dependency-check.sh/.bat binary.</param>
    /// <param name="timeout">Max scan duration. Default 5 minutes (dependency resolution can be slow).</param>
    /// <param name="skipUpdate">If true, pass --noupdate to skip NVD database update.</param>
    public DependencyCheckTool(
        string? binaryPath = null,
        TimeSpan? timeout = null,
        bool skipUpdate = false)
    {
        _binaryPath = binaryPath ?? FindBinary();
        _timeout = timeout ?? TimeSpan.FromMinutes(5);
        _skipUpdate = skipUpdate;
    }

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
            proc.WaitForExit(10000);
            return proc.ExitCode == 0;
        }
        catch { return false; }
    }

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
            proc.WaitForExit(10000);
            return output.Trim();
        }
        catch { return "unknown"; }
    }

    /// <summary>
    /// Scan a directory for vulnerable dependencies using OWASP Dependency-Check.
    /// </summary>
    public async Task<List<ScannerFinding>> ScanAsync(
        string targetPath, CancellationToken ct = default)
    {
        var findings = new List<ScannerFinding>();
        var outputDir = Path.Combine(Path.GetTempPath(), $"depcheck_{Guid.NewGuid():N}");

        try
        {
            Directory.CreateDirectory(outputDir);

            var args = $"--scan \"{targetPath}\" --format JSON --out \"{outputDir}\" --project \"GrimLens-Scan\"";
            if (_skipUpdate) args += " --noupdate";

            var psi = new ProcessStartInfo(_binaryPath, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = targetPath
            };

            using var proc = Process.Start(psi);
            if (proc == null) return findings;

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(_timeout);

            var stderr = await proc.StandardError.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);

            if (proc.ExitCode != 0)
            {
                ScanTrace.Write($"[dependency-check] Error (exit {proc.ExitCode}): {stderr}");
                // Exit code 1 can mean vulnerabilities found — still parse output
                if (proc.ExitCode > 1) return findings;
            }

            // dependency-check outputs dependency-check-report.json by default
            var reportPath = Path.Combine(outputDir, "dependency-check-report.json");
            if (!File.Exists(reportPath))
            {
                ScanTrace.Write("[dependency-check] Report file not found");
                return findings;
            }

            var json = await File.ReadAllTextAsync(reportPath, ct);
            if (string.IsNullOrWhiteSpace(json)) return findings;

            findings = ParseDependencyCheckOutput(json, targetPath);
        }
        catch (OperationCanceledException)
        {
            ScanTrace.Write("[dependency-check] Scan timed out");
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[dependency-check] Exception: {ex.Message}");
        }
        finally
        {
            try { if (Directory.Exists(outputDir)) Directory.Delete(outputDir, true); }
            catch { }
        }

        return findings;
    }

    /// <summary>
    /// Parse dependency-check JSON report.
    /// Format: { dependencies: [{ fileName, filePath, vulnerabilities: [{name, severity, description, ...}] }] }
    /// </summary>
    private static List<ScannerFinding> ParseDependencyCheckOutput(string json, string rootPath)
    {
        var findings = new List<ScannerFinding>();

        try
        {
            using var doc = JsonDocument.Parse(json);

            if (!doc.RootElement.TryGetProperty("dependencies", out var deps))
                return findings;

            foreach (var dep in deps.EnumerateArray())
            {
                var fileName = dep.TryGetProperty("fileName", out var fn) ? fn.GetString() ?? "" : "";
                var filePath = dep.TryGetProperty("filePath", out var fp) ? fp.GetString() ?? "" : "";

                var relativePath = !string.IsNullOrEmpty(filePath) && Path.IsPathRooted(filePath)
                    && !string.IsNullOrEmpty(rootPath)
                    ? Path.GetRelativePath(rootPath, filePath)
                    : fileName;

                if (!dep.TryGetProperty("vulnerabilities", out var vulns))
                    continue;

                foreach (var vuln in vulns.EnumerateArray())
                {
                    var name = vuln.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                    var severity = vuln.TryGetProperty("severity", out var s)
                        ? MapSeverity(s.GetString() ?? "MEDIUM") : "Medium";

                    var description = vuln.TryGetProperty("description", out var d)
                        ? d.GetString() ?? "" : "";

                    // Extract CVSS score
                    float cvssScore = 0;
                    if (vuln.TryGetProperty("cvssv3", out var cvssv3)
                        && cvssv3.TryGetProperty("baseScore", out var score3))
                    {
                        cvssScore = score3.GetSingle();
                    }
                    else if (vuln.TryGetProperty("cvssv2", out var cvssv2)
                             && cvssv2.TryGetProperty("score", out var score2))
                    {
                        cvssScore = score2.GetSingle();
                    }

                    // Extract CVEs
                    var cves = new List<string>();
                    if (name.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
                        cves.Add(name);

                    // Extract references
                    var url = "";
                    if (vuln.TryGetProperty("references", out var refs)
                        && refs.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var r in refs.EnumerateArray())
                        {
                            if (r.TryGetProperty("url", out var u))
                            {
                                var refUrl = u.GetString();
                                if (!string.IsNullOrEmpty(refUrl))
                                {
                                    url = refUrl;
                                    break;
                                }
                            }
                        }
                    }

                    // Detect language from file extension
                    var ext = Path.GetExtension(fileName).ToLowerInvariant();
                    var language = ext switch
                    {
                        ".jar" or ".war" or ".ear" => "java",
                        ".dll" or ".nupkg" => "csharp",
                        ".js" => "javascript",
                        ".py" or ".whl" or ".egg" => "python",
                        ".gem" => "ruby",
                        ".php" => "php",
                        ".go" => "go",
                        _ => "unknown"
                    };

                    // Truncate long descriptions for the finding
                    var truncatedDesc = description.Length > 500
                        ? description[..497] + "..."
                        : description;

                    findings.Add(new ScannerFinding
                    {
                        Source = "DependencyCheck",
                        Title = $"Vulnerable dependency: {fileName} ({name})",
                        Severity = severity,
                        Description = truncatedDesc,
                        FilePath = relativePath,
                        LineNumber = 0,
                        Confidence = cvssScore > 0 ? Math.Min(cvssScore / 10f, 1.0f) : 0.9f,
                        Language = language,
                        Cves = cves,
                        Url = url,
                        Evidence = $"Dependency: {fileName}, CVE: {name}, CVSS: {cvssScore:F1}"
                    });
                }
            }
        }
        catch (JsonException ex)
        {
            ScanTrace.Write($"[dependency-check] JSON parse error: {ex.Message}");
        }

        return findings;
    }

    private static string MapSeverity(string dcSeverity) =>
        dcSeverity.ToUpperInvariant() switch
        {
            "CRITICAL" => "Critical",
            "HIGH" => "High",
            "MEDIUM" => "Medium",
            "LOW" => "Low",
            "INFO" or "INFORMATIONAL" => "Info",
            _ => "Medium"
        };

    private static string FindBinary()
    {
        // dependency-check CLI varies by OS
        var isWindows = OperatingSystem.IsWindows();
        var scriptName = isWindows ? "dependency-check.bat" : "dependency-check.sh";

        var candidates = new List<string>
        {
            "dependency-check",
            scriptName,
            $"/usr/local/bin/{scriptName}",
            $"/usr/bin/{scriptName}",
            $"/opt/dependency-check/bin/{scriptName}",
        };

        // Check DEPENDENCY_CHECK_HOME env var
        var home = Environment.GetEnvironmentVariable("DEPENDENCY_CHECK_HOME");
        if (!string.IsNullOrEmpty(home))
            candidates.Insert(0, Path.Combine(home, "bin", scriptName));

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
                    proc.WaitForExit(5000);
                    if (proc.ExitCode == 0) return path;
                }
            }
            catch { }
        }

        return scriptName;
    }
}
