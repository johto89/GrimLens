using System.Diagnostics;
using System.Text.Json;
using OpenCodeReview.Scanner.Models;

namespace OpenCodeReview.Scanner.Tools;

/// <summary>
/// retire.js CLI wrapper — detects known vulnerable JavaScript libraries.
/// Output: JSON parsed into ScannerFinding list.
/// CLI: retire --js --outputformat json --outputpath {output} {targetPath}
/// Install: npm install -g retire
/// </summary>
public sealed class RetireJsTool
{
    private readonly string _binaryPath;
    private readonly TimeSpan _timeout;

    public RetireJsTool(string? binaryPath = null, TimeSpan? timeout = null)
    {
        _binaryPath = binaryPath ?? FindBinary();
        _timeout = timeout ?? TimeSpan.FromSeconds(120);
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
            proc.WaitForExit(5000);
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
            proc.WaitForExit(5000);
            return output.Trim();
        }
        catch { return "unknown"; }
    }

    /// <summary>
    /// Scan a directory for vulnerable JavaScript libraries.
    /// </summary>
    public async Task<List<ScannerFinding>> ScanAsync(
        string targetPath, CancellationToken ct = default)
    {
        var findings = new List<ScannerFinding>();
        var outputFile = Path.GetTempFileName();

        try
        {
            var args = $"--js --outputformat json --outputpath \"{outputFile}\" \"{targetPath}\"";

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

            var stderr = await proc.StandardError.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);

            // retire.js: exit 0 = no vulnerable, 13 = vulnerable found, other = error
            if (proc.ExitCode != 0 && proc.ExitCode != 13)
            {
                ScanTrace.Write($"[retire.js] Error (exit {proc.ExitCode}): {stderr}");
                return findings;
            }

            if (!File.Exists(outputFile))
                return findings;

            var json = await File.ReadAllTextAsync(outputFile, ct);
            if (string.IsNullOrWhiteSpace(json))
                return findings;

            findings = ParseRetireOutput(json, targetPath);
        }
        catch (Exception ex)
        {
            ScanTrace.Write($"[retire.js] Exception: {ex.Message}");
        }
        finally
        {
            try { File.Delete(outputFile); } catch { }
        }

        return findings;
    }

    /// <summary>
    /// Parse retire.js JSON output into ScannerFinding list.
    /// Format: array of { file, results: [{ component, version, vulnerabilities: [{...}] }] }
    /// </summary>
    private static List<ScannerFinding> ParseRetireOutput(string json, string rootPath)
    {
        var findings = new List<ScannerFinding>();

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return findings;

            foreach (var fileEntry in doc.RootElement.EnumerateArray())
            {
                var file = fileEntry.TryGetProperty("file", out var fp) ? fp.GetString() ?? "" : "";
                var relativePath = Path.IsPathRooted(file) && !string.IsNullOrEmpty(rootPath)
                    ? Path.GetRelativePath(rootPath, file)
                    : file;

                if (!fileEntry.TryGetProperty("results", out var results))
                    continue;

                foreach (var result in results.EnumerateArray())
                {
                    var component = result.TryGetProperty("component", out var c) ? c.GetString() ?? "" : "";
                    var version = result.TryGetProperty("version", out var v) ? v.GetString() ?? "" : "";

                    if (!result.TryGetProperty("vulnerabilities", out var vulns))
                        continue;

                    foreach (var vuln in vulns.EnumerateArray())
                    {
                        var severity = vuln.TryGetProperty("severity", out var s)
                            ? MapSeverity(s.GetString() ?? "medium") : "Medium";

                        var summary = vuln.TryGetProperty("identifiers", out var ids)
                                     && ids.TryGetProperty("summary", out var sum)
                            ? sum.GetString() ?? "" : "";

                        var cves = new List<string>();
                        if (ids.ValueKind == JsonValueKind.Object
                            && ids.TryGetProperty("CVE", out var cveArray)
                            && cveArray.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var cve in cveArray.EnumerateArray())
                            {
                                var cveStr = cve.GetString();
                                if (!string.IsNullOrEmpty(cveStr)) cves.Add(cveStr);
                            }
                        }

                        var infoUrl = "";
                        if (vuln.TryGetProperty("info", out var infoArr)
                            && infoArr.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var info in infoArr.EnumerateArray())
                            {
                                var url = info.GetString();
                                if (!string.IsNullOrEmpty(url)) { infoUrl = url; break; }
                            }
                        }

                        findings.Add(new ScannerFinding
                        {
                            Source = "RetireJs",
                            Title = $"Vulnerable library: {component} {version}",
                            Severity = severity,
                            Description = string.IsNullOrEmpty(summary)
                                ? $"{component} {version} has known vulnerabilities."
                                : summary,
                            FilePath = relativePath,
                            LineNumber = 0,
                            Confidence = 0.95f,
                            Language = "javascript",
                            Cves = cves,
                            Url = infoUrl,
                            Evidence = $"Component: {component}, Version: {version}"
                        });
                    }
                }
            }
        }
        catch (JsonException ex)
        {
            ScanTrace.Write($"[retire.js] JSON parse error: {ex.Message}");
        }

        return findings;
    }

    private static string MapSeverity(string retireSeverity) =>
        retireSeverity.ToLowerInvariant() switch
        {
            "critical" => "Critical",
            "high" => "High",
            "medium" => "Medium",
            "low" => "Low",
            "none" or "info" => "Info",
            _ => "Medium"
        };

    private static string FindBinary()
    {
        var candidates = new[]
        {
            "retire",
            "/usr/local/bin/retire",
            "/usr/bin/retire",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".npm-global", "bin", "retire"),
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

        return "retire";
    }
}
