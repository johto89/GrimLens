using System.Text;
using System.Text.RegularExpressions;
using OpenCodeReview.Scanner.Models;

namespace OpenCodeReview.Scanner.Engine;

/// <summary>
/// Reviews non-source secret-bearing files (private keys, .env files, cloud credentials)
/// that the language pattern engine deliberately skips.
/// Findings use the same VulnerabilityResult shape as source rules.
/// Ported from RedTeamAgents.Runtime.SourceScan.SecretFileScanner.
/// </summary>
public static class SecretFileScanner
{
    private static readonly HashSet<string> SecretExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pem", ".key", ".p12", ".pfx", ".jks", ".ppk", ".kdbx", ".ovpn",
        ".env", ".npmrc", ".pypirc", ".netrc", ".htpasswd",
        ".json", ".yaml", ".yml", ".config", ".properties", ".example",
    };

    private static readonly HashSet<string> ConfigExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".json", ".yaml", ".yml", ".config", ".properties", ".example",
    };

    private static readonly HashSet<string> SecretNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "secrets", "secret",
    };

    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", ".svn", ".hg", "bin", "obj", "build", "dist", "out", "target",
        ".vs", ".idea", ".vscode", "__pycache__", ".dart_tool", ".pub-cache", "Pods",
    };

    private static readonly (Regex Pattern, string Type, string Severity, string Description)[] Rules =
    [
        (new Regex(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", RegexOptions.Compiled),
            "Private key material", "Critical",
            "A private key is exposed in the source tree. Rotate it and remove it from the repository and build output."),
        (new Regex(@"-----BEGIN (?:RSA )?PUBLIC KEY-----", RegexOptions.Compiled),
            "Public key material", "Info",
            "A public key is stored in the tree. Confirm it is not paired with a leaked private key."),
        (new Regex(@"\bAKIA[0-9A-Z]{16}\b|\bASIA[0-9A-Z]{16}\b", RegexOptions.Compiled),
            "AWS access key", "Critical",
            "An AWS access-key identifier is hard-coded. Disable the key and move credentials to a secret manager."),
        (new Regex(@"\bgh[pousr]_[A-Za-z0-9]{20,}\b|github_pat_[A-Za-z0-9_]{20,}", RegexOptions.Compiled),
            "GitHub token", "Critical",
            "A GitHub token is exposed. Revoke it and use a short-lived credential from CI secrets."),
        (new Regex(@"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", RegexOptions.Compiled),
            "Slack token", "Critical",
            "A Slack token is exposed. Revoke it and rotate the integration."),
        (new Regex(@"\bsk_live_[A-Za-z0-9]{16,}\b", RegexOptions.Compiled),
            "Stripe live secret key", "Critical",
            "A Stripe live secret key is exposed. Rotate it immediately."),
        (new Regex(@"\bAIza[0-9A-Za-z\-_]{35}\b", RegexOptions.Compiled),
            "Google API key", "High",
            "A Google API key is hard-coded. Restrict or rotate it and load it from configuration."),
    ];

    private static readonly Regex EnvSecret = new(
        @"^\s*(?:export\s+)?(?<key>[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET)[A-Za-z0-9_]*)\s*=\s*(?<value>[^\s#]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex ConfigSecret = new(
        @"""(?<key>client[_-]?secret|api[_-]?key|secret|password|passwd|token|private[_-]?key|connection[_-]?string)""\s*:\s*""(?<value>[^""]{8,})""",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>
    /// Scan a directory (or single file) for exposed secrets.
    /// Returns VulnerabilityResult objects with Source = "SecretScanner".
    /// </summary>
    public static List<VulnerabilityResult> Scan(string root, int maxFiles = 2000)
    {
        var findings = new List<VulnerabilityResult>();
        if (File.Exists(root))
        {
            ScanFile(root, findings);
            return findings;
        }

        if (!Directory.Exists(root))
            return findings;

        var scanned = 0;
        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            if (scanned++ >= maxFiles) break;
            if (IsSkipped(file, root)) continue;
            ScanFile(file, findings);
        }

        return findings;
    }

    private static bool IsSkipped(string file, string root)
    {
        var relative = Path.GetRelativePath(root, file);
        var parts = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return parts.Any(part => SkippedDirectories.Contains(part));
    }

    private static void ScanFile(string file, List<VulnerabilityResult> findings)
    {
        var name = Path.GetFileName(file);
        var extension = Path.GetExtension(file);
        var isCandidate = SecretExtensions.Contains(extension)
                          || SecretNames.Contains(name)
                          || name.StartsWith(".env", StringComparison.OrdinalIgnoreCase);
        if (!isCandidate) return;

        FileInfo info;
        try
        {
            info = new FileInfo(file);
            if (!info.Exists || info.Length == 0 || info.Length > 512 * 1024)
                return;
        }
        catch (IOException) { return; }

        string text;
        try
        {
            text = Encoding.UTF8.GetString(File.ReadAllBytes(file));
        }
        catch (IOException) { return; }

        // A .example key template with an explicit placeholder is documentation, not a leak.
        if (name.EndsWith(".example", StringComparison.OrdinalIgnoreCase)
            && text.Contains("placeholder", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var lines = text.Split('\n');
        for (var index = 0; index < lines.Length; index++)
        {
            var line = lines[index].TrimEnd('\r');
            if (line.Length == 0) continue;

            // Rule-based detection (private keys, cloud tokens)
            foreach (var rule in Rules)
            {
                var match = rule.Pattern.Match(line);
                if (!match.Success || IsPlaceholder(line, match.Value)) continue;

                findings.Add(new VulnerabilityResult
                {
                    Type = rule.Type,
                    Severity = rule.Severity,
                    Description = rule.Description,
                    FilePath = file,
                    LineNumber = index + 1,
                    CodeSnippet = Trim(line, 300),
                    Confidence = 0.95f,
                    DetectionMethod = "Secret file scan",
                    Language = "secret",
                    Pattern = rule.Pattern.ToString(),
                    OriginalLineNumber = index + 1,
                });
            }

            // .env file secret detection
            if (extension.Equals(".env", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith(".env", StringComparison.OrdinalIgnoreCase))
            {
                var match = EnvSecret.Match(line);
                if (match.Success && match.Groups["value"].Length >= 8
                    && !IsPlaceholder(line, match.Groups["value"].Value))
                {
                    findings.Add(new VulnerabilityResult
                    {
                        Type = "Environment secret",
                        Severity = "High",
                        Description = "A secret-looking value is committed in an environment file. Move it to a secret manager and rotate it.",
                        FilePath = file,
                        LineNumber = index + 1,
                        CodeSnippet = Trim(line, 300),
                        Confidence = 0.9f,
                        DetectionMethod = "Secret file scan",
                        Language = "secret",
                        Pattern = EnvSecret.ToString(),
                        OriginalLineNumber = index + 1,
                    });
                }
                continue;
            }

            // Config file secret detection
            if (ConfigExtensions.Contains(extension))
            {
                var match = ConfigSecret.Match(line);
                if (match.Success && !IsPlaceholder(line, match.Groups["value"].Value))
                {
                    findings.Add(new VulnerabilityResult
                    {
                        Type = "Configuration secret",
                        Severity = "Critical",
                        Description = "A client secret, API key or token is committed in a configuration file. Rotate it and load it from a secret manager.",
                        FilePath = file,
                        LineNumber = index + 1,
                        CodeSnippet = Trim(line, 300),
                        Confidence = 0.9f,
                        DetectionMethod = "Secret file scan",
                        Language = "secret",
                        Pattern = ConfigSecret.ToString(),
                        OriginalLineNumber = index + 1,
                    });
                }
            }
        }
    }

    private static bool IsPlaceholder(string line, string value) =>
        value.Contains("example", StringComparison.OrdinalIgnoreCase)
        || value.Contains("placeholder", StringComparison.OrdinalIgnoreCase)
        || value.Contains("your_", StringComparison.OrdinalIgnoreCase)
        || value.Contains("xxxx", StringComparison.OrdinalIgnoreCase)
        || value.Contains("dummy", StringComparison.OrdinalIgnoreCase);

    private static string Trim(string value, int max) =>
        value.Length <= max ? value : value[..max] + "…";
}
