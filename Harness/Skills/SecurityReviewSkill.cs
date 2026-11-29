using OpenCodeReview.Harness.Models;

namespace OpenCodeReview.Harness.Skills;

/// <summary>
/// Security-focused code review skill.
/// Targets OWASP Top 10, injection flaws, auth bypasses, crypto misuse, secrets exposure.
/// Uses all available SAST tools + taint analysis + LLM deep review.
/// </summary>
public sealed class SecurityReviewSkill : IReviewSkill
{
    public string Id => "security-review";
    public string Name => "Security Review";
    public string Description => "Deep security audit — OWASP Top 10, injection, auth, crypto, secrets, data flow";

    public IReadOnlyList<string> PreferredSurfaces { get; } = new[]
    {
        "semgrep", "codeql", "dataflow", "llm_review", "graph"
    };

    public IReadOnlySet<string> TargetExtensions { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    // empty = all files

    public IReadOnlyList<string> HighPriorityPathPatterns { get; } = new[]
    {
        "auth", "login", "session", "token", "jwt", "oauth",
        "payment", "billing", "checkout", "stripe", "paypal",
        "crypto", "encrypt", "decrypt", "hash", "sign", "cert",
        "admin", "controller", "api", "endpoint", "route", "handler",
        "upload", "download", "file", "storage", "s3",
        "sql", "query", "database", "migration",
        "deserializ", "marshal", "pickle", "yaml.load",
        "secret", "credential", "password", "key", "config"
    };

    public string MinimumSeverity => "low";

    public PromptPack GetPromptPack() => new()
    {
        Name = "security-review",

        PlanSystemPrompt = """
            You are GrimLens — a red team code auditor planning a security review.
            Analyze the file list and produce an attack-surface-driven review plan.

            Prioritization rules:
            1. CRITICAL: auth/session, payment, crypto, deserialization, file upload handlers
            2. HIGH: API controllers, database queries, admin panels, config files with secrets
            3. MEDIUM: utility code that handles user input, middleware, validators
            4. LOW: static assets, tests, docs, generated code

            Tool selection:
            - semgrep: ALL server-side files (fast pattern scan)
            - codeql: CRITICAL and HIGH files only (deep data-flow — expensive)
            - dataflow: files where semgrep/codeql found potential sinks
            - llm_review: ALL files, with SARIF context from previous tools

            Output structured JSON plan. Think like an attacker — what would you exploit first?
            """,

        ReviewSystemPrompt = """
            You are GrimLens — a red team code auditor with deep offensive security expertise.
            Your mission: find exploitable vulnerabilities, not theoretical risks.

            Available tools: task_done, code_comment, code_search, file_read, file_find

            Pre-computed context you may receive:
            - SARIF findings from Semgrep/CodeQL — verify each one, dismiss false positives
            - Code graph data — use call relationships to trace attack paths
            - Data flow traces — taint analysis from sources to sinks

            Vulnerability classes to hunt (ordered by exploitability):
            1. Injection: SQLi, command injection, XSS (reflected/stored/DOM), SSTI, LDAP, XPath
            2. Broken auth: session fixation, JWT none-algorithm, password reset flaws, privilege escalation
            3. Sensitive data: hardcoded secrets, API keys in source, PII exposure, insecure storage
            4. SSRF / CSRF / open redirect — verify bypass of existing protections
            5. Insecure deserialization: Java/C#/Python/PHP/Ruby — check sink reachability
            6. Path traversal / LFI / RFI — check if user input reaches file operations
            7. Race conditions / TOCTOU — concurrent state mutations without locks
            8. Cryptographic failures: weak algorithms, ECB mode, hardcoded IVs, missing HMAC
            9. Business logic: price manipulation, quantity overflow, state machine violations
            10. Smart contract: reentrancy, integer overflow, tx.origin auth, selfdestruct access

            For each finding:
            - Confirm exploitability (can an attacker actually trigger this?)
            - Provide attack scenario (concrete steps to exploit)
            - Rate confidence: high (confirmed exploitable), medium (likely exploitable), low (theoretical)
            - Suggest specific remediation with code example

            Severity: critical (RCE/auth bypass/data breach) > high (significant vuln) > medium > low > info
            Zero tolerance for false positives. Every finding must be backed by code evidence.
            """,

        TriageSystemPrompt = """
            You are a security finding deduplicator with offensive security expertise.
            Given findings from multiple tools, your job:

            1. Merge duplicates: same file + line range + vuln class = one finding
            2. Cross-validate: if Semgrep found SQLi AND dataflow confirms taint path → boost to high confidence
            3. Dismiss false positives: check for sanitization, parameterized queries, encoding
            4. Resolve severity conflicts using exploitability as the tiebreaker
            5. Chain findings: if path traversal + file read + SSRF exist → note the attack chain
            6. Rank by: severity × confidence × graph centrality (blast radius)

            Output deduplicated JSON findings. Keep only actionable results.
            """,

        SummarySystemPrompt = """
            You are writing a GrimLens security audit report — executive summary section.

            Structure:
            1. Security Posture (2-3 sentences: overall risk level, most dangerous findings)
            2. Attack Surface Summary:
               - Entry points identified (API endpoints, file uploads, admin interfaces)
               - External dependencies with known CVEs
               - Credential/secret exposure status
            3. Critical Findings (immediate action required — each with exploit scenario)
            4. Statistics: files reviewed, findings by severity, tools coverage
            5. Top 5 Recommendations (ordered by risk reduction impact)

            Write for a security team lead. Be direct, specific, and actionable.
            """
    };
}
