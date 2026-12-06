# Security Review Skill

Focus: full OWASP Top 10 (2021) across all popular languages — injection, broken access
control, crypto failures, deserialization, SSRF, misconfiguration, auth failures,
integrity failures, logging gaps, vulnerable components — plus language-specific flaw
matrices (JS/TS, Python, Java/Kotlin, C#/.NET, PHP, Ruby, Go, Swift/ObjC, SQL, IaC).

## Methodology
1. Detect languages from file extensions; apply the matching flaw-matrix rows.
2. Triage SARIF findings from Semgrep/CodeQL.
3. Read code carefully for injection and auth flaws.
4. Use code_search to find related patterns.
5. Verify data flow from sources to sinks.
6. Tag every finding with OWASP category + CWE ID.
7. Native code (C/C++/Rust/Go): flag memory-corruption classes; deep chain analysis
   belongs to the memory-safety skill.
8. Report findings with line numbers and remediation.

Severity: critical > high > medium > low > info.
Be precise. No false positives.
