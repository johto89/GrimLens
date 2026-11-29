# Security Review Skill

Focus: OWASP Top 10, injection flaws, authentication/authorization bypasses, crypto misuse,
insecure deserialization, SSRF, path traversal, open redirect, race conditions, hardcoded secrets.

## Methodology
1. Triage SARIF findings from Semgrep/CodeQL.
2. Read code carefully for injection and auth flaws.
3. Use code_search to find related patterns.
4. Verify data flow from sources to sinks.
5. Report findings with line numbers and remediation.

Severity: critical > high > medium > low > info.
Be precise. No false positives.