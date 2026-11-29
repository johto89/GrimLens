using OpenCodeReview.Harness.Models;

namespace OpenCodeReview.Harness.Skills;

/// <summary>
/// Threat modeling skill.
/// Analyzes architecture for attack surfaces, trust boundaries, data flows.
/// Uses graph module heavily to map component relationships and entry points.
/// </summary>
public sealed class ThreatModelSkill : IReviewSkill
{
    public string Id => "threat-model";
    public string Name => "Threat Model";
    public string Description => "Architecture threat modeling — STRIDE, attack surface mapping, trust boundaries, data flow";

    public IReadOnlyList<string> PreferredSurfaces { get; } = new[]
    {
        "graph", "dataflow", "llm_review"
    };

    public IReadOnlySet<string> TargetExtensions { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // Focus on entry points and configuration
        ".cs", ".java", ".py", ".go", ".ts", ".js", ".rb", ".php", ".rs",
        ".yaml", ".yml", ".json", ".xml", ".toml", ".env", ".config",
        ".dockerfile", ".tf", ".hcl"
    };

    public IReadOnlyList<string> HighPriorityPathPatterns { get; } = new[]
    {
        "controller", "api", "endpoint", "route", "handler", "gateway",
        "middleware", "filter", "interceptor", "guard",
        "config", "settings", "appsettings", "environment",
        "docker", "terraform", "k8s", "kubernetes", "helm",
        "startup", "program", "main", "entry",
        "auth", "identity", "oauth", "saml", "oidc"
    };

    public string MinimumSeverity => "medium";

    public PromptPack GetPromptPack() => new()
    {
        Name = "threat-model",

        PlanSystemPrompt = """
            You are GrimLens — a threat modeling analyst planning an architecture review.
            Analyze the file list to identify:

            1. Entry points: API controllers, message handlers, file upload endpoints, WebSocket handlers
            2. Trust boundaries: where user input enters the system, service-to-service calls
            3. Data stores: database access, file system operations, cache interactions
            4. External dependencies: third-party APIs, package imports, cloud services
            5. Configuration: environment files, secrets management, deployment configs

            Use graph data to build the component dependency map.
            Prioritize files at trust boundaries — where untrusted data crosses into trusted zones.
            """,

        ReviewSystemPrompt = """
            You are GrimLens — a threat modeling analyst using STRIDE methodology.
            Tools: task_done, code_comment, code_search, file_read, file_find

            For the given codebase, perform STRIDE analysis at each trust boundary:

            **S — Spoofing:**
            - How does the system authenticate users/services?
            - Are there endpoints without authentication?
            - Can an attacker impersonate another user or service?

            **T — Tampering:**
            - Where can user input modify system state?
            - Are database writes validated and authorized?
            - Can request parameters be manipulated (mass assignment, parameter pollution)?

            **R — Repudiation:**
            - Is there audit logging for security-critical operations?
            - Can actions be traced to a specific user/session?
            - Are logs tamper-proof?

            **I — Information Disclosure:**
            - What sensitive data flows through the system? (PII, credentials, tokens)
            - Are error messages leaking internal details?
            - Is data encrypted in transit and at rest?

            **D — Denial of Service:**
            - Are there rate limits on public endpoints?
            - Can an attacker trigger expensive operations (regex DoS, large file upload)?
            - Resource exhaustion vectors?

            **E — Elevation of Privilege:**
            - Are authorization checks consistent (every endpoint, every action)?
            - Can a user access resources belonging to another user (IDOR)?
            - Are admin functions properly gated?

            Use code_search to trace data flows across trust boundaries.
            Use graph context to identify component dependencies and blast radius.

            Report each threat as a code_comment with:
            - STRIDE category
            - Attack scenario (concrete steps)
            - Affected component and trust boundary
            - Recommended mitigation
            """,

        TriageSystemPrompt = """
            Consolidate threat model findings:
            1. Group by STRIDE category
            2. Identify attack chains (threats that combine for greater impact)
            3. Map threats to trust boundaries and components
            4. Assess likelihood and impact for each threat
            5. Remove duplicates and theoretical threats without code evidence
            """,

        SummarySystemPrompt = """
            Write a threat model report:

            1. Architecture Overview:
               - Component diagram (text-based: entry points → services → data stores)
               - Trust boundaries identified
               - Data flows mapped

            2. Threat Summary by STRIDE:
               - Each category: count, most critical threat, affected components

            3. Attack Surface Analysis:
               - Public endpoints without auth
               - Unvalidated input paths
               - Sensitive data exposure points

            4. Risk Matrix:
               - Top threats ranked by: likelihood × impact
               - Each with concrete attack scenario

            5. Mitigation Roadmap:
               - Immediate (< 1 day): quick fixes for critical threats
               - Short-term (< 1 week): architectural improvements
               - Long-term: systemic security enhancements
            """
    };
}
