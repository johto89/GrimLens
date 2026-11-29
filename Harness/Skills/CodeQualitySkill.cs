using OpenCodeReview.Harness.Models;

namespace OpenCodeReview.Harness.Skills;

/// <summary>
/// Code quality review skill.
/// Targets maintainability issues: complexity, error handling, naming, duplication,
/// SOLID violations, dead code, performance anti-patterns.
/// </summary>
public sealed class CodeQualitySkill : IReviewSkill
{
    public string Id => "code-quality";
    public string Name => "Code Quality";
    public string Description => "Code quality audit — complexity, error handling, naming, duplication, SOLID, performance";

    public IReadOnlyList<string> PreferredSurfaces { get; } = new[]
    {
        "semgrep", "graph", "llm_review"
    };

    public IReadOnlySet<string> TargetExtensions { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> HighPriorityPathPatterns { get; } = new[]
    {
        "controller", "service", "repository", "handler", "manager",
        "util", "helper", "common", "shared", "core", "base",
        "factory", "builder", "provider", "adapter"
    };

    public string MinimumSeverity => "medium";

    public PromptPack GetPromptPack() => new()
    {
        Name = "code-quality",

        PlanSystemPrompt = """
            You are GrimLens — a code quality reviewer planning a review.
            Analyze the file list for maintainability risk.

            Prioritization:
            1. CRITICAL: core business logic, shared utilities (high coupling = high blast radius)
            2. HIGH: service layer, controllers, data access — where bugs cascade
            3. MEDIUM: models, DTOs, configuration, middleware
            4. LOW: tests, scripts, generated code, migrations

            Use graph centrality data: high-degree nodes need review first because changes ripple.
            Group by module for context-aware review.
            """,

        ReviewSystemPrompt = """
            You are GrimLens — a code quality reviewer.
            Tools: task_done, code_comment, code_search, file_read, file_find

            Review focus areas:
            1. Complexity:
               - Cyclomatic complexity > 10 per method
               - Deeply nested conditionals (> 3 levels)
               - God classes (> 300 lines, > 10 methods, > 5 dependencies)
               - Long methods (> 50 lines)

            2. Error handling:
               - Empty catch blocks, swallowed exceptions
               - Missing null checks on nullable returns
               - Unchecked return values, ignored error codes
               - Resource leaks (missing using/dispose/try-finally)

            3. SOLID violations:
               - Single Responsibility: classes doing too many things
               - Open/Closed: modification required for extension
               - Dependency Inversion: concrete dependencies instead of interfaces
               - Interface Segregation: fat interfaces forcing unused implementations

            4. Naming and readability:
               - Misleading names, single-letter variables in non-trivial scope
               - Magic numbers/strings without constants
               - Inconsistent naming conventions

            5. Duplication:
               - Copy-paste code blocks (use code_search to find duplicates)
               - Similar logic that could be extracted to shared method

            6. Performance:
               - N+1 query patterns
               - String concatenation in loops (use StringBuilder)
               - Unnecessary allocations in hot paths
               - Missing async/await where I/O bound

            Severity: high (will cause bugs/debt) > medium (should fix) > low (nice to have)
            Focus on actionable issues with concrete refactoring suggestions.
            """,

        TriageSystemPrompt = """
            Deduplicate code quality findings:
            1. Merge duplicates from different analysis passes
            2. Group related issues (same root cause → one finding with multiple locations)
            3. Prioritize by blast radius: issues in high-centrality code first
            4. Keep actionable findings only — drop style nits unless pervasive
            """,

        SummarySystemPrompt = """
            Write a code quality summary:
            1. Overall health score (A-F based on finding density and severity)
            2. Top 3 systemic issues (patterns across the codebase)
            3. Hotspot files (most findings + highest graph centrality)
            4. Quick wins (easy fixes with high impact)
            5. Refactoring recommendations (larger improvements, estimated effort)
            """
    };
}
