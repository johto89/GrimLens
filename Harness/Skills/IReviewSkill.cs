using OpenCodeReview.Harness.Models;

namespace OpenCodeReview.Harness.Skills;

/// <summary>
/// A review skill defines a specialized code review strategy.
/// Each skill provides its own PromptPack, tool preferences, and file targeting logic.
/// Skills are composable — HarnessBrain can chain multiple skills in one scan.
/// </summary>
public interface IReviewSkill
{
    /// <summary>Unique skill identifier (e.g. "security-review", "code-quality").</summary>
    string Id { get; }

    /// <summary>Human-readable name.</summary>
    string Name { get; }

    /// <summary>Short description of what this skill focuses on.</summary>
    string Description { get; }

    /// <summary>Prompt pack tailored for this skill's review focus.</summary>
    PromptPack GetPromptPack();

    /// <summary>
    /// Which tool surfaces this skill prefers (ordered by priority).
    /// Example: security skill → ["semgrep", "codeql", "llm_review", "dataflow"]
    /// Semantics: additive opt-in. A preferred opt-in surface (e.g. "codeql") is
    /// enabled automatically even without --codeql; preferred surfaces never
    /// disable default-on tools, and explicit user flags (--no-*) always win.
    /// </summary>
    IReadOnlyList<string> PreferredSurfaces { get; }

    /// <summary>
    /// File extensions this skill is most effective on.
    /// Empty = all files.
    /// </summary>
    IReadOnlySet<string> TargetExtensions { get; }

    /// <summary>
    /// File path patterns that boost priority for this skill.
    /// Example: security skill boosts "auth", "payment", "crypto" paths.
    /// </summary>
    IReadOnlyList<string> HighPriorityPathPatterns { get; }

    /// <summary>
    /// Minimum severity to report. Findings below this are dropped.
    /// </summary>
    string MinimumSeverity { get; }
}
