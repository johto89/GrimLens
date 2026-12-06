namespace OpenCodeReview.Harness.Skills;

/// <summary>
/// Registry of available review skills.
/// HarnessBrain queries this to get the right skill for a scan mode.
/// </summary>
public sealed class SkillRegistry
{
    private readonly Dictionary<string, IReviewSkill> _skills = new(StringComparer.OrdinalIgnoreCase);

    public SkillRegistry()
    {
        // Register built-in skills
        Register(new SecurityReviewSkill());
        Register(new MemorySafetySkill());
        Register(new CodeQualitySkill());
        Register(new ThreatModelSkill());
    }

    public void Register(IReviewSkill skill)
    {
        _skills[skill.Id] = skill;
    }

    public IReviewSkill? Get(string skillId)
    {
        return _skills.TryGetValue(skillId, out var skill) ? skill : null;
    }

    public IReviewSkill GetOrDefault(string? skillId)
    {
        if (skillId is not null && _skills.TryGetValue(skillId, out var skill))
            return skill;

        // Default to security review
        return _skills["security-review"];
    }

    public IReadOnlyList<IReviewSkill> GetAll()
    {
        return _skills.Values.ToList().AsReadOnly();
    }

    public IReadOnlyList<string> ListIds()
    {
        return _skills.Keys.ToList().AsReadOnly();
    }
}
