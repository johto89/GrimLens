using System.Text.Json;

namespace OpenCodeReview.Harness.Core;

using OpenCodeReview.Harness.Models;

/// <summary>
/// Learning from past scans — which tools work best for which file types.
/// Ported from RedTeamAgents ExperienceLibrary.
/// Persisted to ~/.grimlens/experience.json.
/// </summary>
public sealed class ExperienceLibrary
{
    private static readonly string ExperiencePath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".grimlens", "experience.json");

    private readonly object _lock = new();
    private List<ExperienceRecord> _records = new();

    /// <summary>Loads experience records from disk.</summary>
    public void Load()
    {
        try
        {
            if (!File.Exists(ExperiencePath)) return;
            var json = File.ReadAllText(ExperiencePath);
            _records = JsonSerializer.Deserialize<List<ExperienceRecord>>(json) ?? new();
        }
        catch
        {
            _records = new();
        }
    }

    /// <summary>Saves experience records to disk.</summary>
    public void Save()
    {
        lock (_lock)
        {
            try
            {
                var dir = Path.GetDirectoryName(ExperiencePath)!;
                Directory.CreateDirectory(dir);
                var json = JsonSerializer.Serialize(_records, new JsonSerializerOptions
                {
                    WriteIndented = true
                });
                File.WriteAllText(ExperiencePath, json);
            }
            catch
            {
                // Best effort
            }
        }
    }

    /// <summary>Records what tools and patterns worked for a file type.</summary>
    public void RecordExperience(ExperienceRecord record)
    {
        lock (_lock)
        {
            // Merge with existing or add new
            var existing = _records.FirstOrDefault(r =>
                r.TargetLanguage.Equals(record.TargetLanguage, StringComparison.OrdinalIgnoreCase) &&
                r.FileSizeCategory == record.FileSizeCategory);

            if (existing != null)
            {
                // Merge effective tools (union)
                foreach (var tool in record.EffectiveTools)
                {
                    if (!existing.EffectiveTools.Contains(tool, StringComparer.OrdinalIgnoreCase))
                        existing.EffectiveTools.Add(tool);
                }
                // Merge common vuln types
                foreach (var vt in record.CommonVulnTypes)
                {
                    if (!existing.CommonVulnTypes.Contains(vt, StringComparer.OrdinalIgnoreCase))
                        existing.CommonVulnTypes.Add(vt);
                }
                // Rolling average
                existing.AvgConfidence = (existing.AvgConfidence + record.AvgConfidence) / 2f;
                existing.AvgDuration = (existing.AvgDuration + record.AvgDuration) / 2;
                existing.RecordedAt = DateTime.UtcNow;
            }
            else
            {
                record.RecordedAt = DateTime.UtcNow;
                _records.Add(record);
            }

            // Keep only most recent 200 records
            if (_records.Count > 200)
            {
                _records = _records.OrderByDescending(r => r.RecordedAt).Take(200).ToList();
            }
        }
    }

    /// <summary>Gets recommended tools for a given language and file size.</summary>
    public List<string> GetRecommendedTools(string language, string fileSizeCategory = "medium")
    {
        lock (_lock)
        {
            var match = _records.FirstOrDefault(r =>
                r.TargetLanguage.Equals(language, StringComparison.OrdinalIgnoreCase) &&
                r.FileSizeCategory.Equals(fileSizeCategory, StringComparison.OrdinalIgnoreCase));

            return match?.EffectiveTools ?? new List<string>();
        }
    }

    /// <summary>Gets common vulnerability types seen for a language.</summary>
    public List<string> GetCommonVulnTypes(string language)
    {
        lock (_lock)
        {
            return _records
                .Where(r => r.TargetLanguage.Equals(language, StringComparison.OrdinalIgnoreCase))
                .SelectMany(r => r.CommonVulnTypes)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }
}
