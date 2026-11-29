namespace OpenCodeReview.Harness.Core;

using OpenCodeReview.Harness.Models;

/// <summary>
/// Progress ledger — tracks task execution state across the entire scan.
/// Ported from RedTeamAgents Harness2 Ledger, adapted for code review.
/// Thread-safe via lock.
/// </summary>
public sealed class Ledger
{
    private readonly object _lock = new();
    private readonly List<LedgerEntry> _entries = new();
    private readonly Dictionary<string, TaskStatus> _taskStatuses = new();

    // ── Aggregate counters ───────────────────────────────────────────────
    public int TotalTasks { get; private set; }
    public int CompletedTasks { get; private set; }
    public int FailedTasks { get; private set; }
    public int SkippedTasks { get; private set; }
    public int TotalFindings { get; private set; }

    public void RecordTaskStart(string taskId, string description = "")
    {
        lock (_lock)
        {
            _taskStatuses[taskId] = TaskStatus.InProgress;
            TotalTasks++;
            _entries.Add(new LedgerEntry
            {
                TaskId = taskId,
                Status = TaskStatus.InProgress,
                Summary = string.IsNullOrEmpty(description) ? "Started" : $"Started: {description}"
            });
        }
    }

    public void RecordTaskComplete(string taskId, string summary = "", int findingsCount = 0)
    {
        lock (_lock)
        {
            _taskStatuses[taskId] = TaskStatus.Completed;
            CompletedTasks++;
            TotalFindings += findingsCount;
            _entries.Add(new LedgerEntry
            {
                TaskId = taskId,
                Status = TaskStatus.Completed,
                FindingsCount = findingsCount,
                Summary = summary
            });
        }
    }

    public void RecordTaskFailed(string taskId, string error)
    {
        lock (_lock)
        {
            _taskStatuses[taskId] = TaskStatus.Failed;
            FailedTasks++;
            _entries.Add(new LedgerEntry
            {
                TaskId = taskId,
                Status = TaskStatus.Failed,
                Summary = $"Failed: {error}"
            });
        }
    }

    public void RecordTaskSkipped(string taskId, string reason)
    {
        lock (_lock)
        {
            _taskStatuses[taskId] = TaskStatus.Skipped;
            SkippedTasks++;
            _entries.Add(new LedgerEntry
            {
                TaskId = taskId,
                Status = TaskStatus.Skipped,
                Summary = $"Skipped: {reason}"
            });
        }
    }

    public TaskStatus GetTaskStatus(string taskId)
    {
        lock (_lock)
        {
            return _taskStatuses.TryGetValue(taskId, out var s) ? s : TaskStatus.Pending;
        }
    }

    public float GetProgressPercent()
    {
        lock (_lock)
        {
            if (TotalTasks == 0) return 0f;
            return (float)(CompletedTasks + FailedTasks + SkippedTasks) / TotalTasks * 100f;
        }
    }

    public IReadOnlyList<LedgerEntry> GetEntries()
    {
        lock (_lock)
        {
            return _entries.ToList();
        }
    }

    /// <summary>Generates a compact progress summary for the LLM context.</summary>
    public string GetProgressSummary()
    {
        lock (_lock)
        {
            return $"Progress: {CompletedTasks}/{TotalTasks} tasks complete, " +
                   $"{FailedTasks} failed, {SkippedTasks} skipped, " +
                   $"{TotalFindings} findings so far ({GetProgressPercent():F0}%)";
        }
    }
}
