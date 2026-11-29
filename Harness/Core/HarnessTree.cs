namespace OpenCodeReview.Harness.Core;

using OpenCodeReview.Harness.Models;

/// <summary>
/// Execution tree for recursive task decomposition.
/// Ported from RedTeamAgents HarnessTree — adapted for code review pipeline.
///
/// The tree decomposes a scan into:
///   Root (project scan)
///     ├─ Phase: Static Analysis (Semgrep/CodeQL)
///     ├─ Phase: Graph Building (code knowledge graph)
///     ├─ Phase: LLM Review (per-file, graph-informed)
///     │   ├─ File: src/auth.cs (high priority — many call edges)
///     │   ├─ File: src/db.cs (high priority — data flow sink)
///     │   └─ File: src/util.cs (normal priority)
///     ├─ Phase: Deduplication + Triage
///     └─ Phase: Project Summary
/// </summary>
public sealed class HarnessTree
{
    private readonly Dictionary<string, HarnessTaskNode> _nodes = new();
    private readonly object _lock = new();

    public string RootId { get; private set; } = "";

    /// <summary>Creates the root task node for a scan.</summary>
    public HarnessTaskNode CreateRoot(string description, string targetPath = "")
    {
        var root = new HarnessTaskNode
        {
            Description = description,
            TargetPath = targetPath,
            Priority = TaskPriority.Critical
        };

        lock (_lock)
        {
            _nodes[root.Id] = root;
            RootId = root.Id;
        }
        return root;
    }

    /// <summary>Adds a child task under a parent (recursive decomposition).</summary>
    public HarnessTaskNode AddChild(
        string parentId,
        string description,
        TaskPriority priority = TaskPriority.Normal,
        string surfaceHint = "",
        string targetPath = "")
    {
        var child = new HarnessTaskNode
        {
            ParentId = parentId,
            Description = description,
            TargetPath = targetPath,
            SurfaceHint = surfaceHint,
            Priority = priority
        };

        lock (_lock)
        {
            _nodes[child.Id] = child;
            if (_nodes.TryGetValue(parentId, out var parent))
            {
                parent.ChildIds.Add(child.Id);
            }
        }
        return child;
    }

    /// <summary>Gets a task node by ID.</summary>
    public HarnessTaskNode? GetNode(string id)
    {
        lock (_lock)
        {
            return _nodes.TryGetValue(id, out var node) ? node : null;
        }
    }

    /// <summary>Gets all children of a node.</summary>
    public List<HarnessTaskNode> GetChildren(string parentId)
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(parentId, out var parent)) return new();
            return parent.ChildIds
                .Select(id => _nodes.TryGetValue(id, out var n) ? n : null)
                .Where(n => n != null)
                .Cast<HarnessTaskNode>()
                .ToList();
        }
    }

    /// <summary>Gets all leaf tasks (no children) sorted by priority descending.</summary>
    public List<HarnessTaskNode> GetPendingLeaves()
    {
        lock (_lock)
        {
            return _nodes.Values
                .Where(n => n.ChildIds.Count == 0 && n.Status == TaskStatus.Pending)
                .OrderByDescending(n => n.Priority)
                .ToList();
        }
    }

    /// <summary>Marks a task as started.</summary>
    public void MarkInProgress(string id)
    {
        lock (_lock)
        {
            if (_nodes.TryGetValue(id, out var node))
            {
                node.Status = TaskStatus.InProgress;
                node.StartedAt = DateTime.UtcNow;
            }
        }
    }

    /// <summary>Marks a task as completed with findings.</summary>
    public void MarkCompleted(string id, List<TaskFinding>? findings = null, TimeSpan? duration = null)
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(id, out var node)) return;
            node.Status = TaskStatus.Completed;
            node.CompletedAt = DateTime.UtcNow;
            if (findings != null) node.Findings.AddRange(findings);
            if (duration.HasValue) node.Duration = duration.Value;

            // Propagate completion up: if all children of parent are done, mark parent done
            PropagateCompletion(node.ParentId);
        }
    }

    /// <summary>Marks a task as failed.</summary>
    public void MarkFailed(string id, string? error = null)
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(id, out var node)) return;
            node.Status = TaskStatus.Failed;
            if (error != null) node.ErrorMessage = error;
            node.CompletedAt = DateTime.UtcNow;
        }
    }

    /// <summary>Marks a task as skipped.</summary>
    public void MarkSkipped(string id)
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(id, out var node)) return;
            node.Status = TaskStatus.Skipped;
            node.CompletedAt = DateTime.UtcNow;
        }
    }

    /// <summary>Collects all findings from the entire tree.</summary>
    public List<TaskFinding> CollectAllFindings()
    {
        lock (_lock)
        {
            return _nodes.Values
                .SelectMany(n => n.Findings)
                .ToList();
        }
    }

    /// <summary>Gets total token usage across the tree.</summary>
    public TokenUsageRecord GetTotalTokenUsage()
    {
        lock (_lock)
        {
            var total = new TokenUsageRecord();
            foreach (var node in _nodes.Values)
            {
                total.PromptTokens += node.TokenUsage.PromptTokens;
                total.CompletionTokens += node.TokenUsage.CompletionTokens;
            }
            return total;
        }
    }

    /// <summary>Gets a tree-shaped summary for diagnostics.</summary>
    public string GetTreeSummary()
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(RootId, out var root)) return "(empty tree)";
            return BuildTreeString(root, 0);
        }
    }

    // ── Private helpers ─────────────────────────────────────────────────

    private void PropagateCompletion(string parentId)
    {
        if (string.IsNullOrEmpty(parentId) || !_nodes.TryGetValue(parentId, out var parent)) return;
        if (parent.ChildIds.Count == 0) return;

        var allDone = parent.ChildIds.All(cid =>
            _nodes.TryGetValue(cid, out var c) &&
            c.Status is TaskStatus.Completed or TaskStatus.Failed or TaskStatus.Skipped);

        if (allDone && parent.Status == TaskStatus.InProgress)
        {
            // Collect child findings into parent
            foreach (var cid in parent.ChildIds)
            {
                if (_nodes.TryGetValue(cid, out var child))
                {
                    parent.Findings.AddRange(child.Findings);
                }
            }
            parent.Status = TaskStatus.Completed;
            parent.CompletedAt = DateTime.UtcNow;

            // Recurse up
            PropagateCompletion(parent.ParentId);
        }
    }

    private string BuildTreeString(HarnessTaskNode node, int depth)
    {
        var indent = new string(' ', depth * 2);
        var status = node.Status switch
        {
            TaskStatus.Completed => "✓",
            TaskStatus.Failed => "✗",
            TaskStatus.InProgress => "⟳",
            TaskStatus.Skipped => "⊘",
            _ => "○"
        };
        var findings = node.Findings.Count > 0 ? $" [{node.Findings.Count} findings]" : "";
        var line = $"{indent}{status} {node.Description}{findings}\n";

        foreach (var cid in node.ChildIds)
        {
            if (_nodes.TryGetValue(cid, out var child))
            {
                line += BuildTreeString(child, depth + 1);
            }
        }
        return line;
    }
}
