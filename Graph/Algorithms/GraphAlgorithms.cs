using OpenCodeReview.Graph.Core;

namespace OpenCodeReview.Graph.Algorithms;

/// <summary>
/// Graph algorithms — BFS/DFS traversal, centrality analysis, community detection.
/// Ported from RedTeamAgents GraphCore algorithms.
/// Used to rank code entities by importance for prioritized review.
/// All methods work through IGraphStore — compatible with both InMemory and Graphiti backends.
/// </summary>
public static class GraphAlgorithms
{
    // ── Traversal ───────────────────────────────────────────────────────

    /// <summary>BFS from a starting node, returns visited nodes in order.</summary>
    public static List<GraphNode> BreadthFirstSearch(
        IGraphStore store, string startId, int maxDepth = 5)
    {
        var result = new List<GraphNode>();
        var visited = new HashSet<string>();
        var queue = new Queue<(string id, int depth)>();

        queue.Enqueue((startId, 0));
        visited.Add(startId);

        while (queue.Count > 0)
        {
            var (nodeId, depth) = queue.Dequeue();
            var node = store.GetNode(nodeId);
            if (node != null) result.Add(node);

            if (depth >= maxDepth) continue;

            foreach (var neighbor in store.GetNeighbors(nodeId))
            {
                if (visited.Add(neighbor.Id))
                    queue.Enqueue((neighbor.Id, depth + 1));
            }
        }

        return result;
    }

    /// <summary>DFS from a starting node.</summary>
    public static List<GraphNode> DepthFirstSearch(
        IGraphStore store, string startId, int maxDepth = 10)
    {
        var result = new List<GraphNode>();
        var visited = new HashSet<string>();
        DfsRecurse(store, startId, 0, maxDepth, visited, result);
        return result;
    }

    private static void DfsRecurse(
        IGraphStore store, string nodeId, int depth, int maxDepth,
        HashSet<string> visited, List<GraphNode> result)
    {
        if (depth > maxDepth || !visited.Add(nodeId)) return;

        var node = store.GetNode(nodeId);
        if (node != null) result.Add(node);

        foreach (var neighbor in store.GetNeighbors(nodeId))
            DfsRecurse(store, neighbor.Id, depth + 1, maxDepth, visited, result);
    }

    // ── Centrality analysis ─────────────────────────────────────────────

    /// <summary>
    /// Degree centrality — nodes with the most connections are most "central".
    /// High-degree functions are called by many others → higher review priority.
    /// </summary>
    public static List<CentralityScore> DegreeCentrality(IGraphStore store, int topN = 20)
    {
        return store.AllNodes
            .Select(n => new CentralityScore
            {
                NodeId = n.Id,
                NodeName = n.Name,
                Score = store.GetInDegree(n.Id) + store.GetOutDegree(n.Id)
            })
            .OrderByDescending(c => c.Score)
            .Take(topN)
            .ToList();
    }

    /// <summary>
    /// In-degree centrality — nodes called/referenced by the most others.
    /// High in-degree = widely used function = high blast radius if buggy.
    /// </summary>
    public static List<CentralityScore> InDegreeCentrality(IGraphStore store, int topN = 20)
    {
        return store.AllNodes
            .Select(n => new CentralityScore
            {
                NodeId = n.Id,
                NodeName = n.Name,
                Score = store.GetInDegree(n.Id)
            })
            .OrderByDescending(c => c.Score)
            .Take(topN)
            .ToList();
    }

    /// <summary>
    /// PageRank — iterative importance scoring.
    /// Functions called by important functions are themselves important.
    /// </summary>
    public static List<CentralityScore> PageRank(
        IGraphStore store,
        float damping = 0.85f,
        int iterations = 20,
        int topN = 20)
    {
        var nodes = store.AllNodes.ToList();
        if (nodes.Count == 0) return new List<CentralityScore>();

        var scores = new Dictionary<string, float>();
        var initial = 1.0f / nodes.Count;
        foreach (var n in nodes) scores[n.Id] = initial;

        for (int iter = 0; iter < iterations; iter++)
        {
            var newScores = new Dictionary<string, float>();
            foreach (var n in nodes)
            {
                float rank = (1 - damping) / nodes.Count;
                // Get callers via incoming edges (nodes that point to this node)
                foreach (var inEdge in store.GetIncomingEdges(n.Id))
                {
                    string callerId = inEdge.SourceId;
                    int outDeg = store.GetOutDegree(callerId);
                    if (outDeg > 0 && scores.TryGetValue(callerId, out var callerScore))
                        rank += damping * callerScore / outDeg;
                }
                newScores[n.Id] = rank;
            }
            scores = newScores;
        }

        return nodes
            .Select(n => new CentralityScore
            {
                NodeId = n.Id,
                NodeName = n.Name,
                Score = scores.GetValueOrDefault(n.Id, 0)
            })
            .OrderByDescending(c => c.Score)
            .Take(topN)
            .ToList();
    }

    // ── Shortest path ───────────────────────────────────────────────────

    /// <summary>Find shortest path between two nodes (BFS-based).</summary>
    public static List<string>? ShortestPath(IGraphStore store, string fromId, string toId, int maxDepth = 10)
    {
        var visited = new HashSet<string>();
        var parent = new Dictionary<string, string>();
        var queue = new Queue<(string id, int depth)>();

        queue.Enqueue((fromId, 0));
        visited.Add(fromId);

        while (queue.Count > 0)
        {
            var (nodeId, depth) = queue.Dequeue();
            if (nodeId == toId)
            {
                // Reconstruct path
                var path = new List<string>();
                var current = toId;
                while (current != fromId)
                {
                    path.Add(current);
                    current = parent[current];
                }
                path.Add(fromId);
                path.Reverse();
                return path;
            }

            if (depth >= maxDepth) continue;

            foreach (var neighbor in store.GetNeighbors(nodeId))
            {
                if (visited.Add(neighbor.Id))
                {
                    parent[neighbor.Id] = nodeId;
                    queue.Enqueue((neighbor.Id, depth + 1));
                }
            }
        }

        return null; // no path found
    }

    // ── Cycle detection ─────────────────────────────────────────────────

    /// <summary>Detect cycles in the call graph (recursive calls, circular deps).</summary>
    public static List<List<string>> FindCycles(IGraphStore store, int maxCycles = 10)
    {
        var cycles = new List<List<string>>();
        var visited = new HashSet<string>();
        var stack = new HashSet<string>();
        var path = new List<string>();

        foreach (var node in store.AllNodes)
        {
            if (!visited.Contains(node.Id))
                CycleDfs(store, node.Id, visited, stack, path, cycles, maxCycles);
            if (cycles.Count >= maxCycles) break;
        }

        return cycles;
    }

    private static void CycleDfs(
        IGraphStore store, string nodeId,
        HashSet<string> visited, HashSet<string> stack,
        List<string> path, List<List<string>> cycles, int maxCycles)
    {
        visited.Add(nodeId);
        stack.Add(nodeId);
        path.Add(nodeId);

        foreach (var neighbor in store.GetNeighbors(nodeId))
        {
            if (cycles.Count >= maxCycles) return;

            if (!visited.Contains(neighbor.Id))
            {
                CycleDfs(store, neighbor.Id, visited, stack, path, cycles, maxCycles);
            }
            else if (stack.Contains(neighbor.Id))
            {
                // Found a cycle: extract from neighbor to current
                int start = path.IndexOf(neighbor.Id);
                if (start >= 0)
                    cycles.Add(path.Skip(start).ToList());
            }
        }

        stack.Remove(nodeId);
        path.RemoveAt(path.Count - 1);
    }
}
