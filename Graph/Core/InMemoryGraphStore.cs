using System.Collections.Concurrent;

namespace OpenCodeReview.Graph.Core;

/// <summary>
/// Thread-safe in-memory graph store — ported from RedTeamAgents GraphCore.
/// Stores nodes and edges with O(1) lookup, adjacency lists for traversal.
/// </summary>
public sealed class InMemoryGraphStore : IGraphStore
{
    private readonly ConcurrentDictionary<string, GraphNode> _nodes = new();
    private readonly ConcurrentDictionary<string, GraphEdge> _edges = new();

    // adjacency: nodeId → list of edge IDs (outgoing)
    private readonly ConcurrentDictionary<string, List<string>> _outgoing = new();
    // adjacency: nodeId → list of edge IDs (incoming)
    private readonly ConcurrentDictionary<string, List<string>> _incoming = new();

    private readonly object _adjLock = new();

    // ── Node operations ─────────────────────────────────────────────────

    public void AddNode(GraphNode node)
    {
        _nodes[node.Id] = node;
        _outgoing.TryAdd(node.Id, new List<string>());
        _incoming.TryAdd(node.Id, new List<string>());
    }

    public GraphNode? GetNode(string id) =>
        _nodes.TryGetValue(id, out var n) ? n : null;

    public IEnumerable<GraphNode> GetNodesByLabel(string label) =>
        _nodes.Values.Where(n => n.Label.Equals(label, StringComparison.OrdinalIgnoreCase));

    public IEnumerable<GraphNode> GetNodesByFile(string filePath) =>
        _nodes.Values.Where(n => n.FilePath.Equals(filePath, StringComparison.OrdinalIgnoreCase));

    public IEnumerable<GraphNode> SearchNodes(string query) =>
        _nodes.Values.Where(n =>
            n.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
            n.Id.Contains(query, StringComparison.OrdinalIgnoreCase));

    public int NodeCount => _nodes.Count;

    // ── Edge operations ─────────────────────────────────────────────────

    public void AddEdge(GraphEdge edge)
    {
        _edges[edge.Id] = edge;
        lock (_adjLock)
        {
            if (!_outgoing.ContainsKey(edge.SourceId))
                _outgoing[edge.SourceId] = new List<string>();
            _outgoing[edge.SourceId].Add(edge.Id);

            if (!_incoming.ContainsKey(edge.TargetId))
                _incoming[edge.TargetId] = new List<string>();
            _incoming[edge.TargetId].Add(edge.Id);
        }
    }

    public GraphEdge? GetEdge(string id) =>
        _edges.TryGetValue(id, out var e) ? e : null;

    public int EdgeCount => _edges.Count;

    public IEnumerable<GraphEdge> GetEdgesByRelation(string relation) =>
        _edges.Values.Where(e => e.Relation.Equals(relation, StringComparison.OrdinalIgnoreCase));

    // ── Adjacency queries ───────────────────────────────────────────────

    /// <summary>Get all outgoing edges from a node.</summary>
    public IReadOnlyList<GraphEdge> GetOutgoingEdges(string nodeId)
    {
        if (!_outgoing.TryGetValue(nodeId, out var edgeIds))
            return Array.Empty<GraphEdge>();
        lock (_adjLock)
        {
            return edgeIds
                .Select(id => _edges.TryGetValue(id, out var e) ? e : null)
                .Where(e => e != null)
                .ToList()!;
        }
    }

    /// <summary>Get all incoming edges to a node.</summary>
    public IReadOnlyList<GraphEdge> GetIncomingEdges(string nodeId)
    {
        if (!_incoming.TryGetValue(nodeId, out var edgeIds))
            return Array.Empty<GraphEdge>();
        lock (_adjLock)
        {
            return edgeIds
                .Select(id => _edges.TryGetValue(id, out var e) ? e : null)
                .Where(e => e != null)
                .ToList()!;
        }
    }

    /// <summary>Get neighbor nodes (outgoing targets).</summary>
    IEnumerable<GraphNode> IGraphStore.GetNeighbors(string nodeId) =>
        GetOutgoingEdges(nodeId).Select(e => GetNode(e.TargetId)).Where(n => n != null)!;

    /// <summary>Get neighbor node IDs (outgoing targets).</summary>
    public IReadOnlyList<string> GetNeighborIds(string nodeId) =>
        GetOutgoingEdges(nodeId).Select(e => e.TargetId).ToList();

    /// <summary>Get nodes that call/reference this node (incoming sources).</summary>
    public IReadOnlyList<string> GetCallers(string nodeId) =>
        GetIncomingEdges(nodeId).Select(e => e.SourceId).ToList();

    /// <summary>Get edges between two specific nodes.</summary>
    public IReadOnlyList<GraphEdge> GetEdgesBetween(string sourceId, string targetId) =>
        GetOutgoingEdges(sourceId).Where(e => e.TargetId == targetId).ToList();

    // ── Degree analysis ─────────────────────────────────────────────────

    public int GetInDegree(string nodeId) =>
        _incoming.TryGetValue(nodeId, out var l) ? l.Count : 0;

    public int GetOutDegree(string nodeId) =>
        _outgoing.TryGetValue(nodeId, out var l) ? l.Count : 0;

    public int InDegree(string nodeId) => GetInDegree(nodeId);
    public int OutDegree(string nodeId) => GetOutDegree(nodeId);

    public int Degree(string nodeId) => InDegree(nodeId) + OutDegree(nodeId);

    // ── Bulk access ─────────────────────────────────────────────────────

    public IEnumerable<GraphNode> AllNodes => _nodes.Values;
    public IEnumerable<GraphEdge> AllEdges => _edges.Values;

    public void Clear()
    {
        _nodes.Clear();
        _edges.Clear();
        _outgoing.Clear();
        _incoming.Clear();
    }

    // ── Serialization ───────────────────────────────────────────────────

    public GraphSnapshot TakeSnapshot() => new()
    {
        Nodes = _nodes.Values.ToList(),
        Edges = _edges.Values.ToList()
    };

    public void RestoreSnapshot(GraphSnapshot snapshot)
    {
        Clear();
        foreach (var node in snapshot.Nodes) AddNode(node);
        foreach (var edge in snapshot.Edges) AddEdge(edge);
    }
}

public sealed class GraphSnapshot
{
    public List<GraphNode> Nodes { get; set; } = new();
    public List<GraphEdge> Edges { get; set; } = new();
}
