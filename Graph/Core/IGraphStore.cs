namespace OpenCodeReview.Graph.Core;

/// <summary>
/// Abstraction over graph storage backends.
/// Implementations: InMemoryGraphStore (built-in), GraphitiStore (neo4j-backed temporal graph).
/// HarnessBrain and CodeGraphBuilder work through this interface.
/// </summary>
public interface IGraphStore
{
    // ── Node operations ─────────────────────────────────────────────────
    void AddNode(GraphNode node);
    GraphNode? GetNode(string id);
    IEnumerable<GraphNode> GetNodesByLabel(string label);
    IEnumerable<GraphNode> GetNodesByFile(string filePath);
    IEnumerable<GraphNode> SearchNodes(string query);
    IEnumerable<GraphNode> AllNodes { get; }
    int NodeCount { get; }

    // ── Edge operations ─────────────────────────────────────────────────
    void AddEdge(GraphEdge edge);
    GraphEdge? GetEdge(string id);
    IEnumerable<GraphEdge> GetEdgesByRelation(string relation);
    IEnumerable<GraphEdge> AllEdges { get; }
    int EdgeCount { get; }

    // ── Traversal ───────────────────────────────────────────────────────
    IEnumerable<GraphEdge> GetOutgoingEdges(string nodeId);
    IEnumerable<GraphEdge> GetIncomingEdges(string nodeId);
    IEnumerable<GraphNode> GetNeighbors(string nodeId);
    int GetInDegree(string nodeId);
    int GetOutDegree(string nodeId);

    // ── Bulk ────────────────────────────────────────────────────────────
    void Clear();
}
