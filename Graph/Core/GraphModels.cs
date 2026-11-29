namespace OpenCodeReview.Graph.Core;

/// <summary>
/// Core graph models — ported from RedTeamAgents GraphCore.
/// Generic node/edge model for in-memory code knowledge graph.
/// </summary>

public sealed class GraphNode
{
    public string Id { get; set; } = "";
    public string Label { get; set; } = ""; // e.g., "function", "class", "file", "variable"
    public string Name { get; set; } = "";
    public Dictionary<string, string> Properties { get; set; } = new();

    // ── Code-specific properties ────────────────────────────────────────
    public string FilePath { get; set; } = "";
    public int StartLine { get; set; }
    public int EndLine { get; set; }
    public string Language { get; set; } = "";
}

public sealed class GraphEdge
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string SourceId { get; set; } = "";
    public string TargetId { get; set; } = "";
    public string Relation { get; set; } = ""; // e.g., "calls", "imports", "extends", "contains", "data_flow"
    public float Weight { get; set; } = 1.0f;
    public Dictionary<string, string> Properties { get; set; } = new();
}

/// <summary>Query result from graph traversal.</summary>
public sealed class GraphQueryResult
{
    public List<GraphNode> Nodes { get; set; } = new();
    public List<GraphEdge> Edges { get; set; } = new();
    public string Summary { get; set; } = "";
}

/// <summary>Centrality score for ranking important code entities.</summary>
public sealed class CentralityScore
{
    public string NodeId { get; set; } = "";
    public string NodeName { get; set; } = "";
    public float Score { get; set; }
}
