using System.Diagnostics;
using System.Text.Json;

namespace OpenCodeReview.Graph.Core;

/// <summary>
/// Graphiti-backed graph store — temporal knowledge graph via Neo4j + Graphiti REST API.
/// Falls back to InMemoryGraphStore when Graphiti is not available.
///
/// Graphiti (https://github.com/getzep/graphiti) provides:
/// - Neo4j-backed persistent graph with temporal edges (valid_from/valid_to)
/// - Automatic entity extraction and relationship inference
/// - Semantic search over nodes and edges
/// - Episodic memory for incremental graph updates
///
/// GrimLens uses Graphiti to persist code knowledge graphs across scans,
/// enabling cross-project analysis and historical vulnerability tracking.
/// </summary>
public sealed class GraphitiStore : IGraphStore
{
    private readonly string _baseUrl;
    private readonly HttpClient _http;
    private readonly InMemoryGraphStore _cache = new(); // local cache for fast lookups
    private bool _connected;

    /// <summary>
    /// Create a GraphitiStore connecting to a Graphiti REST API endpoint.
    /// Default: http://localhost:8000 (Graphiti server default port).
    /// </summary>
    public GraphitiStore(string baseUrl = "http://localhost:8000")
    {
        _baseUrl = baseUrl.TrimEnd('/');
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    }

    /// <summary>Check if Graphiti server is reachable.</summary>
    public async Task<bool> TryConnectAsync()
    {
        try
        {
            var response = await _http.GetAsync($"{_baseUrl}/healthcheck");
            _connected = response.IsSuccessStatusCode;
            return _connected;
        }
        catch
        {
            _connected = false;
            return false;
        }
    }

    public bool IsConnected => _connected;

    // ── Node operations ─────────────────────────────────────────────────

    public void AddNode(GraphNode node)
    {
        _cache.AddNode(node);
        if (_connected)
            _ = PostNodeAsync(node); // fire-and-forget sync to Graphiti
    }

    public GraphNode? GetNode(string id) => _cache.GetNode(id);
    public IEnumerable<GraphNode> GetNodesByLabel(string label) => _cache.GetNodesByLabel(label);
    public IEnumerable<GraphNode> GetNodesByFile(string filePath) => _cache.GetNodesByFile(filePath);
    public IEnumerable<GraphNode> SearchNodes(string query) => _cache.SearchNodes(query);
    public IEnumerable<GraphNode> AllNodes => _cache.AllNodes;
    public int NodeCount => _cache.NodeCount;

    // ── Edge operations ─────────────────────────────────────────────────

    public void AddEdge(GraphEdge edge)
    {
        _cache.AddEdge(edge);
        if (_connected)
            _ = PostEdgeAsync(edge);
    }

    public GraphEdge? GetEdge(string id) => _cache.GetEdge(id);
    public IEnumerable<GraphEdge> GetEdgesByRelation(string relation) => _cache.GetEdgesByRelation(relation);
    public IEnumerable<GraphEdge> AllEdges => _cache.AllEdges;
    public int EdgeCount => _cache.EdgeCount;

    // ── Traversal ───────────────────────────────────────────────────────

    public IEnumerable<GraphEdge> GetOutgoingEdges(string nodeId) => _cache.GetOutgoingEdges(nodeId);
    public IEnumerable<GraphEdge> GetIncomingEdges(string nodeId) => _cache.GetIncomingEdges(nodeId);

    public IEnumerable<GraphNode> GetNeighbors(string nodeId) =>
        _cache.GetNeighborIds(nodeId)
            .Select(id => _cache.GetNode(id))
            .Where(n => n != null)!;

    public int GetInDegree(string nodeId) => _cache.GetInDegree(nodeId);
    public int GetOutDegree(string nodeId) => _cache.GetOutDegree(nodeId);

    // ── Bulk ────────────────────────────────────────────────────────────

    public void Clear() => _cache.Clear();

    // ── Graphiti-specific: episodic ingestion ───────────────────────────

    /// <summary>
    /// Ingest a code file as an "episode" into Graphiti.
    /// Graphiti extracts entities and relationships automatically,
    /// building a temporal knowledge graph from source code context.
    /// </summary>
    public async Task IngestEpisodeAsync(string name, string content, string groupId = "grimlens")
    {
        if (!_connected) return;

        var payload = new
        {
            name,
            episode_body = content,
            group_id = groupId,
            source_description = "GrimLens code review scan"
        };

        try
        {
            var json = JsonSerializer.Serialize(payload);
            var httpContent = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            await _http.PostAsync($"{_baseUrl}/v1/episodes", httpContent);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Graphiti episode ingest failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Semantic search over the Graphiti knowledge graph.
    /// Returns nodes matching a natural language query with temporal context.
    /// </summary>
    public async Task<List<GraphNode>> SemanticSearchAsync(string query, int limit = 10)
    {
        if (!_connected) return new();

        try
        {
            var payload = new { query, num_results = limit, group_ids = new[] { "grimlens" } };
            var json = JsonSerializer.Serialize(payload);
            var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            var response = await _http.PostAsync($"{_baseUrl}/v1/search", content);

            if (!response.IsSuccessStatusCode) return new();

            var body = await response.Content.ReadAsStringAsync();
            // Parse Graphiti search results into GraphNodes
            return ParseSearchResults(body);
        }
        catch
        {
            return new();
        }
    }

    /// <summary>
    /// Load the full graph from Graphiti into local cache for fast traversal.
    /// Call this after connecting to hydrate the in-memory cache.
    /// </summary>
    public async Task HydrateCacheAsync(string groupId = "grimlens")
    {
        if (!_connected) return;

        try
        {
            // Fetch all nodes
            var nodesResponse = await _http.GetStringAsync($"{_baseUrl}/v1/nodes?group_id={groupId}&limit=10000");
            var nodesDoc = JsonDocument.Parse(nodesResponse);

            if (nodesDoc.RootElement.TryGetProperty("nodes", out var nodesArr))
            {
                foreach (var n in nodesArr.EnumerateArray())
                {
                    var node = new GraphNode
                    {
                        Id = n.GetProperty("uuid").GetString() ?? "",
                        Name = n.GetProperty("name").GetString() ?? "",
                        Label = n.TryGetProperty("labels", out var labels) && labels.GetArrayLength() > 0
                            ? labels[0].GetString() ?? "entity" : "entity"
                    };
                    _cache.AddNode(node);
                }
            }

            // Fetch all edges
            var edgesResponse = await _http.GetStringAsync($"{_baseUrl}/v1/edges?group_id={groupId}&limit=50000");
            var edgesDoc = JsonDocument.Parse(edgesResponse);

            if (edgesDoc.RootElement.TryGetProperty("edges", out var edgesArr))
            {
                foreach (var e in edgesArr.EnumerateArray())
                {
                    var edge = new GraphEdge
                    {
                        Id = e.GetProperty("uuid").GetString() ?? "",
                        SourceId = e.GetProperty("source_node_uuid").GetString() ?? "",
                        TargetId = e.GetProperty("target_node_uuid").GetString() ?? "",
                        Relation = e.GetProperty("name").GetString() ?? "related_to"
                    };
                    _cache.AddEdge(edge);
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Graphiti cache hydration failed: {ex.Message}");
        }
    }

    // ── Internal helpers ────────────────────────────────────────────────

    private async Task PostNodeAsync(GraphNode node)
    {
        try
        {
            var payload = new
            {
                name = node.Name,
                uuid = node.Id,
                group_id = "grimlens",
                labels = new[] { node.Label },
                properties = node.Properties
            };
            var json = JsonSerializer.Serialize(payload);
            var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            await _http.PostAsync($"{_baseUrl}/v1/nodes", content);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Graphiti node post failed: {ex.Message}");
        }
    }

    private async Task PostEdgeAsync(GraphEdge edge)
    {
        try
        {
            var payload = new
            {
                uuid = edge.Id,
                source_node_uuid = edge.SourceId,
                target_node_uuid = edge.TargetId,
                name = edge.Relation,
                group_id = "grimlens",
                weight = edge.Weight
            };
            var json = JsonSerializer.Serialize(payload);
            var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            await _http.PostAsync($"{_baseUrl}/v1/edges", content);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Graphiti edge post failed: {ex.Message}");
        }
    }

    private static List<GraphNode> ParseSearchResults(string json)
    {
        var results = new List<GraphNode>();
        try
        {
            var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("results", out var arr))
            {
                foreach (var r in arr.EnumerateArray())
                {
                    results.Add(new GraphNode
                    {
                        Id = r.TryGetProperty("uuid", out var uuid) ? uuid.GetString() ?? "" : "",
                        Name = r.TryGetProperty("name", out var name) ? name.GetString() ?? "" : "",
                        Label = r.TryGetProperty("label", out var lbl) ? lbl.GetString() ?? "entity" : "entity"
                    });
                }
            }
        }
        catch { /* best effort */ }
        return results;
    }
}
