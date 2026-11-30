using OpenCodeReview.Graph.Core;
using OpenCodeReview.Graph.CodeGraph;

namespace OpenCodeReview.Harness;

/// <summary>
/// Graph-based Q&A helper: extracts code symbols from a natural-language question,
/// looks them up in the code knowledge graph, and builds a compact context block
/// (symbols, files, cross-file call relations) so the LLM can answer WITHOUT
/// re-reading source files. This saves tokens and is much faster than scanning.
/// </summary>
public static class GraphQa
{
    /// <summary>
    /// Build a graph-context block for the question, or null if nothing relevant is found.
    /// </summary>
    public static string? BuildContext(IGraphStore store, string question, int maxChars = 4000)
    {
        if (store.NodeCount == 0 || string.IsNullOrWhiteSpace(question))
            return null;

        var tokens = ExtractSymbolTokens(question);
        if (tokens.Count == 0)
            return null;

        // ── Match nodes by symbol tokens ────────────────────────────────
        var matches = new List<GraphNode>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var token in tokens)
        {
            foreach (var node in store.SearchNodes(token))
            {
                // Ignore generic file/import noise unless the token names it exactly
                if (node.Label is NodeLabels.File or NodeLabels.Import or NodeLabels.Namespace
                    && !string.Equals(node.Name, token, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (seen.Add(node.Id))
                    matches.Add(node);
            }
        }

        if (matches.Count == 0)
            return null;

        // Rank by connectivity (degree) and keep top entries
        matches = matches
            .OrderByDescending(n => store.GetInDegree(n.Id) + store.GetOutDegree(n.Id))
            .Take(12)
            .ToList();

        // ── Render compact graph facts ──────────────────────────────────
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("## Code graph context (from the last indexed project — answer from this, do NOT re-scan):");

        foreach (var n in matches)
        {
            if (sb.Length > maxChars) { sb.AppendLine("... (truncated)"); break; }

            var loc = string.IsNullOrEmpty(n.FilePath) ? "?" : $"{n.FilePath}:{n.StartLine}";
            sb.AppendLine($"- {n.Name} [{n.Label}] — {loc}");

            // Class/interface: list contained members so callers/callees of methods are visible
            if (n.Label is NodeLabels.Class or NodeLabels.Interface or NodeLabels.Enum)
            {
                var members = new List<string>();
                foreach (var e in store.GetOutgoingEdges(n.Id))
                {
                    if (!string.Equals(e.Relation, EdgeRelations.Contains, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var m = store.GetNode(e.TargetId);
                    if (m == null) continue;
                    members.Add($"{m.Name} ({m.Label}, L{m.StartLine})");
                    if (members.Count >= 8) break;
                }
                if (members.Count > 0)
                    sb.AppendLine($"    members: {string.Join(", ", members)}");

                // Include methods' call edges too (aggregate for the class view)
                var methodIds = store.GetOutgoingEdges(n.Id)
                    .Where(e => string.Equals(e.Relation, EdgeRelations.Contains, StringComparison.OrdinalIgnoreCase))
                    .Select(e => e.TargetId).ToList();
                var classCallers = new List<string>();
                var classCallees = new List<string>();
                foreach (var mid in methodIds)
                {
                    var mn = store.GetNode(mid);
                    if (mn == null) continue;
                    foreach (var ce in store.GetIncomingEdges(mid))
                        if (ce.Relation == EdgeRelations.Calls)
                        {
                            var o = store.GetNode(ce.SourceId);
                            if (o != null && !classCallers.Contains(o.Name)) classCallers.Add(o.Name);
                        }
                    foreach (var ce in store.GetOutgoingEdges(mid))
                        if (ce.Relation == EdgeRelations.Calls)
                        {
                            var o = store.GetNode(ce.TargetId);
                            if (o != null && !classCallees.Contains(o.Name)) classCallees.Add(o.Name);
                        }
                }
                if (classCallers.Count > 0)
                    sb.AppendLine($"    called-by (via members): {string.Join(", ", classCallers.Take(8))}");
                if (classCallees.Count > 0)
                    sb.AppendLine($"    calls (via members): {string.Join(", ", classCallees.Take(8))}");
            }
            var callers = EdgeNames(store, n, incoming: true, EdgeRelations.Calls);
            if (callers.Count > 0)
                sb.AppendLine($"    called-by: {string.Join(", ", callers)}");

            // What it calls (outgoing `calls`)
            var callees = EdgeNames(store, n, incoming: false, EdgeRelations.Calls);
            if (callees.Count > 0)
                sb.AppendLine($"    calls: {string.Join(", ", callees)}");

            // Cross-file imports
            var imports = EdgeNames(store, n, incoming: false, EdgeRelations.Imports);
            if (imports.Count > 0)
                sb.AppendLine($"    imports: {string.Join(", ", imports)}");

            // Parent (class) / children for methods
            var parents = EdgeNames(store, n, incoming: true, EdgeRelations.Contains);
            if (parents.Count > 0)
                sb.AppendLine($"    contained-in: {string.Join(", ", parents)}");
        }

        return sb.ToString();
    }

    /// <summary>
    /// Extract identifier-like tokens from a question (code symbols, filenames, quoted text).
    /// Filters common Vietnamese/English stop words.
    /// </summary>
    public static List<string> ExtractSymbolTokens(string question)
    {
        var stopWords = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // EN
            "what", "where", "which", "who", "when", "how", "why", "does", "do", "is", "are",
            "the", "this", "that", "with", "from", "into", "code", "file", "files", "class",
            "function", "method", "calls", "called", "graph", "project",
            // VI
            "nào", "ai", "gì", "chi", "đâu", "ở", "tại", "việc", "hãy", "giải", "thích",
            "cho", "tôi", "bạn", "khi", "nó", "cái", "là", "và", "của", "có", "không",
        };

        var tokens = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Quoted identifiers first: "Foo", `Bar`
        foreach (System.Text.RegularExpressions.Match m in
                 System.Text.RegularExpressions.Regex.Matches(question, "[\"'`]([^\"'`]{2,60})[\"'`]"))
        {
            if (seen.Add(m.Groups[1].Value))
                tokens.Add(m.Groups[1].Value);
        }

        // Identifier-like words (camelCase / snake_case / dotted / with digits, incl. diacritic-free ASCII)
        foreach (System.Text.RegularExpressions.Match m in
                 System.Text.RegularExpressions.Regex.Matches(question, "[A-Za-z_][A-Za-z0-9_.]{2,60}"))
        {
            var raw = m.Value.Trim('.', '_');
            if (raw.Length < 3) continue;
            if (stopWords.Contains(raw)) continue;

            // Keep tokens that look code-like: camelCase hump, underscore, dot, digits,
            // or extension-like suffix (.cs, .json)
            bool codeLike = raw.Any(char.IsUpper) || raw.Contains('_') || raw.Contains('.')
                            || raw.Any(char.IsDigit);
            if (!codeLike) continue;

            if (seen.Add(raw))
                tokens.Add(raw);
        }

        return tokens;
    }

    private static List<string> EdgeNames(IGraphStore store, GraphNode node, bool incoming, string relation)
    {
        var names = new List<string>();
        var edges = incoming ? store.GetIncomingEdges(node.Id) : store.GetOutgoingEdges(node.Id);

        foreach (var e in edges)
        {
            if (!string.Equals(e.Relation, relation, StringComparison.OrdinalIgnoreCase))
                continue;

            var otherId = incoming ? e.SourceId : e.TargetId;
            var other = store.GetNode(otherId);
            if (other == null || other.Id == node.Id) continue;

            var label = string.IsNullOrEmpty(other.FilePath)
                ? other.Name
                : $"{other.Name} ({System.IO.Path.GetFileName(other.FilePath)})";

            if (!names.Contains(label, StringComparer.OrdinalIgnoreCase))
                names.Add(label);

            if (names.Count >= 8) break;
        }

        return names;
    }
}
