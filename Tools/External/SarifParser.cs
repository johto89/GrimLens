using System.Text.Json;
using System.Text.Json.Serialization;
using OpenCodeReview.Harness.Models;

namespace OpenCodeReview.Tools.External;

/// <summary>
/// Unified SARIF 2.1.0 parser — parses output from both Semgrep and CodeQL
/// into normalized TaskFinding objects for the harness pipeline.
///
/// SARIF spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
/// </summary>
public static class SarifParser
{
    /// <summary>Parse SARIF JSON string into list of findings.</summary>
    public static List<SarifResult> Parse(string sarifJson, string toolName = "")
    {
        var results = new List<SarifResult>();

        try
        {
            using var doc = JsonDocument.Parse(sarifJson);
            var root = doc.RootElement;

            if (!root.TryGetProperty("runs", out var runs)) return results;

            foreach (var run in runs.EnumerateArray())
            {
                // Resolve tool name from SARIF if not provided
                var resolvedToolName = toolName;
                if (string.IsNullOrEmpty(resolvedToolName))
                {
                    if (run.TryGetProperty("tool", out var tool) &&
                        tool.TryGetProperty("driver", out var driver) &&
                        driver.TryGetProperty("name", out var driverName))
                    {
                        resolvedToolName = driverName.GetString() ?? "unknown";
                    }
                }

                // Build rule index for looking up help URIs and descriptions
                var ruleIndex = BuildRuleIndex(run);

                if (!run.TryGetProperty("results", out var runResults)) continue;

                foreach (var result in runResults.EnumerateArray())
                {
                    var parsed = ParseResult(result, resolvedToolName, ruleIndex);
                    if (parsed != null) results.Add(parsed);
                }
            }
        }
        catch (JsonException) { }

        return results;
    }

    /// <summary>Parse SARIF from a file path.</summary>
    public static List<SarifResult> ParseFile(string filePath, string toolName = "")
    {
        try
        {
            var json = File.ReadAllText(filePath);
            return Parse(json, toolName);
        }
        catch (IOException) { return new List<SarifResult>(); }
    }

    /// <summary>Convert SarifResults to TaskFindings for harness integration.</summary>
    public static List<TaskFinding> ToTaskFindings(IEnumerable<SarifResult> sarifResults, string rootPath = "")
    {
        return sarifResults.Select(r =>
        {
            var filePath = r.FilePath;
            if (!string.IsNullOrEmpty(rootPath) && filePath.StartsWith(rootPath, StringComparison.OrdinalIgnoreCase))
                filePath = filePath[rootPath.Length..].TrimStart('/', '\\');

            return new TaskFinding
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                FilePath = filePath,
                LineNumber = r.StartLine,
                EndLineNumber = r.EndLine > 0 ? r.EndLine : r.StartLine,
                Severity = MapLevel(r.Level),
                Category = r.RuleId.Split('/').LastOrDefault() ?? r.RuleId,
                RuleId = r.RuleId,
                Message = r.Message,
                CodeSnippet = r.Snippet ?? string.Empty,
                DetectionMethod = $"sarif:{r.ToolName}",
                Confidence = r.Level == "error" ? 0.95f : r.Level == "warning" ? 0.80f : 0.60f,
                DataFlowTrace = r.CodeFlows?.Count > 0
                    ? string.Join(" → ", r.CodeFlows.Select(cf => $"L{cf.Line}: {cf.Message}"))
                    : null,
                SourceTool = r.ToolName
            };
        }).ToList();
    }

    // ── Internal parsing ────────────────────────────────────────────────

    private static SarifResult? ParseResult(JsonElement result, string toolName, Dictionary<string, RuleInfo> ruleIndex)
    {
        var ruleId = "";
        if (result.TryGetProperty("ruleId", out var ruleIdProp))
            ruleId = ruleIdProp.GetString() ?? "";

        var level = "warning";
        if (result.TryGetProperty("level", out var levelProp))
            level = levelProp.GetString() ?? "warning";

        var message = "";
        if (result.TryGetProperty("message", out var msgProp))
        {
            if (msgProp.TryGetProperty("text", out var textProp))
                message = textProp.GetString() ?? "";
            else if (msgProp.TryGetProperty("markdown", out var mdProp))
                message = mdProp.GetString() ?? "";
        }

        // Extract location
        string filePath = "";
        int startLine = 0, startCol = 0, endLine = 0, endCol = 0;
        string snippet = "";

        if (result.TryGetProperty("locations", out var locations))
        {
            foreach (var loc in locations.EnumerateArray())
            {
                if (!loc.TryGetProperty("physicalLocation", out var phys)) continue;

                if (phys.TryGetProperty("artifactLocation", out var artifact) &&
                    artifact.TryGetProperty("uri", out var uriProp))
                {
                    filePath = uriProp.GetString() ?? "";
                    // Strip file:// prefix if present
                    if (filePath.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
                        filePath = filePath[7..];
                }

                if (phys.TryGetProperty("region", out var region))
                {
                    if (region.TryGetProperty("startLine", out var sl)) startLine = sl.GetInt32();
                    if (region.TryGetProperty("startColumn", out var sc)) startCol = sc.GetInt32();
                    if (region.TryGetProperty("endLine", out var el)) endLine = el.GetInt32();
                    if (region.TryGetProperty("endColumn", out var ec)) endCol = ec.GetInt32();

                    if (region.TryGetProperty("snippet", out var snipProp) &&
                        snipProp.TryGetProperty("text", out var snipText))
                        snippet = snipText.GetString() ?? "";
                }

                break; // first location only
            }
        }

        if (string.IsNullOrEmpty(filePath) && startLine == 0) return null;

        // Extract code flows (data flow traces from CodeQL/Semgrep)
        var codeFlows = new List<SarifCodeFlow>();
        if (result.TryGetProperty("codeFlows", out var codeFlowsProp))
        {
            foreach (var cf in codeFlowsProp.EnumerateArray())
            {
                if (!cf.TryGetProperty("threadFlows", out var threadFlows)) continue;
                foreach (var tf in threadFlows.EnumerateArray())
                {
                    if (!tf.TryGetProperty("locations", out var tfLocs)) continue;
                    foreach (var tfLoc in tfLocs.EnumerateArray())
                    {
                        if (!tfLoc.TryGetProperty("location", out var innerLoc)) continue;
                        if (!innerLoc.TryGetProperty("physicalLocation", out var innerPhys)) continue;

                        string cfPath = "";
                        int cfLine = 0;
                        string cfMsg = "";

                        if (innerPhys.TryGetProperty("artifactLocation", out var cfArt) &&
                            cfArt.TryGetProperty("uri", out var cfUri))
                            cfPath = cfUri.GetString() ?? "";

                        if (innerPhys.TryGetProperty("region", out var cfRegion) &&
                            cfRegion.TryGetProperty("startLine", out var cfSl))
                            cfLine = cfSl.GetInt32();

                        if (innerLoc.TryGetProperty("message", out var cfMsgProp) &&
                            cfMsgProp.TryGetProperty("text", out var cfMsgText))
                            cfMsg = cfMsgText.GetString() ?? "";

                        codeFlows.Add(new SarifCodeFlow { FilePath = cfPath, Line = cfLine, Message = cfMsg });
                    }
                }
            }
        }

        // Look up help URI from rule index
        string helpUri = "";
        if (ruleIndex.TryGetValue(ruleId, out var ruleInfo))
            helpUri = ruleInfo.HelpUri;

        return new SarifResult
        {
            RuleId = ruleId,
            Level = level,
            Message = message,
            FilePath = filePath,
            StartLine = startLine,
            StartColumn = startCol,
            EndLine = endLine,
            EndColumn = endCol,
            Snippet = snippet,
            ToolName = toolName,
            HelpUri = helpUri,
            CodeFlows = codeFlows
        };
    }

    private static Dictionary<string, RuleInfo> BuildRuleIndex(JsonElement run)
    {
        var index = new Dictionary<string, RuleInfo>(StringComparer.OrdinalIgnoreCase);

        if (run.TryGetProperty("tool", out var tool) &&
            tool.TryGetProperty("driver", out var driver) &&
            driver.TryGetProperty("rules", out var rules))
        {
            foreach (var rule in rules.EnumerateArray())
            {
                var id = "";
                if (rule.TryGetProperty("id", out var idProp))
                    id = idProp.GetString() ?? "";

                var helpUri = "";
                if (rule.TryGetProperty("helpUri", out var helpProp))
                    helpUri = helpProp.GetString() ?? "";

                if (!string.IsNullOrEmpty(id))
                    index[id] = new RuleInfo { HelpUri = helpUri };
            }
        }

        return index;
    }

    private static string MapLevel(string sarifLevel) => sarifLevel switch
    {
        "error" => "critical",
        "warning" => "high",
        "note" => "medium",
        "none" => "info",
        _ => "medium"
    };

    private sealed class RuleInfo
    {
        public string HelpUri { get; set; } = "";
    }
}
