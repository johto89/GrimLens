using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpenCodeReview.Scanner.Models;

namespace OpenCodeReview.Scanner.Report;

/// <summary>
/// Generates Phase 1 output: JSON data file + HTML report template.
/// The HTML report contains placeholder sections for Phase 2 (agent verification).
/// </summary>
public static class ScannerReportGenerator
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>
    /// Write both JSON and HTML report files. Returns paths.
    /// </summary>
    public static (string JsonPath, string HtmlPath) Generate(
        UnifiedScanReport report, string outputDirectory)
    {
        Directory.CreateDirectory(outputDirectory);

        var timestamp = report.ScanDate.ToString("yyyyMMdd_HHmmss");
        var jsonPath = Path.Combine(outputDirectory, $"scan_{timestamp}.json");
        var htmlPath = Path.Combine(outputDirectory, $"scan_{timestamp}.html");

        var json = JsonSerializer.Serialize(report, JsonOpts);
        File.WriteAllText(jsonPath, json);

        var html = GenerateHtml(report);
        File.WriteAllText(htmlPath, html);

        return (jsonPath, htmlPath);
    }

    /// <summary>
    /// Serialize report to JSON string (for piping to agent).
    /// </summary>
    public static string ToJson(UnifiedScanReport report)
        => JsonSerializer.Serialize(report, JsonOpts);

    /// <summary>
    /// Generate a self-contained HTML report with dark theme.
    /// Includes placeholders for agent verification results.
    /// </summary>
    public static string GenerateHtml(UnifiedScanReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"UTF-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"<title>GrimLens Scan Report — {Encode(report.SourceDirectory)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine(GetCss());
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");

        // Header
        sb.AppendLine("<header>");
        sb.AppendLine("<h1>⚔ GrimLens — Scan Report</h1>");
        sb.AppendLine($"<p class=\"meta\">Target: <code>{Encode(report.SourceDirectory)}</code></p>");
        sb.AppendLine($"<p class=\"meta\">Date: {report.ScanDate:yyyy-MM-dd HH:mm:ss} UTC | Duration: {report.TotalDuration.TotalSeconds:F1}s | Files: {report.TotalFilesScanned}</p>");
        sb.AppendLine("</header>");

        // Summary cards
        sb.AppendLine("<section class=\"summary\">");
        sb.AppendLine(SeverityCard("Critical", report.CriticalCount, "critical"));
        sb.AppendLine(SeverityCard("High", report.HighCount, "high"));
        sb.AppendLine(SeverityCard("Medium", report.MediumCount, "medium"));
        sb.AppendLine(SeverityCard("Low", report.LowCount, "low"));
        sb.AppendLine($"<div class=\"card total\"><span class=\"count\">{report.Findings.Count}</span><span class=\"label\">Total</span></div>");
        sb.AppendLine("</section>");

        // Tool status table
        sb.AppendLine("<section>");
        sb.AppendLine("<h2>Tool Results</h2>");
        sb.AppendLine("<table class=\"tool-table\">");
        sb.AppendLine("<tr><th>Tool</th><th>Findings</th><th>Status</th><th>Notes</th></tr>");
        foreach (var (name, meta) in report.ToolResults.OrderBy(x => x.Key))
        {
            var status = meta.Success ? "✓" : "✗";
            var statusClass = meta.Success ? "ok" : "fail";
            sb.AppendLine($"<tr><td>{Encode(meta.ToolName)}</td><td>{meta.FindingsCount}</td><td class=\"{statusClass}\">{status}</td><td>{Encode(meta.ErrorMessage ?? "")}</td></tr>");
        }
        sb.AppendLine("</table>");
        sb.AppendLine("</section>");

        // Findings table
        sb.AppendLine("<section>");
        sb.AppendLine("<h2>Findings</h2>");

        if (report.Findings.Count == 0)
        {
            sb.AppendLine("<p class=\"empty\">No vulnerabilities detected.</p>");
        }
        else
        {
            sb.AppendLine("<table class=\"findings\">");
            sb.AppendLine("<tr><th>#</th><th>Severity</th><th>Source</th><th>Title</th><th>File</th><th>Line</th><th>Confidence</th><th>Agent Verdict</th></tr>");

            for (int i = 0; i < report.Findings.Count; i++)
            {
                var f = report.Findings[i];
                var sevClass = f.Severity.ToLowerInvariant();
                var verdict = f.Verified
                    ? $"<span class=\"verdict-{(f.AgentVerdict ?? "").Replace("_", "-")}\">{Encode(f.AgentVerdict ?? "")}</span>"
                    : "<span class=\"verdict-pending\">pending</span>";

                sb.AppendLine($"<tr class=\"sev-{sevClass}\">");
                sb.AppendLine($"  <td>{i + 1}</td>");
                sb.AppendLine($"  <td><span class=\"badge {sevClass}\">{Encode(f.Severity)}</span></td>");
                sb.AppendLine($"  <td>{Encode(f.Source)}</td>");
                sb.AppendLine($"  <td>{Encode(f.Title)}</td>");
                sb.AppendLine($"  <td><code>{Encode(f.FilePath)}</code></td>");
                sb.AppendLine($"  <td>{(f.LineNumber > 0 ? f.LineNumber.ToString() : "—")}</td>");
                sb.AppendLine($"  <td>{f.Confidence:P0}</td>");
                sb.AppendLine($"  <td>{verdict}</td>");
                sb.AppendLine("</tr>");

                // Expandable detail row
                if (!string.IsNullOrEmpty(f.Description) || !string.IsNullOrEmpty(f.CodeSnippet))
                {
                    sb.AppendLine($"<tr class=\"detail sev-{sevClass}\">");
                    sb.AppendLine("<td colspan=\"8\">");
                    if (!string.IsNullOrEmpty(f.Description))
                        sb.AppendLine($"<p>{Encode(f.Description)}</p>");
                    if (!string.IsNullOrEmpty(f.CodeSnippet))
                        sb.AppendLine($"<pre><code>{Encode(f.CodeSnippet)}</code></pre>");
                    if (f.Cves.Count > 0)
                        sb.AppendLine($"<p class=\"cves\">CVEs: {string.Join(", ", f.Cves.Select(Encode))}</p>");
                    if (!string.IsNullOrEmpty(f.Evidence))
                        sb.AppendLine($"<p class=\"evidence\">Evidence: {Encode(f.Evidence)}</p>");
                    if (f.Exploit is { } hint)
                    {
                        sb.AppendLine("<div class=\"exploit\">");
                        sb.AppendLine($"<p><strong>Exploit:</strong> {Encode(hint.Title)} <span class=\"cwe\">{Encode(hint.Cwe)}</span></p>");
                        sb.AppendLine($"<p><strong>Primitive:</strong> {Encode(hint.Primitive)}</p>");
                        sb.AppendLine($"<p><strong>Impact:</strong> {Encode(hint.Impact)}</p>");
                        if (!string.IsNullOrEmpty(hint.PocShape))
                            sb.AppendLine($"<p><strong>PoC:</strong> <code>{Encode(hint.PocShape)}</code></p>");
                        if (!string.IsNullOrEmpty(hint.Constraints))
                            sb.AppendLine($"<p><strong>Constraints:</strong> {Encode(hint.Constraints)}</p>");
                        if (!string.IsNullOrEmpty(hint.FuzzTarget))
                            sb.AppendLine($"<p><strong>Fuzz:</strong> {Encode(hint.FuzzTarget)}</p>");
                        sb.AppendLine("</div>");
                    }
                    if (f.Flows.Count > 1)
                    {
                        sb.AppendLine($"<details class=\"flows\"><summary>{f.Flows.Count} distinct source→sink paths</summary><ol>");
                        foreach (var flow in f.Flows)
                            sb.AppendLine($"<li><code>{Encode(flow.Source.Kind.ToString())} L{flow.Source.Line} ({Encode(flow.Source.Variable)})" +
                                          (flow.Caller.Length > 0 ? $" via {Encode(flow.Caller)}:{flow.CallerLine}" : "") +
                                          $" → L{flow.SinkLine} size={Encode(flow.SizeExpression)} cap={(flow.DestinationCapacity?.ToString() ?? "?")} conf={flow.Confidence:P0}" +
                                          (flow.FieldOrigin is { FieldOffset: long off } ? $" field-offset={off}" : "") +
                                          $"</code></li>");
                        sb.AppendLine("</ol></details>");
                    }
                    if (!string.IsNullOrEmpty(f.AgentReasoning))
                        sb.AppendLine($"<p class=\"reasoning\"><strong>Agent:</strong> {Encode(f.AgentReasoning)}</p>");
                    sb.AppendLine("</td>");
                    sb.AppendLine("</tr>");
                }
            }

            sb.AppendLine("</table>");
        }

        sb.AppendLine("</section>");

        // Footer
        sb.AppendLine("<footer>");
        sb.AppendLine("<p>Generated by GrimLens — Hybrid Code Review Engine</p>");
        sb.AppendLine("</footer>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        return sb.ToString();
    }

    private static string SeverityCard(string label, int count, string cssClass)
        => $"<div class=\"card {cssClass}\"><span class=\"count\">{count}</span><span class=\"label\">{label}</span></div>";

    private static string Encode(string s)
        => System.Net.WebUtility.HtmlEncode(s);

    private static string GetCss() => """
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: #0d1117; color: #c9d1d9; line-height: 1.6;
            max-width: 1400px; margin: 0 auto; padding: 2rem;
        }
        header { margin-bottom: 2rem; border-bottom: 1px solid #21262d; padding-bottom: 1rem; }
        h1 { color: #e6edf3; font-size: 1.8rem; }
        h2 { color: #e6edf3; margin: 1.5rem 0 0.8rem; font-size: 1.3rem; }
        .meta { color: #8b949e; font-size: 0.9rem; margin-top: 0.3rem; }
        code { background: #161b22; padding: 0.15em 0.4em; border-radius: 3px; font-size: 0.9em; }

        .summary {
            display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem;
        }
        .card {
            padding: 1rem 1.5rem; border-radius: 8px; text-align: center;
            min-width: 110px; border: 1px solid #21262d; background: #161b22;
        }
        .card .count { display: block; font-size: 2rem; font-weight: 700; }
        .card .label { display: block; font-size: 0.85rem; color: #8b949e; margin-top: 0.2rem; }
        .card.critical { border-color: #f85149; }
        .card.critical .count { color: #f85149; }
        .card.high { border-color: #db6d28; }
        .card.high .count { color: #db6d28; }
        .card.medium { border-color: #d29922; }
        .card.medium .count { color: #d29922; }
        .card.low { border-color: #3fb950; }
        .card.low .count { color: #3fb950; }
        .card.total { border-color: #58a6ff; }
        .card.total .count { color: #58a6ff; }

        table { width: 100%; border-collapse: collapse; margin-bottom: 1rem; }
        th, td { padding: 0.6rem 0.8rem; text-align: left; border-bottom: 1px solid #21262d; }
        th { background: #161b22; color: #e6edf3; font-weight: 600; font-size: 0.85rem; text-transform: uppercase; }
        .tool-table td { font-size: 0.9rem; }
        .ok { color: #3fb950; }
        .fail { color: #f85149; }

        .findings td { font-size: 0.85rem; vertical-align: top; }
        .badge {
            padding: 0.2em 0.6em; border-radius: 4px; font-size: 0.75rem;
            font-weight: 600; text-transform: uppercase;
        }
        .badge.critical { background: #f8514922; color: #f85149; }
        .badge.high { background: #db6d2822; color: #db6d28; }
        .badge.medium { background: #d2992222; color: #d29922; }
        .badge.low { background: #3fb95022; color: #3fb950; }
        .badge.info { background: #58a6ff22; color: #58a6ff; }

        .detail td { background: #161b22; padding: 0.8rem 1.2rem; }
        .detail p { margin-bottom: 0.5rem; }
        .detail pre { background: #0d1117; padding: 0.8rem; border-radius: 4px; overflow-x: auto; margin-bottom: 0.5rem; }
        .cves { color: #f85149; font-size: 0.85rem; }
        .evidence { color: #8b949e; font-size: 0.85rem; }
        .reasoning { color: #58a6ff; font-size: 0.85rem; }
        .exploit { border-left: 3px solid #f85149; padding: 0.6rem 0.9rem; margin: 0.6rem 0; background: #f8514910; }
        .exploit p { margin-bottom: 0.35rem; }
        .exploit .cwe { color: #f85149; font-weight: 600; }
        .flows { margin-top: 0.5rem; }
        .flows summary { cursor: pointer; color: #d29922; font-size: 0.85rem; }
        .flows ol { margin: 0.4rem 0 0 1.4rem; font-size: 0.8rem; }

        .verdict-confirmed { color: #f85149; font-weight: 600; }
        .verdict-false-positive { color: #3fb950; }
        .verdict-needs-review { color: #d29922; }
        .verdict-pending { color: #484f58; font-style: italic; }

        .empty { color: #3fb950; font-size: 1.1rem; padding: 2rem; text-align: center; }
        footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #21262d; color: #484f58; font-size: 0.8rem; text-align: center; }

        @media (max-width: 768px) {
            body { padding: 1rem; }
            .summary { flex-direction: column; }
            .findings { font-size: 0.8rem; }
        }
        """;
}
