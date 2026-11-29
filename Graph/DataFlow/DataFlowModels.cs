namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Data flow analysis models — ported from RedTeamAgents SourceScan.
/// Used for taint tracking: tracing data from input sources to sinks.
/// </summary>

public enum DataFlowNodeType
{
    InputSource,          // User input / external data entry point
    VariableAssignment,   // Variable receives tainted value
    FunctionCall,         // Function processes tainted data
    Sanitizer,            // Data passes through sanitization
    Sink                  // Dangerous operation using tainted data
}

public sealed class DataFlowNode
{
    public string VariableName { get; set; } = "";
    public int LineNumber { get; set; }
    public string CodeLine { get; set; } = "";
    public DataFlowNodeType Type { get; set; }
    public string FilePath { get; set; } = "";
}

public sealed class DataFlowPath
{
    public DataFlowNode InputSource { get; set; } = new();
    public List<DataFlowNode> IntermediateNodes { get; set; } = new();
    public bool HasSanitization { get; set; }
    public bool HasVulnerability { get; set; }
    public int SinkLine { get; set; }
    public string VulnerabilityType { get; set; } = "";
    public string FilePath { get; set; } = "";

    /// <summary>Human-readable trace for LLM context.</summary>
    public string ToTraceString()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"[Source] L{InputSource.LineNumber}: {InputSource.CodeLine.Trim()}");

        foreach (var node in IntermediateNodes)
        {
            var tag = node.Type switch
            {
                DataFlowNodeType.Sanitizer => "Sanitizer",
                DataFlowNodeType.FunctionCall => "Call",
                _ => "Flow"
            };
            sb.AppendLine($"  [{tag}] L{node.LineNumber}: {node.CodeLine.Trim()}");
        }

        sb.AppendLine($"[Sink] L{SinkLine} → {VulnerabilityType}");
        if (HasSanitization) sb.AppendLine("  ⚠ Sanitization detected — may be safe");
        return sb.ToString();
    }
}

/// <summary>Backtracking configuration.</summary>
public sealed class BacktrackingOptions
{
    public int MaxVariableDepth { get; set; } = 12;
    public int MaxStepsPerSink { get; set; } = 4000;
    public int MaxDefinitionsPerName { get; set; } = 5;
    public TimeSpan RegexTimeout { get; set; } = TimeSpan.FromMilliseconds(150);
    public bool BlockOnSanitization { get; set; } = false;
}

/// <summary>Function definition cache entry for inter-procedural analysis.</summary>
public sealed class FunctionDefinition
{
    public string Name { get; set; } = "";
    public string FilePath { get; set; } = "";
    public int StartLine { get; set; }
    public int DefinitionLine { get; set; }
    public int EndLine { get; set; }
    public List<string> Parameters { get; set; } = new();
}
