using System.Text.Json.Serialization;

namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Models for the native (C/C++) memory-corruption flow engine.
/// The engine tracks attacker-controlled length fields through arithmetic to
/// memory sinks (memcpy/strcpy/alloca/index) and produces one or more distinct
/// source-to-sink paths plus a deterministic exploit hint per path.
/// </summary>

public enum NativeSinkKind
{
    MemoryCopy,          // memcpy/memmove/memset/strncpy
    UnboundedCopy,       // strcpy/strcat/gets/sprintf
    FormatString,        // printf-family with attacker-controlled format
    Allocation,          // malloc/calloc/realloc/alloca size arithmetic
    ArrayIndex,          // buf[attacker_index]
    PointerArithmetic,   // p + attacker_offset (recorded as context)
    BoundsCheckBypass,   // len - offset / offset + len wraps around a check
    UseAfterFree,        // freed native/interop pointer reused
    InsecureDeserialization // untrusted serialized object graph + gadget chain
}

public enum NativeSourceKind
{
    Parameter,
    StructField,
    ReadCall,
    Argv,
    Environment,
    Stdin,
    Unknown
}

public sealed class NativeSourceRef
{
    public string Key { get; set; } = "";
    public NativeSourceKind Kind { get; set; } = NativeSourceKind.Unknown;
    public string Variable { get; set; } = "";
    public string Function { get; set; } = "";
    public string FilePath { get; set; } = "";
    public int Line { get; set; }
    public string CodeLine { get; set; } = "";
    public bool External { get; set; }

    // Struct-field metadata (when the source is a self-describing field).
    public string StructName { get; set; } = "";
    public long? FieldOffset { get; set; }
    public long? FieldSize { get; set; }

    /// <summary>Parameter/read sources this field was read through (for call-site expansion).</summary>
    [JsonIgnore]
    public List<NativeSourceRef> UnderlyingSources { get; set; } = new();

    public string Describe() => Kind switch
    {
        NativeSourceKind.Parameter => $"parameter '{Variable}' of {Function}()",
        NativeSourceKind.StructField => $"self-describing field '{Variable}' parsed from input",
        NativeSourceKind.ReadCall => $"data read by {Variable}()",
        NativeSourceKind.Argv => "command-line argument (argv)",
        NativeSourceKind.Environment => "environment variable (getenv)",
        NativeSourceKind.Stdin => "standard input",
        _ => $"value '{Variable}'"
    };
}

public sealed class NativeFlowStep
{
    public int Line { get; set; }
    public string CodeLine { get; set; } = "";
    public string Kind { get; set; } = "flow"; // flow, arithmetic, cast, guard, call
    public string Variable { get; set; } = "";
}

public sealed class NativeGuard
{
    public int Line { get; set; }
    public string Condition { get; set; } = "";
    public string Variable { get; set; } = "";
    public string Operator { get; set; } = "";
    public string Bound { get; set; } = "";
    public bool EarlyExit { get; set; }
    public bool PositiveScope { get; set; }
    public bool IsAssert { get; set; }
    public bool BypassRisk { get; set; }
    public string BypassReason { get; set; } = "";
}

public sealed class NativeFlowPath
{
    public string FilePath { get; set; } = "";
    public string Function { get; set; } = "";
    public string Language { get; set; } = "c";
    public int SinkLine { get; set; }
    public string SinkCall { get; set; } = "";
    public NativeSinkKind SinkKind { get; set; }
    public string SinkRole { get; set; } = "";       // size | src | index
    public string SizeExpression { get; set; } = "";
    public string Destination { get; set; } = "";
    public long? DestinationCapacity { get; set; }
    public long? OverflowBytes { get; set; }

    public NativeSourceRef Source { get; set; } = new();
    public List<NativeFlowStep> Steps { get; set; } = new();
    public List<NativeGuard> Guards { get; set; } = new();

    public bool Guarded { get; set; }
    public bool AssertOnly { get; set; }
    public bool Reachable { get; set; }
    public bool IntegerWrapRisk { get; set; }
    public List<string> GadgetIndicators { get; set; } = new();

    /// <summary>Immediate caller when the flow was expanded from a call site.</summary>
    public string Caller { get; set; } = "";
    /// <summary>1-based line of the call site in the caller.</summary>
    public int CallerLine { get; set; }
    /// <summary>Caller chain from the outermost source to the sink function.</summary>
    public List<string> CallChain { get; set; } = new();
    /// <summary>Original struct-field source when the flow was expanded to a caller.</summary>
    public NativeSourceRef? FieldOrigin { get; set; }
    public float Confidence { get; set; } = 0.5f;
    public string Severity { get; set; } = "Medium";
    public ExploitHint? Exploit { get; set; }

    public string ToTraceString()
    {
        var sb = new System.Text.StringBuilder();
        if (CallChain.Count > 0)
            sb.AppendLine($"[Call chain] {string.Join(" → ", CallChain)}");
        var fieldMeta = Source.FieldOffset is long off
            ? $" (struct {Source.StructName} offset {off}" +
              (Source.FieldSize is long fs ? $", {fs} bytes)" : ")")
            : "";
        if (FieldOrigin is { } field)
        {
            sb.AppendLine($"[Field] {field.Kind} L{field.Line} {field.Variable}" +
                (field.FieldOffset is long fo ? $" (offset {fo}, {field.FieldSize ?? 0} bytes)" : ""));
        }
        sb.AppendLine($"[Source] {Source.Kind} L{Source.Line}{fieldMeta}: {Source.CodeLine.Trim()}");
        foreach (var step in Steps)
        {
            var tag = step.Kind switch
            {
                "arithmetic" => "Arithmetic",
                "cast" => "Cast",
                "call" => "Call",
                "guard" => "Guard",
                _ => "Flow"
            };
            sb.AppendLine($"  [{tag}] L{step.Line}: {step.CodeLine.Trim()}");
        }
        sb.AppendLine($"[Sink] L{SinkLine}: {SinkCall} ({SinkKind}, {SinkRole})");
        if (!string.IsNullOrEmpty(SizeExpression))
            sb.AppendLine($"  size = {SizeExpression}" +
                (DestinationCapacity is not null ? $" / dst cap = {DestinationCapacity}" : ""));
        sb.AppendLine(Guarded
            ? "  ✓ bounds check found on this path"
            : AssertOnly
                ? "  ⚠ assert-only check (removed under NDEBUG)"
                : "  ✗ no bounds check on this path");
        foreach (var guard in Guards.Where(g => g.BypassRisk))
            sb.AppendLine($"  ⚠ bypassable check L{guard.Line}: {guard.Condition} — {guard.BypassReason}");
        if (GadgetIndicators.Count > 0)
            sb.AppendLine($"  ⚠ gadget indicators: {string.Join(", ", GadgetIndicators)}");
        if (!Reachable)
            sb.AppendLine("  ⚠ reachability from an exported entry point is not proven");
        return sb.ToString();
    }
}

public sealed class ExploitHint
{
    public string Title { get; set; } = "";
    public string Primitive { get; set; } = "";
    public string Impact { get; set; } = "";
    public string Cwe { get; set; } = "";
    public string PocShape { get; set; } = "";
    public string Constraints { get; set; } = "";
    public long? OverflowBytes { get; set; }
    public float Confidence { get; set; }
    public string? SimilarCve { get; set; }
    public string? FuzzTarget { get; set; }
}

public sealed class NativeAnalysisResult
{
    public string FilePath { get; set; } = "";
    public List<NativeFlowPath> Flows { get; set; } = new();
    public int FunctionsAnalyzed { get; set; }
    public int SinksInspected { get; set; }
}

public sealed class NativeFlowOptions
{
    public int MaxFlowsPerSink { get; set; } = 10;
    public int MaxSinksPerFile { get; set; } = 400;
    public int MaxLinesPerFile { get; set; } = 20_000;
    public int MaxTraceSteps { get; set; } = 24;
    public TimeSpan RegexTimeout { get; set; } = TimeSpan.FromMilliseconds(150);
}
