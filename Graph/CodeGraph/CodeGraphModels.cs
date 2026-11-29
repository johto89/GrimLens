namespace OpenCodeReview.Graph.CodeGraph;

/// <summary>
/// Code-specific graph entity types — functions, classes, files, variables.
/// Used by CodeGraphBuilder to construct the knowledge graph.
/// </summary>

public static class NodeLabels
{
    public const string File = "file";
    public const string Class = "class";
    public const string Interface = "interface";
    public const string Function = "function";
    public const string Method = "method";
    public const string Property = "property";
    public const string Variable = "variable";
    public const string Namespace = "namespace";
    public const string Import = "import";
    public const string Enum = "enum";
}

public static class EdgeRelations
{
    public const string Contains = "contains";       // file→class, class→method
    public const string Calls = "calls";             // function→function
    public const string Imports = "imports";          // file→file or file→module
    public const string Extends = "extends";          // class→class
    public const string Implements = "implements";    // class→interface
    public const string Returns = "returns";          // function→type
    public const string DataFlow = "data_flow";       // variable→variable (taint)
    public const string ParameterOf = "parameter_of"; // variable→function
    public const string References = "references";    // any→any
    public const string OverridesMethod = "overrides"; // method→method
}

/// <summary>Extracted code symbol from source file parsing.</summary>
public sealed class CodeSymbol
{
    public string Name { get; set; } = "";
    public string Kind { get; set; } = ""; // matches NodeLabels
    public string FilePath { get; set; } = "";
    public int StartLine { get; set; }
    public int EndLine { get; set; }
    public string? ParentName { get; set; }
    public string Language { get; set; } = "";
    public List<string> Parameters { get; set; } = new();
    public List<string> CalledFunctions { get; set; } = new();
    public List<string> ReferencedTypes { get; set; } = new();
    public string? ReturnType { get; set; }
    public string AccessModifier { get; set; } = ""; // public, private, etc.
}

/// <summary>Language-specific parsing configuration.</summary>
public sealed class LanguageParserConfig
{
    public string Language { get; set; } = "";
    public string[] Extensions { get; set; } = Array.Empty<string>();

    // Regex patterns for symbol extraction
    public string ClassPattern { get; set; } = "";
    public string FunctionPattern { get; set; } = "";
    public string ImportPattern { get; set; } = "";
    public string CallPattern { get; set; } = "";
}

/// <summary>Graph build statistics.</summary>
public sealed class GraphBuildStats
{
    public int FilesProcessed { get; set; }
    public int SymbolsExtracted { get; set; }
    public int NodesCreated { get; set; }
    public int EdgesCreated { get; set; }
    public TimeSpan Duration { get; set; }
    public Dictionary<string, int> LanguageBreakdown { get; set; } = new();
    public Dictionary<string, int> NodeLabelCounts { get; set; } = new();
}
