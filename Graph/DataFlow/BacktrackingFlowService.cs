using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Backtracking taint analysis — ported from RedTeamAgents SourceScan.
/// Traces variables backward from sinks (dangerous operations) to sources (user input).
/// If a path exists: source → flow → sink without sanitization → vulnerability.
///
/// Supports: PHP, Java, C#, Python, Ruby, Node.js, Go, Rust, Swift, Solidity, Kotlin.
/// </summary>
public sealed class BacktrackingFlowService
{
    private readonly BacktrackingOptions _options;
    private readonly ConcurrentDictionary<string, List<FunctionDefinition>> _functionCache = new();
    private readonly TimeSpan _regexTimeout;

    // ── Input source patterns (sinks call these → taint origin) ─────────
    private static readonly string InputSourcePattern =
        @"(\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION)|" +
        @"Request\.(Query|Form|Headers|Cookies|Body|Params)|" +
        @"request\.(args|form|json|data|params|query|body|headers|cookies)|" +
        @"req\.(body|params|query|headers|cookies)|" +
        @"getParameter|getHeader|getCookie|getInputStream|" +
        @"input\(|raw_input\(|readline\(|stdin|" +
        @"gets\(|ARGV|ENV\[|" +
        @"os\.environ|sys\.argv|" +
        @"r\.FormValue|r\.URL\.Query|r\.Header\.Get|r\.Body)";

    // ── Common sanitizer patterns ───────────────────────────────────────
    private static readonly string SanitizerPattern =
        @"(htmlspecialchars|htmlentities|strip_tags|addslashes|mysqli_real_escape|" +
        @"PreparedStatement|@\w+|parameterized|" +
        @"HtmlEncode|UrlEncode|AntiXss|Sanitize|Encode|Escape|" +
        @"escape|sanitize|encode|purify|clean|filter|validate|" +
        @"DomSanitizer|bleach\.clean|markupsafe|cgi\.escape|" +
        @"parameterize|quote|shellescape)";

    public BacktrackingFlowService(BacktrackingOptions? options = null)
    {
        _options = options ?? new BacktrackingOptions();
        _regexTimeout = _options.RegexTimeout;
    }

    // ── Public API ──────────────────────────────────────────────────────

    /// <summary>Build function definition cache for a set of source files.</summary>
    public void BuildFunctionCache(IEnumerable<string> filePaths)
    {
        Parallel.ForEach(filePaths, filePath =>
        {
            try
            {
                var lines = File.ReadAllLines(filePath);
                ExtractFunctionDefinitions(filePath, lines);
            }
            catch (IOException) { }
        });
    }

    /// <summary>
    /// Backtrack from a sink line to find if tainted data reaches it.
    /// Returns a DataFlowPath if a source→sink path is found.
    /// </summary>
    public DataFlowPath? BacktrackFromSink(
        string filePath, int sinkLine, string sinkVariable, string vulnType)
    {
        try
        {
            var lines = File.ReadAllLines(filePath);
            if (sinkLine < 1 || sinkLine > lines.Length) return null;

            var path = new DataFlowPath
            {
                FilePath = filePath,
                SinkLine = sinkLine,
                VulnerabilityType = vulnType
            };

            var visited = new HashSet<string>();
            int steps = 0;

            if (TryFindSource(filePath, lines, sinkLine - 1, sinkVariable, path, visited, ref steps, 0))
            {
                path.HasVulnerability = !path.HasSanitization || !_options.BlockOnSanitization;
                return path;
            }
        }
        catch (Exception) { }

        return null;
    }

    // ── Core backtracking ───────────────────────────────────────────────

    private bool TryFindSource(
        string filePath, string[] lines, int lineIndex, string variable,
        DataFlowPath path, HashSet<string> visited, ref int steps, int depth)
    {
        if (depth > _options.MaxVariableDepth || steps > _options.MaxStepsPerSink)
            return false;

        var visitKey = $"{filePath}:{lineIndex}:{variable}";
        if (!visited.Add(visitKey)) return false;

        // Walk backward from lineIndex
        for (int i = lineIndex - 1; i >= 0 && steps < _options.MaxStepsPerSink; i--)
        {
            steps++;
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) continue;

            // Check if this line is an input source
            if (IsInputSource(line, variable))
            {
                path.InputSource = new DataFlowNode
                {
                    VariableName = variable,
                    LineNumber = i + 1,
                    CodeLine = line,
                    Type = DataFlowNodeType.InputSource,
                    FilePath = filePath
                };
                return true;
            }

            // Check for sanitization
            if (IsSanitizer(line, variable))
            {
                path.HasSanitization = true;
                path.IntermediateNodes.Add(new DataFlowNode
                {
                    VariableName = variable,
                    LineNumber = i + 1,
                    CodeLine = line,
                    Type = DataFlowNodeType.Sanitizer,
                    FilePath = filePath
                });

                if (_options.BlockOnSanitization) return false;
            }

            // Check for variable assignment: variable = <something>
            if (IsAssignment(line, variable, out var sourceVar))
            {
                path.IntermediateNodes.Add(new DataFlowNode
                {
                    VariableName = variable,
                    LineNumber = i + 1,
                    CodeLine = line,
                    Type = DataFlowNodeType.VariableAssignment,
                    FilePath = filePath
                });

                if (!string.IsNullOrEmpty(sourceVar))
                {
                    // Recurse: track the new source variable
                    return TryFindSource(filePath, lines, i, sourceVar, path, visited, ref steps, depth + 1);
                }
            }

            // Check for function call that might return tainted data
            if (IsFunctionCallAssignment(line, variable, out var funcName))
            {
                path.IntermediateNodes.Add(new DataFlowNode
                {
                    VariableName = variable,
                    LineNumber = i + 1,
                    CodeLine = line,
                    Type = DataFlowNodeType.FunctionCall,
                    FilePath = filePath
                });

                // Inter-procedural: follow into function definition
                if (AnalyzeFunctionCall(funcName, path, visited, ref steps, depth + 1))
                    return true;
            }
        }

        return false;
    }

    /// <summary>Follow a function call to its definition and check if it returns tainted data.</summary>
    private bool AnalyzeFunctionCall(
        string funcName, DataFlowPath path,
        HashSet<string> visited, ref int steps, int depth)
    {
        if (!_functionCache.TryGetValue(funcName.ToLowerInvariant(), out var definitions))
            return false;

        foreach (var funcDef in definitions.Take(_options.MaxDefinitionsPerName))
        {
            try
            {
                var lines = File.ReadAllLines(funcDef.FilePath);

                // Look for return statements inside the function
                for (int i = funcDef.StartLine; i < Math.Min(funcDef.EndLine, lines.Length); i++)
                {
                    var line = lines[i];
                    if (line.Contains("return", StringComparison.OrdinalIgnoreCase))
                    {
                        // Extract returned variable
                        var returnMatch = TryMatch(line, @"return\s+(\$?\w+)");
                        if (returnMatch != null)
                        {
                            var returnVar = returnMatch.Groups[1].Value;
                            if (TryFindSource(funcDef.FilePath, lines, i, returnVar, path, visited, ref steps, depth))
                                return true;
                        }
                    }
                }
            }
            catch (IOException) { }
        }

        return false;
    }

    // ── Pattern matching helpers ─────────────────────────────────────────

    private bool IsInputSource(string line, string variable)
    {
        if (!line.Contains(variable, StringComparison.OrdinalIgnoreCase)) return false;
        var m = TryMatch(line, InputSourcePattern);
        return m != null;
    }

    private bool IsSanitizer(string line, string variable)
    {
        if (!line.Contains(variable, StringComparison.OrdinalIgnoreCase)) return false;
        var m = TryMatch(line, SanitizerPattern);
        return m != null;
    }

    private bool IsAssignment(string line, string variable, out string? sourceVar)
    {
        sourceVar = null;

        // Match: variable = sourceVar  or  variable = something(sourceVar)
        var pattern = $@"(?:\$?{Regex.Escape(variable)})\s*=\s*(\$?\w+)";
        var m = TryMatch(line, pattern);
        if (m != null)
        {
            sourceVar = m.Groups[1].Value;
            if (sourceVar == variable) { sourceVar = null; return false; }
            return true;
        }

        return false;
    }

    private bool IsFunctionCallAssignment(string line, string variable, out string funcName)
    {
        funcName = "";
        var pattern = $@"(?:\$?{Regex.Escape(variable)})\s*=\s*(?:await\s+)?(\w+)\s*\(";
        var m = TryMatch(line, pattern);
        if (m != null)
        {
            funcName = m.Groups[1].Value;
            return true;
        }
        return false;
    }

    private Match? TryMatch(string input, string pattern)
    {
        try
        {
            var m = Regex.Match(input, pattern, RegexOptions.IgnoreCase, _regexTimeout);
            return m.Success ? m : null;
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    // ── Function cache builder ──────────────────────────────────────────

    private void ExtractFunctionDefinitions(string filePath, string[] lines)
    {
        // Language-agnostic function detection patterns
        string[] patterns =
        {
            @"(?:public|private|protected|internal|static|async|virtual|override)\s+[\w<>\[\],\s\?]+\s+(\w+)\s*\(", // C#/Java
            @"def\s+(\w+)\s*\(",                           // Python/Ruby
            @"function\s+(\w+)\s*\(",                      // JS/PHP
            @"(?:pub\s+)?(?:async\s+)?fn\s+(\w+)\s*\(",    // Rust
            @"func\s+(?:\([^)]*\)\s+)?(\w+)\s*\(",         // Go
        };

        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) continue;

            foreach (var pattern in patterns)
            {
                var m = TryMatch(line, pattern);
                if (m == null) continue;

                var funcName = m.Groups[1].Value;
                var key = funcName.ToLowerInvariant();

                var def = new FunctionDefinition
                {
                    Name = funcName,
                    FilePath = filePath,
                    StartLine = i,
                    DefinitionLine = i + 1,
                    EndLine = FindBlockEnd(lines, i)
                };

                _functionCache.AddOrUpdate(key,
                    _ => new List<FunctionDefinition> { def },
                    (_, list) => { lock (list) { if (list.Count < 10) list.Add(def); } return list; });
                break;
            }
        }
    }

    private static int FindBlockEnd(string[] lines, int startIndex)
    {
        int braceCount = 0;
        bool foundOpen = false;

        for (int i = startIndex; i < lines.Length; i++)
        {
            foreach (var ch in lines[i])
            {
                if (ch == '{') { braceCount++; foundOpen = true; }
                else if (ch == '}') braceCount--;
            }
            if (foundOpen && braceCount <= 0) return i + 1;
        }
        return Math.Min(startIndex + 30, lines.Length);
    }
}
