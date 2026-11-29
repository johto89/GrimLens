using System.Text.RegularExpressions;
using OpenCodeReview.Graph.Core;

namespace OpenCodeReview.Graph.CodeGraph;

/// <summary>
/// Builds a code knowledge graph from source files — extracts functions, classes,
/// call graphs, imports, and data flows as graph nodes and edges.
/// Ported from RedTeamAgents CodeGraphService + SourceScan function cache logic.
/// </summary>
public sealed class CodeGraphBuilder
{
    private readonly IGraphStore _store;
    private readonly TimeSpan _regexTimeout = TimeSpan.FromMilliseconds(200);

    // ── Language parser configs ──────────────────────────────────────────
    private static readonly Dictionary<string, LanguageParserConfig> s_configs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["csharp"] = new()
        {
            Language = "csharp",
            Extensions = new[] { ".cs" },
            ClassPattern = @"(?:public|private|protected|internal|static|sealed|abstract|partial)\s+(?:class|struct|record|interface|enum)\s+(\w+)",
            FunctionPattern = @"(?:public|private|protected|internal|static|async|virtual|override|abstract)\s+[\w<>\[\],\s\?]+\s+(\w+)\s*\(",
            ImportPattern = @"using\s+([\w.]+)\s*;",
            CallPattern = @"(?:await\s+)?(\w+)\s*\("
        },
        ["java"] = new()
        {
            Language = "java",
            Extensions = new[] { ".java" },
            ClassPattern = @"(?:public|private|protected|static|final|abstract)\s+(?:class|interface|enum)\s+(\w+)",
            FunctionPattern = @"(?:public|private|protected|static|final|synchronized|abstract)\s+[\w<>\[\],\s\?]+\s+(\w+)\s*\(",
            ImportPattern = @"import\s+([\w.*]+)\s*;",
            CallPattern = @"(?:\w+\.)?(\w+)\s*\("
        },
        ["python"] = new()
        {
            Language = "python",
            Extensions = new[] { ".py" },
            ClassPattern = @"class\s+(\w+)\s*[\(:]",
            FunctionPattern = @"def\s+(\w+)\s*\(",
            ImportPattern = @"(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))",
            CallPattern = @"(\w+)\s*\("
        },
        ["javascript"] = new()
        {
            Language = "javascript",
            Extensions = new[] { ".js", ".jsx", ".ts", ".tsx", ".mjs" },
            ClassPattern = @"class\s+(\w+)",
            FunctionPattern = @"(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[\w]+)\s*=>|(\w+)\s*\([^)]*\)\s*\{)",
            ImportPattern = @"(?:import\s+.*from\s+['""]([^'""]+)|require\s*\(\s*['""]([^'""]+))",
            CallPattern = @"(\w+)\s*\("
        },
        ["go"] = new()
        {
            Language = "go",
            Extensions = new[] { ".go" },
            ClassPattern = @"type\s+(\w+)\s+struct",
            FunctionPattern = @"func\s+(?:\([^)]*\)\s+)?(\w+)\s*\(",
            ImportPattern = @"""([\w./]+)""",
            CallPattern = @"(\w+)\s*\("
        },
        ["php"] = new()
        {
            Language = "php",
            Extensions = new[] { ".php" },
            ClassPattern = @"class\s+(\w+)",
            FunctionPattern = @"function\s+(\w+)\s*\(",
            ImportPattern = @"(?:use|include|require)(?:_once)?\s+['""]?([^'"";\s]+)",
            CallPattern = @"(\w+)\s*\("
        },
        ["ruby"] = new()
        {
            Language = "ruby",
            Extensions = new[] { ".rb" },
            ClassPattern = @"class\s+(\w+)",
            FunctionPattern = @"def\s+(\w+)",
            ImportPattern = @"require\s+['""]([^'""]+)",
            CallPattern = @"(\w+)\s*[\(]"
        },
        ["rust"] = new()
        {
            Language = "rust",
            Extensions = new[] { ".rs" },
            ClassPattern = @"(?:pub\s+)?(?:struct|enum|trait)\s+(\w+)",
            FunctionPattern = @"(?:pub\s+)?(?:async\s+)?fn\s+(\w+)",
            ImportPattern = @"use\s+([\w:]+)",
            CallPattern = @"(\w+)\s*\("
        },
        ["solidity"] = new()
        {
            Language = "solidity",
            Extensions = new[] { ".sol" },
            ClassPattern = @"(?:contract|library|interface)\s+(\w+)",
            FunctionPattern = @"function\s+(\w+)\s*\(",
            ImportPattern = @"import\s+['""]([^'""]+)",
            CallPattern = @"(\w+)\s*\("
        },
        ["swift"] = new()
        {
            Language = "swift",
            Extensions = new[] { ".swift" },
            ClassPattern = @"(?:class|struct|protocol|enum)\s+(\w+)",
            FunctionPattern = @"func\s+(\w+)",
            ImportPattern = @"import\s+(\w+)",
            CallPattern = @"(\w+)\s*\("
        },
        ["kotlin"] = new()
        {
            Language = "kotlin",
            Extensions = new[] { ".kt", ".kts" },
            ClassPattern = @"(?:class|object|interface|enum)\s+(\w+)",
            FunctionPattern = @"fun\s+(\w+)",
            ImportPattern = @"import\s+([\w.]+)",
            CallPattern = @"(\w+)\s*\("
        }
    };

    // Extension → language lookup
    private static readonly Dictionary<string, string> s_extToLang;

    static CodeGraphBuilder()
    {
        s_extToLang = new(StringComparer.OrdinalIgnoreCase);
        foreach (var (lang, cfg) in s_configs)
        {
            foreach (var ext in cfg.Extensions)
                s_extToLang.TryAdd(ext, lang);
        }
    }

    public CodeGraphBuilder(IGraphStore store)
    {
        _store = store;
    }

    // ── Public API ──────────────────────────────────────────────────────

    /// <summary>Build graph from a directory of source files.</summary>
    public async Task<GraphBuildStats> BuildFromDirectoryAsync(
        string rootPath,
        CancellationToken ct = default)
    {
        var stats = new GraphBuildStats();
        var sw = System.Diagnostics.Stopwatch.StartNew();

        var files = EnumerateSourceFiles(rootPath).ToList();
        stats.FilesProcessed = files.Count;

        // Phase 1: Extract symbols from all files in parallel
        var allSymbols = new System.Collections.Concurrent.ConcurrentBag<CodeSymbol>();
        await Parallel.ForEachAsync(files, new ParallelOptions
        {
            MaxDegreeOfParallelism = Environment.ProcessorCount,
            CancellationToken = ct
        }, async (file, token) =>
        {
            var symbols = await ExtractSymbolsAsync(file, token);
            foreach (var s in symbols) allSymbols.Add(s);
        });

        stats.SymbolsExtracted = allSymbols.Count;

        // Phase 2: Build nodes
        foreach (var sym in allSymbols)
        {
            var nodeId = MakeNodeId(sym);
            _store.AddNode(new GraphNode
            {
                Id = nodeId,
                Label = sym.Kind,
                Name = sym.Name,
                FilePath = sym.FilePath,
                StartLine = sym.StartLine,
                EndLine = sym.EndLine,
                Language = sym.Language,
                Properties = new Dictionary<string, string>
                {
                    ["access"] = sym.AccessModifier,
                    ["return_type"] = sym.ReturnType ?? "",
                    ["params"] = string.Join(",", sym.Parameters)
                }
            });
            stats.NodesCreated++;

            // Track language
            if (!stats.LanguageBreakdown.ContainsKey(sym.Language))
                stats.LanguageBreakdown[sym.Language] = 0;
            stats.LanguageBreakdown[sym.Language]++;

            if (!stats.NodeLabelCounts.ContainsKey(sym.Kind))
                stats.NodeLabelCounts[sym.Kind] = 0;
            stats.NodeLabelCounts[sym.Kind]++;
        }

        // Phase 3: Build edges (calls, contains, imports)
        var symbolList = allSymbols.ToList();
        var nameIndex = symbolList
            .GroupBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        foreach (var sym in symbolList)
        {
            var srcId = MakeNodeId(sym);

            // Contains edges (parent → child)
            if (sym.ParentName != null && nameIndex.TryGetValue(sym.ParentName, out var parents))
            {
                var parent = parents.FirstOrDefault(p =>
                    p.FilePath == sym.FilePath &&
                    (p.Kind == NodeLabels.Class || p.Kind == NodeLabels.Namespace));
                if (parent != null)
                {
                    AddEdge(MakeNodeId(parent), srcId, EdgeRelations.Contains);
                    stats.EdgesCreated++;
                }
            }

            // Call edges
            foreach (var calledName in sym.CalledFunctions)
            {
                if (nameIndex.TryGetValue(calledName, out var targets))
                {
                    // Pick the best match: same file first, then same language
                    var target = targets.FirstOrDefault(t => t.FilePath == sym.FilePath)
                                ?? targets.FirstOrDefault(t => t.Language == sym.Language)
                                ?? targets.FirstOrDefault();
                    if (target != null && MakeNodeId(target) != srcId)
                    {
                        AddEdge(srcId, MakeNodeId(target), EdgeRelations.Calls);
                        stats.EdgesCreated++;
                    }
                }
            }

            // Type reference edges
            foreach (var refType in sym.ReferencedTypes)
            {
                if (nameIndex.TryGetValue(refType, out var refTargets))
                {
                    var target = refTargets.FirstOrDefault();
                    if (target != null)
                    {
                        AddEdge(srcId, MakeNodeId(target), EdgeRelations.References);
                        stats.EdgesCreated++;
                    }
                }
            }
        }

        sw.Stop();
        stats.Duration = sw.Elapsed;
        return stats;
    }

    /// <summary>Query graph context for a specific file — returns neighbors, callers, callees.</summary>
    public GraphQueryResult GetFileContext(string filePath, int maxDepth = 2)
    {
        var result = new GraphQueryResult();
        var visited = new HashSet<string>();
        var fileNodes = _store.GetNodesByFile(filePath).ToList();

        foreach (var node in fileNodes)
        {
            CollectContext(node.Id, maxDepth, visited, result);
        }

        result.Summary = $"{result.Nodes.Count} nodes, {result.Edges.Count} edges from {filePath}";
        return result;
    }

    /// <summary>Get compact LLM-friendly summary of a file's graph context.</summary>
    public string GetFileContextForLlm(string filePath, int maxTokenBudget = 2000)
    {
        var ctx = GetFileContext(filePath);
        if (ctx.Nodes.Count == 0)
            return $"No graph data for {filePath}";

        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"## Code Graph: {Path.GetFileName(filePath)}");

        // Group by label
        var byLabel = ctx.Nodes.GroupBy(n => n.Label);
        foreach (var group in byLabel)
        {
            sb.AppendLine($"### {group.Key}s:");
            foreach (var node in group.Take(20))
            {
                sb.AppendLine($"- {node.Name} (L{node.StartLine}-{node.EndLine})");
            }
        }

        // Call graph summary
        var callEdges = ctx.Edges.Where(e => e.Relation == EdgeRelations.Calls).ToList();
        if (callEdges.Count > 0)
        {
            sb.AppendLine("### Calls:");
            foreach (var edge in callEdges.Take(30))
            {
                var src = _store.GetNode(edge.SourceId);
                var tgt = _store.GetNode(edge.TargetId);
                if (src != null && tgt != null)
                    sb.AppendLine($"- {src.Name} → {tgt.Name}");
            }
        }

        var text = sb.ToString();
        // Rough token estimate: 4 chars ≈ 1 token
        if (text.Length / 4 > maxTokenBudget)
            text = text[..(maxTokenBudget * 4)] + "\n... (truncated)";

        return text;
    }

    // ── Symbol extraction ───────────────────────────────────────────────

    private Task<List<CodeSymbol>> ExtractSymbolsAsync(string filePath, CancellationToken ct)
    {
        var ext = Path.GetExtension(filePath);
        if (!s_extToLang.TryGetValue(ext, out var lang) || !s_configs.TryGetValue(lang, out var cfg))
            return Task.FromResult(new List<CodeSymbol>());

        var symbols = new List<CodeSymbol>();

        try
        {
            var lines = File.ReadAllLines(filePath);
            if (lines.Length > 10_000) // skip huge files
                return Task.FromResult(symbols);

            string? currentClass = null;
            int classStartLine = 0;

            for (int i = 0; i < lines.Length && !ct.IsCancellationRequested; i++)
            {
                var line = lines[i];
                if (string.IsNullOrWhiteSpace(line)) continue;

                // Class/struct detection
                if (!string.IsNullOrEmpty(cfg.ClassPattern))
                {
                    try
                    {
                        var classMatch = Regex.Match(line, cfg.ClassPattern, RegexOptions.None, _regexTimeout);
                        if (classMatch.Success)
                        {
                            var className = classMatch.Groups[1].Value;
                            currentClass = className;
                            classStartLine = i + 1;

                            symbols.Add(new CodeSymbol
                            {
                                Name = className,
                                Kind = line.Contains("interface") ? NodeLabels.Interface
                                     : line.Contains("enum") ? NodeLabels.Enum
                                     : NodeLabels.Class,
                                FilePath = filePath,
                                StartLine = i + 1,
                                EndLine = FindBlockEnd(lines, i),
                                Language = lang,
                                AccessModifier = ExtractAccess(line)
                            });
                        }
                    }
                    catch (RegexMatchTimeoutException) { }
                }

                // Function/method detection
                if (!string.IsNullOrEmpty(cfg.FunctionPattern))
                {
                    try
                    {
                        var funcMatch = Regex.Match(line, cfg.FunctionPattern, RegexOptions.None, _regexTimeout);
                        if (funcMatch.Success)
                        {
                            // Pick first non-empty capture group
                            var funcName = funcMatch.Groups.Cast<System.Text.RegularExpressions.Group>()
                                .Skip(1).FirstOrDefault(g => g.Success)?.Value;
                            if (!string.IsNullOrEmpty(funcName) && !IsKeyword(funcName, lang))
                            {
                                var endLine = FindBlockEnd(lines, i);
                                var calledFunctions = ExtractCalls(lines, i, endLine, cfg.CallPattern, funcName);

                                symbols.Add(new CodeSymbol
                                {
                                    Name = funcName,
                                    Kind = currentClass != null ? NodeLabels.Method : NodeLabels.Function,
                                    FilePath = filePath,
                                    StartLine = i + 1,
                                    EndLine = endLine,
                                    ParentName = currentClass,
                                    Language = lang,
                                    CalledFunctions = calledFunctions,
                                    AccessModifier = ExtractAccess(line)
                                });
                            }
                        }
                    }
                    catch (RegexMatchTimeoutException) { }
                }

                // Import detection
                if (!string.IsNullOrEmpty(cfg.ImportPattern))
                {
                    try
                    {
                        var importMatch = Regex.Match(line, cfg.ImportPattern, RegexOptions.None, _regexTimeout);
                        if (importMatch.Success)
                        {
                            var importName = importMatch.Groups.Cast<System.Text.RegularExpressions.Group>()
                                .Skip(1).FirstOrDefault(g => g.Success)?.Value;
                            if (!string.IsNullOrEmpty(importName))
                            {
                                symbols.Add(new CodeSymbol
                                {
                                    Name = importName,
                                    Kind = NodeLabels.Import,
                                    FilePath = filePath,
                                    StartLine = i + 1,
                                    EndLine = i + 1,
                                    Language = lang
                                });
                            }
                        }
                    }
                    catch (RegexMatchTimeoutException) { }
                }
            }
        }
        catch (IOException) { }

        return Task.FromResult(symbols);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private List<string> ExtractCalls(string[] lines, int start, int end, string callPattern, string selfName)
    {
        var calls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(callPattern)) return calls.ToList();

        for (int i = start; i < Math.Min(end, lines.Length); i++)
        {
            try
            {
                var matches = Regex.Matches(lines[i], callPattern, RegexOptions.None, _regexTimeout);
                foreach (Match m in matches)
                {
                    var name = m.Groups[1].Value;
                    if (!string.IsNullOrEmpty(name) && name != selfName && !IsKeyword(name, ""))
                        calls.Add(name);
                }
            }
            catch (RegexMatchTimeoutException) { }
        }

        return calls.ToList();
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

        // For Python/Ruby (indentation-based), estimate ~20 lines
        return Math.Min(startIndex + 20, lines.Length);
    }

    private static string ExtractAccess(string line)
    {
        if (line.Contains("public")) return "public";
        if (line.Contains("private")) return "private";
        if (line.Contains("protected")) return "protected";
        if (line.Contains("internal")) return "internal";
        return "";
    }

    private static readonly HashSet<string> s_keywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "if", "else", "for", "while", "switch", "case", "return", "new", "try", "catch",
        "throw", "typeof", "sizeof", "await", "async", "yield", "var", "let", "const",
        "this", "self", "super", "base", "null", "true", "false", "void", "string",
        "int", "float", "double", "bool", "class", "struct", "enum", "interface",
        "print", "println", "printf", "console", "log", "assert", "require"
    };

    private static bool IsKeyword(string name, string _) => s_keywords.Contains(name);

    private static string MakeNodeId(CodeSymbol sym) =>
        $"{sym.Kind}:{sym.FilePath}:{sym.Name}:{sym.StartLine}";

    private void AddEdge(string sourceId, string targetId, string relation)
    {
        _store.AddEdge(new GraphEdge
        {
            SourceId = sourceId,
            TargetId = targetId,
            Relation = relation
        });
    }

    private void CollectContext(string nodeId, int depth, HashSet<string> visited, GraphQueryResult result)
    {
        if (depth <= 0 || !visited.Add(nodeId)) return;

        var node = _store.GetNode(nodeId);
        if (node == null) return;
        result.Nodes.Add(node);

        foreach (var edge in _store.GetOutgoingEdges(nodeId))
        {
            result.Edges.Add(edge);
            CollectContext(edge.TargetId, depth - 1, visited, result);
        }
        foreach (var edge in _store.GetIncomingEdges(nodeId))
        {
            result.Edges.Add(edge);
            CollectContext(edge.SourceId, depth - 1, visited, result);
        }
    }

    private IEnumerable<string> EnumerateSourceFiles(string rootPath)
    {
        var supportedExts = s_extToLang.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return Directory.EnumerateFiles(rootPath, "*", new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            MaxRecursionDepth = 15
        })
        .Where(f =>
        {
            var ext = Path.GetExtension(f);
            if (!supportedExts.Contains(ext)) return false;
            // Skip common non-source directories
            var rel = Path.GetRelativePath(rootPath, f);
            return !rel.Contains("node_modules") && !rel.Contains(".git") &&
                   !rel.Contains("bin/") && !rel.Contains("obj/") &&
                   !rel.Contains("vendor/") && !rel.Contains("dist/") &&
                   !rel.Contains("__pycache__");
        });
    }
}
