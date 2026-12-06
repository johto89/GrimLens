using System.Text;
using System.Text.RegularExpressions;

namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Language-agnostic memory-flow tracing for managed/high-level code.
///
/// The same flow standard as the native engine is used: Source -> Transform
/// (arithmetic/cast/copy) -> Sink -> Guard. Language profiles supply the
/// source APIs, sinks, capacity syntax and guard syntax for C#, Java and Python.
/// Managed runtimes normally bounds-check arrays; findings are therefore marked
/// as managed candidates unless the sink reaches unmanaged/interop memory
/// (Unsafe, Marshal, NativeMemory, stackalloc, ctypes, P/Invoke).
/// </summary>
public sealed class HighLevelMemoryFlowService
{
    private Dictionary<string, NativeAnalysisResult>? _projectCache;

    private static readonly Regex CastRegex = new(
        @"^\(\s*(?<type>byte|sbyte|short|ushort|int|uint|long|ulong|char|float|double|nint|nuint|IntPtr|UIntPtr)\s*\)\s*(?<rest>.+)$",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex CallRegex = new(
        @"(?<![\w.])(?<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex IdentifierRegex = new(
        @"\b[A-Za-z_]\w*\b",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex ArrayCapacityRegex = new(
        @"(?<var>[A-Za-z_]\w*)\s*=\s*new\s+[A-Za-z_][\w<>,.\[\]?]*\s*\[\s*(?<size>\d+)\s*\]",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex StackAllocRegex = new(
        @"(?<var>[A-Za-z_]\w*)\s*=\s*stackalloc\s+[A-Za-z_]\w*\s*\[\s*(?<size>\d+)\s*\]",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex PythonCapacityRegex = new(
        @"(?<var>[A-Za-z_]\w*)\s*=\s*(?:ctypes\.)?(?:bytearray|create_string_buffer)\s*\(\s*(?<size>\d+)\s*\)",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex KotlinCapacityRegex = new(
        @"(?<var>[A-Za-z_]\w*)\s*=\s*(?:ByteArray|UByteArray|IntArray|UIntArray|CharArray|ShortArray|LongArray|FloatArray|DoubleArray)\s*\(\s*(?<size>\d+)\s*\)",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly Regex IndexRegex = new(
        @"\b(?<base>[A-Za-z_]\w*)\s*\[\s*(?<index>[^\[\]]+?)\s*\]",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(150));

    private static readonly HashSet<string> TypeWords = new(StringComparer.Ordinal)
    {
        "byte", "sbyte", "short", "ushort", "int", "uint", "long", "ulong", "char",
        "float", "double", "bool", "string", "String", "var", "const", "static",
        "public", "private", "protected", "internal", "return", "if", "else", "for",
        "while", "switch", "new", "checked", "unchecked", "sizeof", "typeof",
        "true", "false", "null", "None", "True", "False", "in", "is", "as", "out",
        "ref", "params", "this", "base", "void", "byte[]", "len"
    };

    private static readonly HashSet<string> LengthNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "len", "length", "size", "count", "n", "sz", "num", "offset", "off",
        "index", "idx", "capacity", "cap", "total", "bytes", "remaining"
    };

    public NativeAnalysisResult AnalyzeFile(string filePath, string language)
    {
        if (_projectCache is not null && _projectCache.TryGetValue(filePath, out var cached))
            return cached;

        var parsed = ParseFile(filePath, language);
        var result = new NativeAnalysisResult
        {
            FilePath = filePath,
            FunctionsAnalyzed = parsed.Methods.Count
        };

        var callSites = new List<HCallSite>();
        foreach (var method in parsed.Methods)
            AnalyzeMethod(method, parsed.Lines, language, result, callSites);

        ExpandMethodFlows(result, parsed.Methods, callSites);
        return result;
    }

    /// <summary>
    /// Build a project-wide method/call-site index for high-level files and
    /// pre-analyze every file. This makes interprocedural expansion work across
    /// files, not only within one file.
    /// </summary>
    public void BuildProjectCache(IEnumerable<string> filePaths, CancellationToken ct = default)
    {
        _projectCache = null;

        var parsedFiles = new List<ParsedHighLevelFile>();
        foreach (var path in filePaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            if (!IsHighLevelFile(path)) continue;

            try
            {
                var language = DetectLanguage(path);
                var parsed = ParseFile(path, language);
                if (parsed.Lines.Length > 0)
                    parsedFiles.Add(parsed);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[high-level-cache] {Path.GetFileName(path)}: {ex.Message}");
            }
        }

        var allMethods = parsedFiles.SelectMany(p => p.Methods).ToList();
        var allCallSites = new List<HCallSite>();
        var results = new Dictionary<string, NativeAnalysisResult>(StringComparer.OrdinalIgnoreCase);

        foreach (var parsed in parsedFiles)
        {
            ct.ThrowIfCancellationRequested();
            var result = new NativeAnalysisResult
            {
                FilePath = parsed.Path,
                FunctionsAnalyzed = parsed.Methods.Count
            };

            foreach (var method in parsed.Methods)
                AnalyzeMethod(method, parsed.Lines, parsed.Language, result, allCallSites);

            results[parsed.Path] = result;
        }

        foreach (var result in results.Values)
        {
            ct.ThrowIfCancellationRequested();
            ExpandMethodFlows(result, allMethods, allCallSites);
        }

        _projectCache = results;
    }

    private ParsedHighLevelFile ParseFile(string filePath, string language)
    {
        var result = new ParsedHighLevelFile { Path = filePath, Language = language };
        string[] raw;
        try
        {
            raw = File.ReadAllLines(filePath);
        }
        catch (IOException)
        {
            return result;
        }
        catch (UnauthorizedAccessException)
        {
            return result;
        }

        if (raw.Length == 0) return result;
        if (raw.Length > 20_000) raw = raw[..20_000];

        result.Lines = SanitizeLines(raw);
        result.Methods = ParseMethods(result.Lines, language);
        if (result.Methods.Count == 0)
            result.Methods.Add(new MethodDef { Name = "<top>", Start = 0, End = result.Lines.Length - 1 });

        foreach (var method in result.Methods)
        {
            method.FilePath = filePath;
            method.Language = language;
        }

        return result;
    }

    private static bool IsHighLevelFile(string path) =>
        Path.GetExtension(path).ToLowerInvariant() is ".cs" or ".java" or ".kt" or ".py";

    private static string DetectLanguage(string path) =>
        Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".cs" => "csharp",
            ".java" => "java",
            ".kt" => "kotlin",
            ".py" => "python",
            _ => "unknown"
        };

    // ── Interprocedural expansion ───────────────────────────────────────

    private void ExpandMethodFlows(
        NativeAnalysisResult result, List<MethodDef> methods, List<HCallSite> callSites)
    {
        if (result.Flows.Count == 0 || methods.Count == 0) return;

        var byName = methods
            .GroupBy(m => m.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

        var expanded = new List<NativeFlowPath>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var flow in result.Flows)
        {
            foreach (var candidate in ExpandHFlow(
                         flow, byName, callSites,
                         new HashSet<string>(StringComparer.Ordinal), 0))
            {
                var signature = HFlowSignature(candidate);
                if (seen.Add(signature))
                    expanded.Add(candidate);
            }
        }

        result.Flows = expanded;
    }

    private List<NativeFlowPath> ExpandHFlow(
        NativeFlowPath flow,
        Dictionary<string, List<MethodDef>> byName,
        List<HCallSite> callSites,
        HashSet<string> visited,
        int depth)
    {
        if (depth >= 3 || flow.Source.Kind != NativeSourceKind.Parameter)
            return new List<NativeFlowPath> { flow };

        var function = flow.Source.Function;
        if (string.IsNullOrEmpty(function) || !visited.Add(function))
            return new List<NativeFlowPath> { flow };

        if (!byName.TryGetValue(function, out var definitions) || definitions.Count == 0)
            return new List<NativeFlowPath> { flow };

        var method = definitions.FirstOrDefault(d =>
            d.Params.Any(p => p.Name == flow.Source.Variable));
        if (method == null) return new List<NativeFlowPath> { flow };

        int index = method.Params.FindIndex(p => p.Name == flow.Source.Variable);
        if (index < 0) return new List<NativeFlowPath> { flow };

        var sites = callSites
            .Where(s => CalleeMatchesMethod(s.Callee, method.Name) &&
                        s.Args.Count == method.Params.Count)
            .ToList();
        if (sites.Count == 0) return new List<NativeFlowPath> { flow };

        var expanded = new List<NativeFlowPath>();

        foreach (var site in sites)
        {
            if (site.Args.Count <= index) continue;
            var arg = site.Args[index];
            if (!arg.Tainted || arg.Sources.Count == 0) continue;

            foreach (var source in arg.Sources)
            {
                var clone = CloneHFlow(flow);
                clone.Source = source;
                clone.Caller = site.Caller.Name;
                clone.CallerLine = site.Line;

                var chain = new List<string> { site.Caller.Name };
                chain.AddRange(flow.CallChain.Count > 0
                    ? flow.CallChain
                    : new List<string> { flow.Function });
                clone.CallChain = chain;

                clone.Steps = arg.Trace
                    .Concat(flow.Steps)
                    .Take(20)
                    .ToList();
                clone.Reachable = true;
                clone.Confidence = Math.Clamp(flow.Confidence + 0.02f, 0.3f, 0.95f);

                // Propagate the caller's destination capacity into the callee flow.
                int dstIndex = method.Params.FindIndex(p => p.Name == flow.Destination);
                if (dstIndex >= 0 && site.Args.Count > dstIndex)
                {
                    var dstArg = site.Args[dstIndex];
                    if (dstArg.Capacity is long callerCap)
                    {
                        clone.DestinationCapacity = callerCap;
                        if (dstArg.CapacityName.Length > 0)
                            clone.Destination = dstArg.CapacityName;
                    }
                }

                clone.Exploit = PocSynthesizer.Build(clone);

                var sub = ExpandHFlow(clone, byName, callSites,
                    new HashSet<string>(visited, StringComparer.Ordinal), depth + 1);
                expanded.AddRange(sub);
            }
        }

        if (expanded.Count == 0)
            return new List<NativeFlowPath> { flow };

        return expanded
            .GroupBy(HFlowSignature)
            .Select(g => g.OrderByDescending(x => x.Confidence).First())
            .ToList();
    }

    private static bool CalleeMatchesMethod(string callee, string method)
    {
        if (callee.Equals(method, StringComparison.Ordinal))
            return true;

        if (!callee.Contains('.'))
            return false;

        // Do not treat known framework sink/API calls as user methods.
        if (Regex.IsMatch(callee,
                @"^(?:Array|System|Marshal|Unsafe|NativeMemory|Buffer|ByteBuffer|ctypes|os|socket|Math|String|string|Console|File|Files|Path|Encoding|Base64|Json|JsonSerializer|JsonDocument|Scanner|GCHandle|MemoryMarshal|Span)\.",
                RegexOptions.IgnoreCase))
            return false;

        return LastName(callee).Equals(method, StringComparison.Ordinal);
    }

    private static NativeFlowPath CloneHFlow(NativeFlowPath f) => new()
    {
        FilePath = f.FilePath,
        Function = f.Function,
        Language = f.Language,
        SinkLine = f.SinkLine,
        SinkCall = f.SinkCall,
        SinkKind = f.SinkKind,
        SinkRole = f.SinkRole,
        SizeExpression = f.SizeExpression,
        Destination = f.Destination,
        DestinationCapacity = f.DestinationCapacity,
        OverflowBytes = f.OverflowBytes,
        Source = f.Source,
        Steps = f.Steps.ToList(),
        Guards = f.Guards.ToList(),
        Guarded = f.Guarded,
        AssertOnly = f.AssertOnly,
        Reachable = f.Reachable,
        IntegerWrapRisk = f.IntegerWrapRisk,
        Caller = f.Caller,
        CallerLine = f.CallerLine,
        CallChain = f.CallChain.ToList(),
        FieldOrigin = f.FieldOrigin,
        Confidence = f.Confidence,
        Severity = f.Severity,
        Exploit = f.Exploit
    };

    private static string HFlowSignature(NativeFlowPath f) =>
        $"{f.FilePath}|{f.SinkLine}|{f.SinkCall}|{f.SinkKind}|{f.SinkRole}|" +
        $"{f.Source.Key}|{f.CallerLine}|{string.Join(">", f.CallChain)}";

    // ── Parsing helpers ─────────────────────────────────────────────────

    private static string[] SanitizeLines(string[] raw)
    {
        var result = new string[raw.Length];
        bool block = false;

        for (int li = 0; li < raw.Length; li++)
        {
            var line = raw[li];
            var sb = new StringBuilder(line.Length);
            bool inString = false, inChar = false, escape = false;

            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                char next = i + 1 < line.Length ? line[i + 1] : '\0';

                if (block)
                {
                    if (c == '*' && next == '/') { block = false; i++; }
                    continue;
                }
                if (inString)
                {
                    if (escape) { escape = false; sb.Append(' '); }
                    else if (c == '\\') { escape = true; sb.Append(' '); }
                    else if (c == '"') { inString = false; sb.Append('"'); }
                    else sb.Append(' ');
                    continue;
                }
                if (inChar)
                {
                    if (escape) { escape = false; sb.Append(' '); }
                    else if (c == '\\') { escape = true; sb.Append(' '); }
                    else if (c == '\'') { inChar = false; sb.Append('\''); }
                    else sb.Append(' ');
                    continue;
                }

                if (c == '/' && next == '/') break;
                if (c == '/' && next == '*') { block = true; i++; continue; }
                if (c == '"') { inString = true; sb.Append('"'); continue; }
                if (c == '\'') { inChar = true; sb.Append('\''); continue; }

                sb.Append(c);
            }

            result[li] = sb.ToString();
        }

        return result;
    }

    private static List<MethodDef> ParseMethods(string[] lines, string language)
    {
        return language.Equals("python", StringComparison.OrdinalIgnoreCase)
            ? ParsePythonMethods(lines)
            : ParseBraceMethods(lines, language);
    }

    private static List<MethodDef> ParseBraceMethods(string[] lines, string language)
    {
        var result = new List<MethodDef>();
        var headerRegex = language.Equals("kotlin", StringComparison.OrdinalIgnoreCase)
            ? new Regex(
                @"(?:public|private|protected|internal|open|override|suspend|inline|operator|\s)*fun\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*(?::\s*[^{]+)?\{",
                RegexOptions.None, TimeSpan.FromMilliseconds(100))
            : new Regex(
                @"(?:public|private|protected|internal|static|final|synchronized|abstract|async|override|virtual|sealed|native|extern|\s)+[\w<>\[\],.?]+\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*(?:throws\s+[\w, ]+)?\{",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));

        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0) continue;

            var m = headerRegex.Match(line);
            if (!m.Success) continue;

            var name = m.Groups["name"].Value;
            if (TypeWords.Contains(name)) continue;

            int end = FindBraceEnd(lines, i);
            if (end < i) continue;

            result.Add(new MethodDef
            {
                Name = name,
                Start = i,
                End = end,
                Language = language,
                Params = ParseParams(m.Groups["params"].Value, language)
            });

            i = end;
        }

        return result;
    }

    private static List<MethodDef> ParsePythonMethods(string[] lines)
    {
        var result = new List<MethodDef>();
        var defRegex = new Regex(@"^\s*def\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*:",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));

        for (int i = 0; i < lines.Length; i++)
        {
            var m = defRegex.Match(lines[i]);
            if (!m.Success) continue;

            int indent = IndentOf(lines[i]);
            int end = i;
            for (int j = i + 1; j < lines.Length; j++)
            {
                var t = lines[j].Trim();
                if (t.Length == 0) continue;
                if (IndentOf(lines[j]) <= indent) break;
                end = j;
            }

            result.Add(new MethodDef
            {
                Name = m.Groups["name"].Value,
                Start = i,
                End = end,
                IsPython = true,
                Params = ParseParams(m.Groups["params"].Value, "python")
            });

            i = end;
        }

        return result;
    }

    private static List<HParam> ParseParams(string text, string language)
    {
        var result = new List<HParam>();
        if (string.IsNullOrWhiteSpace(text)) return result;

        foreach (var raw in SplitTopLevel(text, ','))
        {
            var p = raw.Trim();
            if (p.Length == 0 || p == "self" || p == "this") continue;

            p = p.Split('=')[0].Trim();
            p = p.Replace("...", "").Trim();

            string name;
            string type;

            if ((language.Equals("python", StringComparison.OrdinalIgnoreCase) ||
                 language.Equals("kotlin", StringComparison.OrdinalIgnoreCase)) &&
                p.Contains(':'))
            {
                var colon = p.IndexOf(':');
                var left = p[..colon].Trim();
                type = p[(colon + 1)..].Trim();

                var leftMatch = Regex.Match(left, @"(?<name>[A-Za-z_]\w*)\s*$",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (!leftMatch.Success) continue;
                name = leftMatch.Groups["name"].Value;
            }
            else
            {
                var m = Regex.Match(p, @"(?<name>[A-Za-z_]\w*)\s*$",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (!m.Success) continue;

                name = m.Groups["name"].Value;
                type = p[..m.Index].Trim();
            }

            result.Add(new HParam
            {
                Name = name,
                Type = type,
                IsSource = IsExternalParam(type, name),
                IsLengthLike = IsLengthName(name)
            });
        }

        return result;
    }

    private static bool IsExternalParam(string type, string name)
    {
        if (!string.IsNullOrEmpty(type))
        {
            var t = type.ToLowerInvariant();
            if (t.Contains("[]") || t.Contains("span") || t.Contains("string") ||
                t.Contains("byte") || t.Contains("char") || t.Contains("intptr") ||
                t.Contains("stream") || t.Contains("input") || t.Contains("buffer") ||
                t.Contains("memory") || t.Contains("array") || t.Contains("list"))
                return true;
        }

        return IsLengthName(name);
    }

    private static bool IsLengthName(string name) => LengthNames.Contains(name) ||
        name.Contains("len", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("size", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("count", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("offset", StringComparison.OrdinalIgnoreCase);

    private static int FindBraceEnd(string[] lines, int start)
    {
        int depth = 0;
        bool opened = false;
        for (int i = start; i < lines.Length; i++)
        {
            foreach (char c in lines[i])
            {
                if (c == '{') { depth++; opened = true; }
                else if (c == '}') depth--;
            }
            if (opened && depth <= 0) return i;
        }
        return Math.Min(start + 500, lines.Length - 1);
    }

    private static int IndentOf(string line)
    {
        int i = 0;
        while (i < line.Length && (line[i] == ' ' || line[i] == '\t')) i++;
        return i;
    }

    // ── Method analysis ─────────────────────────────────────────────────

    private void AnalyzeMethod(MethodDef method, string[] lines, string language,
        NativeAnalysisResult result, List<HCallSite> callSites)
    {
        var env = new Dictionary<string, HVal>(StringComparer.Ordinal);
        var sources = new Dictionary<string, NativeSourceRef>(StringComparer.Ordinal);
        var caps = CollectCapacities(lines, method, language);
        var guards = new List<HGuard>();
        var pyGuards = new List<(int Indent, HGuard Guard)>();
        var asserts = new List<HGuard>();

        foreach (var p in method.Params)
        {
            if (!p.IsSource) continue;

            var key = $"param:{method.Name}:{p.Name}";
            var src = new NativeSourceRef
            {
                Key = key,
                Kind = NativeSourceKind.Parameter,
                Variable = p.Name,
                Function = method.Name,
                FilePath = result.FilePath,
                Line = method.Start + 1,
                CodeLine = lines[method.Start].Trim(),
                External = true
            };
            sources[key] = src;

            var v = new HVal
            {
                Tainted = true,
                LengthLike = p.IsLengthLike,
                Expr = p.Name,
                Shape = p.Name
            };
            v.Roots.Add(key);
            env[p.Name] = v;
        }

        var statements = ReadStatements(lines, method, language);
        int depth = 0;

        foreach (var st in statements)
        {
            var text = st.Text.Trim();
            if (text.Length == 0) continue;

            if (language.Equals("python", StringComparison.OrdinalIgnoreCase))
            {
                pyGuards.RemoveAll(g => st.Indent <= g.Indent);
                var activePy = pyGuards.Select(g => g.Guard).Concat(guards).ToList();
                AnalyzePythonStatement(st, statements, method, env, sources, caps, guards, pyGuards, asserts, activePy,
                    language, result, callSites);
                continue;
            }

            while (text.StartsWith("}"))
            {
                depth = Math.Max(0, depth - 1);
                guards.RemoveAll(g => g.Depth > depth);
                text = text[1..].TrimStart();
            }
            if (text.Length == 0) continue;

            if (text.StartsWith("else if"))
                text = text[5..].Trim();
            else if (text.StartsWith("else"))
            {
                if (text.Contains('{')) depth++;
                continue;
            }

            if (text.StartsWith("if"))
            {
                var cond = ExtractCondition(text, "if");
                if (cond != null)
                {
                    EmitBypass(cond, text, st.Line, method, env, guards, language, result);

                    int close = FindConditionClose(text, "if");
                    var rest = close >= 0 && close + 1 < text.Length
                        ? text[(close + 1)..].Trim()
                        : "";
                    bool early = IsEarlyExit(rest);
                    var parsed = ParseGuards(cond, early, st.Line);
                    if (early)
                    {
                        guards.AddRange(parsed);
                    }
                    else if (text.Contains('{'))
                    {
                        depth++;
                        foreach (var g in parsed) { g.Depth = depth; guards.Add(g); }
                        continue;
                    }

                    if (rest.Length > 0 && !rest.StartsWith("{"))
                    {
                        var active = guards.Concat(asserts).ToList();
                        ProcessRegular(rest, st.Line, method, env, sources, caps, active, language, result, callSites);
                    }
                }

                if (text.Contains('{')) depth++;
                continue;
            }

            if (text.StartsWith("for") || text.StartsWith("while") || text.StartsWith("switch") || text.StartsWith("do"))
            {
                var keyword = text.StartsWith("for") ? "for" : text.StartsWith("while") ? "while" : null;
                if (keyword != null)
                {
                    var inner = ExtractCondition(text, keyword);
                    if (inner != null)
                    {
                        var cond = keyword == "for" ? ConditionPart(inner) : inner;
                        EmitBypass(cond, text, st.Line, method, env, guards, language, result);
                    }
                }
                if (text.Contains('{')) depth++;
                continue;
            }

            int opens = text.Count(c => c == '{');
            int closes = text.Count(c => c == '}');
            depth = Math.Max(0, depth + opens - closes);
            if (closes > 0) guards.RemoveAll(g => g.Depth > depth);

            var activeGuards = guards.Concat(asserts).ToList();
            ProcessRegular(text, st.Line, method, env, sources, caps, activeGuards, language, result, callSites);
        }
    }

    private void AnalyzePythonStatement(
        Statement st, IReadOnlyList<Statement> statements, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps,
        List<HGuard> earlyGuards, List<(int Indent, HGuard Guard)> pyGuards,
        List<HGuard> asserts, List<HGuard> active, string language,
        NativeAnalysisResult result, List<HCallSite> callSites)
    {
        var text = st.Text.Trim();
        if (text.StartsWith("#")) return;

        if (text.StartsWith("if ") && text.EndsWith(":"))
        {
            var cond = text[3..^1].Trim();
            EmitBypass(cond, text, st.Line, method, env, active, language, result);

            bool early = false;
            // Single-line early exit: if cond: return/raise
            if (text.Contains(':') && text[(text.IndexOf(':') + 1)..].Trim().Length > 0)
            {
                var body = text[(text.IndexOf(':') + 1)..].Trim();
                early = Regex.IsMatch(body, @"\b(return|raise|break|continue)\b");
            }
            else if (st.Index + 1 < statements.Count)
            {
                var next = statements[st.Index + 1];
                if (next.Indent > st.Indent &&
                    Regex.IsMatch(next.Text.Trim(), @"^(return|raise|break|continue)\b"))
                    early = true;
            }

            var parsed = ParseGuards(cond, early, st.Line);
            if (early)
                earlyGuards.AddRange(parsed);
            else
                foreach (var g in parsed)
                    pyGuards.Add((st.Indent, g));
            return;
        }

        if (text.StartsWith("elif ") || text.StartsWith("else:"))
            return;

        if (text.StartsWith("for ") || text.StartsWith("while "))
        {
            var colon = text.IndexOf(':');
            if (colon > 0)
            {
                var cond = text[..colon].Trim();
                if (text.StartsWith("while "))
                    EmitBypass(cond[6..].Trim(), text, st.Line, method, env, active, language, result);
            }
            return;
        }

        if (text.StartsWith("assert "))
        {
            var cond = text[7..].Trim();
            asserts.AddRange(ParseGuards(cond, false, st.Line).Select(g => g));
            return;
        }

        if (Regex.IsMatch(text, @"^(return|raise|break|continue|pass|import|from)\b"))
            return;

        ProcessRegular(text, st.Line, method, env, sources, caps, active, language, result, callSites);
    }

    private void ProcessRegular(
        string text, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps,
        List<HGuard> guards, string language, NativeAnalysisResult result,
        List<HCallSite> callSites)
    {
        HandleAssignment(text, line, method, env, sources, caps, language);
        HandleFixedPointer(text, env, caps);
        HandleLifecycleCalls(text, line, method, env, caps, language);
        RecordCallSites(text, line, method, env, sources, caps, language, callSites);
        InspectSinks(text, line, method, env, sources, caps, guards, language, result);
        InspectIndexes(text, line, method, env, sources, caps, guards, language, result);
    }

    private void RecordCallSites(
        string text, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps,
        string language, List<HCallSite> callSites)
    {
        foreach (var call in FindCalls(text))
        {
            var site = new HCallSite
            {
                Caller = method,
                Line = line + 1,
                Callee = call.Name
            };

            foreach (var argExpr in call.Args)
            {
                var v = Eval(argExpr, line, method, env, sources, caps, language);
                var arg = new HArg
                {
                    Expr = argExpr.Trim(),
                    Tainted = v.Tainted,
                    Trace = v.Trace.Take(20).ToList()
                };

                var capName = ExtractBaseIdentifier(argExpr);
                if (capName is not null && caps.TryGetValue(capName, out var argCap))
                {
                    arg.Capacity = argCap;
                    arg.CapacityName = capName;
                }
                else
                {
                    arg.CapacityName = capName ?? "";
                }
                foreach (var root in v.Roots)
                {
                    if (sources.TryGetValue(root, out var src))
                        arg.Sources.Add(src);
                }
                site.Args.Add(arg);
            }

            callSites.Add(site);
        }
    }

    private static void HandleLifecycleCalls(
        string text, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, long> caps, string language)
    {
        foreach (var call in FindCalls(text))
        {
            var name = call.Name;
            bool isFree =
                name.Equals("Marshal.FreeHGlobal", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Marshal.FreeCoTaskMem", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("NativeMemory.Free", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith(".freeMemory", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("freeMemory", StringComparison.OrdinalIgnoreCase);

            if (!isFree || call.Args.Count == 0) continue;

            var pointer = ExtractBaseIdentifier(call.Args[0]);
            if (pointer is null) continue;

            if (!env.TryGetValue(pointer, out var value))
                value = new HVal { Expr = pointer, Shape = pointer };

            value.Freed = true;
            env[pointer] = value;
        }
    }

    private static void HandleFixedPointer(
        string text, Dictionary<string, HVal> env, Dictionary<string, long> caps)
    {
        var m = Regex.Match(text,
            @"fixed\s*\(\s*(?:byte|sbyte|char|int|uint|long|short|ushort|void)\s*\*\s*(?<ptr>[A-Za-z_]\w*)\s*=\s*(?<arr>[A-Za-z_]\w*)",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (!m.Success) return;

        var arr = m.Groups["arr"].Value;
        var ptr = m.Groups["ptr"].Value;

        if (!env.TryGetValue(arr, out var av)) return;

        var pv = new HVal
        {
            Tainted = av.Tainted,
            LengthLike = av.LengthLike,
            Unmanaged = true,
            Expr = ptr,
            Shape = ptr,
            SymbolicCap = caps.TryGetValue(arr, out var cap) ? cap.ToString() : ""
        };
        pv.Roots.UnionWith(av.Roots);
        pv.Trace.AddRange(av.Trace);
        env[ptr] = pv;
    }

    // ── Statement reader ────────────────────────────────────────────────

    private static List<Statement> ReadStatements(string[] lines, MethodDef method, string language)
    {
        if (language.Equals("python", StringComparison.OrdinalIgnoreCase))
            return ReadPythonStatements(lines, method);
        if (language.Equals("kotlin", StringComparison.OrdinalIgnoreCase))
            return ReadKotlinStatements(lines, method);
        return ReadBraceStatements(lines, method);
    }

    private static List<Statement> ReadKotlinStatements(string[] lines, MethodDef method)
    {
        var result = new List<Statement>();
        int start = method.Name == "<top>" ? method.Start : method.Start + 1;

        for (int i = start; i <= method.End && i < lines.Length; i++)
        {
            var raw = lines[i].Trim();
            if (raw.Length == 0) continue;

            result.Add(new Statement
            {
                Line = i,
                Text = raw,
                Indent = 0,
                Index = result.Count
            });
        }

        for (int i = 0; i < result.Count; i++)
            result[i] = result[i] with { StatementCount = result.Count };

        return result;
    }

    private static List<Statement> ReadBraceStatements(string[] lines, MethodDef method)
    {
        var result = new List<Statement>();
        var sb = new StringBuilder();
        int startLine = -1;
        int paren = 0, bracket = 0;
        int start = method.Name == "<top>" ? method.Start : method.Start + 1;

        for (int i = start; i <= method.End && i < lines.Length; i++)
        {
            var raw = lines[i].Trim();
            if (raw.Length == 0) continue;
            if (startLine < 0) startLine = i;
            sb.Append(raw).Append(' ');

            foreach (char c in raw)
            {
                if (c == '(') paren++;
                else if (c == ')') paren = Math.Max(0, paren - 1);
                else if (c == '[') bracket++;
                else if (c == ']') bracket = Math.Max(0, bracket - 1);
            }

            bool boundary = paren == 0 && bracket == 0 &&
                            (raw.EndsWith(';') || raw.EndsWith('{') || raw.EndsWith('}') || raw.StartsWith('}'));

            if (boundary)
            {
                result.Add(new Statement
                {
                    Line = startLine,
                    Text = sb.ToString().Trim(),
                    Index = result.Count,
                    StatementCount = 0,
                    Indent = 0
                });
                sb.Clear();
                startLine = -1;
                paren = 0;
                bracket = 0;
            }
        }

        if (sb.Length > 0)
            result.Add(new Statement { Line = startLine, Text = sb.ToString().Trim(), Index = result.Count });

        for (int i = 0; i < result.Count; i++)
            result[i] = result[i] with { StatementCount = result.Count };

        return result;
    }

    private static List<Statement> ReadPythonStatements(string[] lines, MethodDef method)
    {
        var result = new List<Statement>();
        int start = method.Name == "<top>" ? method.Start : method.Start + 1;

        for (int i = start; i <= method.End && i < lines.Length; i++)
        {
            var raw = lines[i];
            if (string.IsNullOrWhiteSpace(raw)) continue;
            result.Add(new Statement
            {
                Line = i,
                Text = raw.Trim(),
                Indent = IndentOf(raw),
                Index = result.Count
            });
        }

        for (int i = 0; i < result.Count; i++)
            result[i] = result[i] with { StatementCount = result.Count };

        return result;
    }

    // ── Guard analysis ──────────────────────────────────────────────────

    private static List<HGuard> ParseGuards(string condition, bool earlyExit, int line)
    {
        var result = new List<HGuard>();
        var cond = StripOuterParens(condition.Trim());
        if (cond.Length == 0) return result;

        var m = Regex.Match(cond,
            @"^(?<var>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\[[^\]]+\])*)\s*(?<op><=|>=|<|>|==|!=)\s*(?<bound>.+)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (!m.Success) return result;

        var op = m.Groups["op"].Value;
        if (earlyExit) op = Invert(op);
        if (op is not ("<" or "<=" or "==")) return result;

        result.Add(new HGuard
        {
            Line = line + 1,
            Variable = m.Groups["var"].Value,
            Operator = op,
            Bound = m.Groups["bound"].Value.Trim(),
            EarlyExit = earlyExit,
            BypassRisk = HasArithmetic(m.Groups["bound"].Value)
        });

        return result;
    }

    private static bool IsGuarded(HVal value, string dst, long? cap, IEnumerable<HGuard> guards)
    {
        if (value.Clamped) return true;

        foreach (var g in guards)
        {
            if (g.BypassRisk) continue;
            if (!SameVariable(value, g.Variable)) continue;

            var bound = ResolveBound(g.Bound, dst, cap);
            if (bound is long bv && cap is long c && bv <= c) return true;
            if (bound is null && g.Bound.Contains(".Length", StringComparison.OrdinalIgnoreCase) &&
                dst.Length > 0 && g.Bound.Contains(dst, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static long? ResolveBound(string bound, string dst, long? cap)
    {
        if (Regex.IsMatch(bound, @"\.Length|\.length|len\("))
            return bound.Contains(dst, StringComparison.Ordinal) ? cap : null;

        if (long.TryParse(bound.Trim(), out var v)) return v;
        if (bound.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            long.TryParse(bound[2..], System.Globalization.NumberStyles.HexNumber, null, out var h))
            return h;
        return null;
    }

    private static bool SameVariable(HVal value, string guardVar)
    {
        var expr = StripCastsAndParens(value.Expr);
        if (expr.Equals(guardVar, StringComparison.Ordinal)) return true;

        var shape = StripCastsAndParens(value.Shape.Length > 0 ? value.Shape : value.Expr);
        if (shape.Equals(guardVar, StringComparison.Ordinal)) return true;
        if (!Regex.IsMatch(shape, @"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*$")) return false;

        return value.Roots.Any(r => r.EndsWith(":" + guardVar, StringComparison.Ordinal) ||
                                    r.EndsWith(":" + LastName(guardVar), StringComparison.Ordinal));
    }

    private static string Invert(string op) => op switch
    {
        ">" => "<=",
        ">=" => "<",
        "<" => ">=",
        "<=" => ">",
        "==" => "!=",
        "!=" => "==",
        _ => op
    };

    // ── Assignment / expression evaluation ──────────────────────────────

    private void HandleAssignment(
        string text, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps, string language)
    {
        if (!TryParseAssignment(text, out var lhs, out var rhs)) return;

        var target = ExtractLastIdentifier(lhs);
        if (target == null) return;

        var value = Eval(rhs, line, method, env, sources, caps, language);
        value.Shape = rhs.Trim();
        value.Expr = target;

        ApplyAllocationMetadata(rhs, value, env);

        var narrow = Regex.Match(lhs, @"\b(byte|sbyte|short|ushort|int|uint)\b");
        if (narrow.Success && value.Tainted)
            value.HasCastDown = true;

        if (value.Tainted)
        {
            value.Trace.Add(new NativeFlowStep
            {
                Line = line + 1,
                CodeLine = text,
                Kind = value.HasCastDown ? "cast" : value.HasMul ? "arithmetic" : "flow",
                Variable = target
            });
        }

        env[target] = value;
    }

    private HVal Eval(
        string rawExpr, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps, string language)
    {
        var v = new HVal { Expr = rawExpr.Trim() };
        var expr = StripOuterParens(rawExpr.Trim());
        if (expr.Length == 0) return v;

        if (expr.StartsWith("checked(", StringComparison.Ordinal) ||
            expr.StartsWith("unchecked(", StringComparison.Ordinal))
        {
            bool checkedMode = expr.StartsWith("checked(", StringComparison.Ordinal);
            int open = expr.IndexOf('(');
            int close = expr.LastIndexOf(')');
            if (close > open)
            {
                var inner = Eval(expr[(open + 1)..close], line, method, env, sources, caps, language);
                inner.Checked = checkedMode;
                return inner;
            }
        }

        var cast = CastRegex.Match(expr);
        if (cast.Success)
        {
            var inner = Eval(cast.Groups["rest"].Value, line, method, env, sources, caps, language);
            var type = cast.Groups["type"].Value.ToLowerInvariant();
            if (inner.Tainted && type is "byte" or "sbyte" or "short" or "ushort" or "int" or "uint" or "char")
                inner.HasCastDown = true;
            inner.Expr = rawExpr.Trim();
            return inner;
        }

        var constant = TryParseConst(expr);
        if (constant is not null)
        {
            v.Const = constant;
            return v;
        }

        // arr.Length / arr.length / len(arr)
        var len = Regex.Match(expr, @"^(?<name>[A-Za-z_]\w*)\.(?:Length|length)$|^len\((?<name2>[A-Za-z_]\w*)\)$");
        if (len.Success)
        {
            var name = len.Groups["name"].Success ? len.Groups["name"].Value : len.Groups["name2"].Value;
            if (caps.TryGetValue(name, out var cap))
            {
                v.Const = cap;
                return v;
            }

            if (env.TryGetValue(name, out var baseVal))
                v.Merge(baseVal);

            v.LengthLike = true;
            return v;
        }

        var call = Regex.Match(expr, @"^(?<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\((?<args>.*)\)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (call.Success)
        {
            var name = call.Groups["name"].Value;
            var args = SplitTopLevel(call.Groups["args"].Value, ',');

            if (Regex.IsMatch(name, @"(?:^|\.)(?:Min|min)$"))
            {
                foreach (var arg in args) v.Merge(Eval(arg, line, method, env, sources, caps, language));
                v.Clamped = true;
                return v;
            }

            if (IsSourceCall(name, expr, language))
            {
                var src = EnsureSource(sources, method, $"{language}:source:{name}:{line}",
                    NativeSourceKind.ReadCall, name, line, rawExpr, resultPath: method.FilePath);
                v.Tainted = true;
                v.Roots.Add(src.Key);
                v.Shape = name;
                return v;
            }

            // Conservative: helpers propagate taint from arguments unless known sanitizer.
            foreach (var arg in args)
                v.Merge(Eval(arg, line, method, env, sources, caps, language));
            v.Shape = name;
            return v;
        }

        var fieldBases = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match fm in Regex.Matches(expr, @"\b(?<base>[A-Za-z_]\w*)\s*\.\s*(?<field>[A-Za-z_]\w*)"))
        {
            var baseName = fm.Groups["base"].Value;
            fieldBases.Add(baseName);
            if (env.TryGetValue(baseName, out var bv)) v.Merge(bv);
            if (IsLengthName(fm.Groups["field"].Value))
            {
                v.LengthLike = true;
                v.Shape = fm.Value;
            }
        }

        foreach (Match im in IndexRegex.Matches(expr))
        {
            var baseName = im.Groups["base"].Value;
            if (env.TryGetValue(baseName, out var bv)) v.Merge(bv);
            var idx = Eval(im.Groups["index"].Value, line, method, env, sources, caps, language);
            if (idx.Tainted)
            {
                v.Tainted = true;
                v.Roots.UnionWith(idx.Roots);
                v.LengthLike |= idx.LengthLike;
            }
        }

        foreach (Match idm in IdentifierRegex.Matches(expr))
        {
            var id = idm.Value;
            if (TypeWords.Contains(id) || fieldBases.Contains(id)) continue;
            if (env.TryGetValue(id, out var ev)) v.Merge(ev);
        }

        // Source API embedded in an expression.
        if (IsSourceCall(string.Empty, expr, language))
        {
            var src = EnsureSource(sources, method, $"{language}:source:expr:{line}",
                NativeSourceKind.ReadCall, "input", line, rawExpr, resultPath: method.FilePath);
            v.Tainted = true;
            v.Roots.Add(src.Key);
        }

        var clean = Regex.Replace(expr, @"(\+\+|--|->)", " ");
        if (v.Tainted)
        {
            if (Regex.IsMatch(clean, @"\*|<<")) v.HasMul = true;
            if (Regex.IsMatch(clean, @"(?<![-])-(?![->])")) v.UnderflowRisk = true;
            if (clean.Contains('+')) v.AddOverflowRisk = true;
        }

        if (v.Tainted)
        {
            v.Expr = rawExpr.Trim();
            if (v.Shape.Length == 0) v.Shape = expr;
        }

        return v;
    }

    private static void ApplyAllocationMetadata(string rhs, HVal value, Dictionary<string, HVal> env)
    {
        var newArray = Regex.Match(rhs, @"new\s+[A-Za-z_]\w*\s*\[\s*(?<n>[^\]]+)\s*\]",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (newArray.Success)
        {
            value.SymbolicCap = NormalizeSize(newArray.Groups["n"].Value, env);
            value.Unmanaged = false;
            value.Freed = false;
        }

        var stack = Regex.Match(rhs, @"stackalloc\s+[A-Za-z_]\w*\s*\[\s*(?<n>[^\]]+)\s*\]",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (stack.Success)
        {
            value.SymbolicCap = NormalizeSize(stack.Groups["n"].Value, env);
            value.Unmanaged = true;
        }

        var kotlinArray = Regex.Match(rhs,
            @"(?:ByteArray|UByteArray|IntArray|UIntArray|CharArray|ShortArray|LongArray|FloatArray|DoubleArray)\s*\(\s*(?<n>[^)]+)\s*\)",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (kotlinArray.Success)
        {
            value.SymbolicCap = NormalizeSize(kotlinArray.Groups["n"].Value, env);
            value.Unmanaged = false;
        }

        foreach (var call in FindCalls(rhs))
        {
            var name = call.Name;
            string? sizeExpr = null;
            bool unmanaged = false;

            if (name is "Marshal.AllocHGlobal" or "NativeMemory.Alloc" or "NativeMemory.AllocZeroed")
            {
                sizeExpr = call.Args.Count > 0 ? call.Args[0] : null;
                unmanaged = true;
            }
            else if (name is "ctypes.create_string_buffer")
            {
                sizeExpr = call.Args.Count > 0 ? call.Args[0] : null;
                unmanaged = true;
            }
            else if (name is "ByteBuffer.allocateDirect")
            {
                sizeExpr = call.Args.Count > 0 ? call.Args[0] : null;
                unmanaged = true;
            }
            else if (name is "ByteBuffer.allocate" or "bytearray" or "ArrayPool.Rent")
            {
                sizeExpr = call.Args.Count > 0 ? call.Args[0] : null;
                unmanaged = false;
            }

            if (sizeExpr is not null)
            {
                value.SymbolicCap = NormalizeSize(sizeExpr, env);
                value.Unmanaged = unmanaged;
                value.Freed = false;
            }
        }
    }

    private static string NormalizeSize(string expression, Dictionary<string, HVal> env)
    {
        var t = StripOuterParens(expression.Trim());
        if (Regex.IsMatch(t, @"^[A-Za-z_]\w*$") &&
            env.TryGetValue(t, out var v) &&
            v.Shape.Length > 0)
        {
            t = v.Shape;
        }
        return Regex.Replace(t, @"\s+", "");
    }

    // ── Sink inspection ─────────────────────────────────────────────────

    private void InspectSinks(
        string text, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps,
        List<HGuard> guards, string language, NativeAnalysisResult result)
    {
        foreach (var call in FindCalls(text))
        {
            var name = call.Name;
            if (name.Length == 0) continue;

            if (language.Equals("csharp", StringComparison.OrdinalIgnoreCase))
                InspectCSharpSink(call, line, text, method, env, sources, caps, guards, result);
            else if (language.Equals("java", StringComparison.OrdinalIgnoreCase) ||
                     language.Equals("kotlin", StringComparison.OrdinalIgnoreCase))
                InspectJavaSink(call, line, text, method, env, sources, caps, guards, result);
            else
                InspectPythonSink(call, line, text, method, env, sources, caps, guards, result);
        }

        // stackalloc byte[n] and new byte[n]
        if (language is "csharp" or "java" or "kotlin")
        {
            var stack = Regex.Match(text, @"stackalloc\s+[A-Za-z_]\w*\s*\[\s*(?<n>[^\]]+)\s*\]");
            if (stack.Success)
                EmitAllocation(stack.Groups["n"].Value, line, text, method, env, sources, caps, guards,
                    unmanaged: true, language, result);

            var newArray = Regex.Match(text,
                @"new\s+(?:byte|sbyte|char|int|uint|long|short|ushort)\s*\[\s*(?<n>[^\]]+)\s*\]");
            if (newArray.Success)
                EmitAllocation(newArray.Groups["n"].Value, line, text, method, env, sources, caps, guards,
                    unmanaged: false, language, result);
        }

        if (language.Equals("kotlin", StringComparison.OrdinalIgnoreCase))
        {
            var kotlinArray = Regex.Match(text,
                @"(?:ByteArray|UByteArray|IntArray|UIntArray|CharArray|ShortArray|LongArray|FloatArray|DoubleArray)\s*\(\s*(?<n>[^)]+)\s*\)");
            if (kotlinArray.Success)
                EmitAllocation(kotlinArray.Groups["n"].Value, line, text, method, env, sources, caps, guards,
                    unmanaged: false, language: "kotlin", result: result);
        }
    }

    private void InspectCSharpSink(
        (string Name, List<string> Args) call, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, NativeAnalysisResult result)
    {
        switch (call.Name)
        {
            case "Array.Copy":
            case "Buffer.BlockCopy":
                if (call.Args.Count >= 5)
                    EmitCopy(call.Args[4], call.Args[0], call.Args[2], line, text, method, env, sources, caps,
                        guards, unmanaged: false, result: result);
                break;

            case "Marshal.Copy":
                if (call.Args.Count >= 4)
                {
                    var dst = ChooseMarshalDestination(call.Args, env, caps);
                    EmitCopy(call.Args[^1], call.Args[0], dst, line, text, method, env, sources, caps,
                        guards, unmanaged: true, result: result);
                }
                else if (call.Args.Count == 3)
                {
                    EmitCopy(call.Args[2], call.Args[0], call.Args[1], line, text, method, env, sources, caps,
                        guards, unmanaged: true, result: result);
                }
                break;

            case "Unsafe.CopyBlock":
                if (call.Args.Count >= 3)
                    EmitCopy(call.Args[2], call.Args[1], call.Args[0], line, text, method, env, sources, caps,
                        guards, unmanaged: true, result: result);
                break;

            case "String.Format":
            case "string.Format":
            case "StringBuilder.AppendFormat":
                if (call.Args.Count >= 1)
                    EmitFormat(call.Args[0], line, text, method, env, sources, caps, guards,
                        "csharp", result);
                break;

            case "NativeMemory.Alloc":
            case "Marshal.AllocHGlobal":
                if (call.Args.Count >= 1)
                    EmitAllocation(call.Args[0], line, text, method, env, sources, caps, guards,
                        unmanaged: true, language: "csharp", result: result);
                break;

            case "ArrayPool.Rent":
                if (call.Args.Count >= 1)
                    EmitAllocation(call.Args[0], line, text, method, env, sources, caps, guards,
                        unmanaged: false, language: "csharp", result: result);
                break;
        }
    }

    private static string ChooseMarshalDestination(
        List<string> args, Dictionary<string, HVal> env, Dictionary<string, long> caps)
    {
        if (args.Count == 3) return args[1];
        if (args.Count < 4) return args[^1];

        var first = ExtractBaseIdentifier(args[1]);
        var second = ExtractBaseIdentifier(args[2]);

        bool firstIsDestination = first is not null &&
            (caps.ContainsKey(first) ||
             (env.TryGetValue(first, out var v1) && (v1.Unmanaged || v1.SymbolicCap.Length > 0)));
        bool secondIsDestination = second is not null &&
            (caps.ContainsKey(second) ||
             (env.TryGetValue(second, out var v2) && (v2.Unmanaged || v2.SymbolicCap.Length > 0)));

        if (firstIsDestination) return args[1];
        if (secondIsDestination) return args[2];
        if (long.TryParse(args[1].Trim(), out _)) return args[2];
        return args[1];
    }

    private void InspectJavaSink(
        (string Name, List<string> Args) call, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, NativeAnalysisResult result)
    {
        switch (call.Name)
        {
            case "System.arraycopy":
                if (call.Args.Count >= 5)
                    EmitCopy(call.Args[4], call.Args[0], call.Args[2], line, text, method, env, sources, caps,
                        guards, unmanaged: false, result: result, language: "java");
                break;

            case "Arrays.copyOf":
                if (call.Args.Count >= 2)
                    EmitAllocation(call.Args[1], line, text, method, env, sources, caps, guards,
                        unmanaged: false, language: "java", result: result);
                break;

            case "ByteBuffer.allocate":
            case "ByteBuffer.allocateDirect":
                if (call.Args.Count >= 1)
                    EmitAllocation(call.Args[0], line, text, method, env, sources, caps, guards,
                        unmanaged: false, language: "java", result: result);
                break;

            case "String.format":
                if (call.Args.Count >= 1)
                    EmitFormat(call.Args[0], line, text, method, env, sources, caps, guards,
                        "java", result);
                break;

            case var n when n.EndsWith("copyMemory", StringComparison.OrdinalIgnoreCase):
                if (call.Args.Count >= 5)
                    EmitCopy(call.Args[4], call.Args[0], call.Args[2], line, text, method, env, sources, caps,
                        guards, unmanaged: true, result: result, language: "java");
                else if (call.Args.Count >= 3)
                    EmitCopy(call.Args[2], call.Args[0], call.Args[1], line, text, method, env, sources, caps,
                        guards, unmanaged: true, result: result, language: "java");
                break;
        }
    }

    private void InspectPythonSink(
        (string Name, List<string> Args) call, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, NativeAnalysisResult result)
    {
        switch (call.Name)
        {
            case "ctypes.memmove":
            case "ctypes.memset":
                if (call.Args.Count >= 3)
                    EmitCopy(call.Args[2], call.Args[1], call.Args[0], line, text, method, env, sources, caps,
                        guards, unmanaged: true, result: result, language: "python");
                break;

            case "ctypes.string_at":
                if (call.Args.Count >= 2)
                    EmitRead(call.Args[1], call.Args[0], line, text, method, env, sources, caps,
                        guards, result, language: "python");
                break;

            case "ctypes.create_string_buffer":
                if (call.Args.Count >= 1)
                    EmitAllocation(call.Args[0], line, text, method, env, sources, caps, guards,
                        unmanaged: true, language: "python", result: result);
                break;

            case "bytearray":
                if (call.Args.Count >= 1)
                    EmitAllocation(call.Args[0], line, text, method, env, sources, caps, guards,
                        unmanaged: false, language: "python", result: result);
                break;
        }
    }

    private void InspectIndexes(
        string text, int line, MethodDef method, Dictionary<string, HVal> env,
        Dictionary<string, NativeSourceRef> sources, Dictionary<string, long> caps,
        List<HGuard> guards, string language, NativeAnalysisResult result)
    {
        if (text.Contains("new ") || text.Contains("stackalloc")) return;

        foreach (Match m in IndexRegex.Matches(text))
        {
            var baseName = m.Groups["base"].Value;
            if (TypeWords.Contains(baseName)) continue;
            var idx = Eval(m.Groups["index"].Value, line, method, env, sources, caps, language);
            if (!idx.Tainted) continue;

            long? cap = caps.TryGetValue(baseName, out var c) ? c : null;
            if (idx.Const is long ic && cap is long cc && ic >= 0 && ic < cc) continue;
            if (IsGuarded(idx, baseName, cap, guards)) continue;

            foreach (var root in idx.Roots)
            {
                if (!sources.TryGetValue(root, out var src)) continue;

                var flow = new NativeFlowPath
                {
                    FilePath = result.FilePath,
                    Function = method.Name,
                    Language = language,
                    SinkLine = line + 1,
                    SinkCall = m.Value,
                    SinkKind = NativeSinkKind.ArrayIndex,
                    SinkRole = "index",
                    SizeExpression = m.Groups["index"].Value.Trim(),
                    Destination = baseName,
                    DestinationCapacity = cap,
                    Source = src,
                    Steps = idx.Trace.Take(20).ToList(),
                    Guards = guards.Select(ToNativeGuard).ToList(),
                    Reachable = true,
                    Confidence = 0.62f,
                    Severity = "Medium"
                };
                flow.Exploit = PocSynthesizer.Build(flow);
                result.Flows.Add(flow);
            }
        }
    }

    // ── Flow emission ───────────────────────────────────────────────────

    private void EmitCopy(
        string sizeExpr, string srcExpr, string dstExpr, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, bool unmanaged,
        NativeAnalysisResult result, string language = "csharp")
    {
        var dst = ExtractBaseIdentifier(dstExpr) ?? ExtractLastIdentifier(dstExpr) ?? dstExpr;
        var src = ExtractBaseIdentifier(srcExpr) ?? ExtractLastIdentifier(srcExpr) ?? srcExpr;

        bool srcFreed = env.TryGetValue(src, out var srcVal) && srcVal.Freed;
        bool dstFreed = env.TryGetValue(dst, out var dstVal0) && dstVal0.Freed;
        if (srcFreed)
        {
            EmitUseAfterFree(src, srcVal!, "src", line, text, method, sources, result, language);
        }
        if (dstFreed)
        {
            EmitUseAfterFree(dst, dstVal0!, "dst", line, text, method, sources, result, language);
        }
        if (srcFreed || dstFreed) return;

        var size = Eval(sizeExpr, line, method, env, sources, caps, language);
        if (!size.Tainted) return;

        long? cap = caps.TryGetValue(dst, out var c) ? c : null;

        env.TryGetValue(dst, out var dstVal);
        bool dstUnmanaged = dstVal?.Unmanaged == true;
        bool effectiveUnmanaged = unmanaged || dstUnmanaged;

        if (cap is null && dstVal is not null && dstVal.SymbolicCap.Length > 0 &&
            long.TryParse(dstVal.SymbolicCap, out var symbolicCap))
            cap = symbolicCap;

        // Same allocation expression: both allocation and access wrap identically.
        bool exactDst = dstExpr.Trim().Equals(dst, StringComparison.Ordinal) ||
                        dstExpr.Trim().Equals("&" + dst, StringComparison.Ordinal);
        if (exactDst && dstVal is not null && dstVal.SymbolicCap.Length > 0 &&
            dstVal.SymbolicCap == NormalizeSize(sizeExpr, env))
            return;

        if (IsGuarded(size, dst, cap, guards)) return;
        if (size.Const is long cv && cap is long cc && cv <= cc) return;

        EmitFlows(NativeSinkKind.MemoryCopy, dst, dstExpr, cap, size, "size", sizeExpr,
            line, text, method, sources, guards, effectiveUnmanaged, result, language);
    }

    private void EmitUseAfterFree(
        string pointer, HVal value, string role, int line, string text, MethodDef method,
        Dictionary<string, NativeSourceRef> sources, NativeAnalysisResult result, string language)
    {
        if (result.Flows.Any(f =>
                f.SinkKind == NativeSinkKind.UseAfterFree &&
                f.SinkLine == line + 1 &&
                f.Destination == pointer &&
                f.SinkRole == role))
            return;

        NativeSourceRef? source = null;
        foreach (var root in value.Roots)
        {
            if (sources.TryGetValue(root, out var src))
            {
                source = src;
                break;
            }
        }

        source ??= EnsureSource(sources, method, $"uaf:{method.Name}:{pointer}:{line}",
            NativeSourceKind.Unknown, pointer, line, text, method.FilePath);

        var flow = new NativeFlowPath
        {
            FilePath = result.FilePath,
            Function = method.Name,
            Language = language,
            SinkLine = line + 1,
            SinkCall = text.Trim(),
            SinkKind = NativeSinkKind.UseAfterFree,
            SinkRole = role,
            SizeExpression = "freed pointer",
            Destination = pointer,
            Source = source,
            Steps = value.Trace.Take(20).ToList(),
            Reachable = true,
            Confidence = 0.85f,
            Severity = role == "dst" ? "Critical" : "High"
        };

        flow.Exploit = PocSynthesizer.Build(flow);
        result.Flows.Add(flow);
    }

    private void EmitFormat(
        string formatExpr, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, string language,
        NativeAnalysisResult result)
    {
        var format = Eval(formatExpr, line, method, env, sources, caps, language);
        if (!format.Tainted) return;

        EmitFlows(NativeSinkKind.FormatString, "", "", null, format, "format", "unbounded",
            line, text, method, sources, guards, unmanaged: false, result, language);
    }

    private void EmitRead(
        string sizeExpr, string srcExpr, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, NativeAnalysisResult result,
        string language = "python")
    {
        var size = Eval(sizeExpr, line, method, env, sources, caps, language);
        if (!size.Tainted) return;

        var src = ExtractBaseIdentifier(srcExpr) ?? ExtractLastIdentifier(srcExpr) ?? srcExpr;
        long? cap = caps.TryGetValue(src, out var c) ? c : null;
        if (IsGuarded(size, src, cap, guards)) return;

        EmitFlows(NativeSinkKind.MemoryCopy, src, srcExpr, cap, size, "src", sizeExpr,
            line, text, method, sources, guards, unmanaged: true, result: result, language);
    }

    private void EmitAllocation(
        string sizeExpr, int line, string text, MethodDef method,
        Dictionary<string, HVal> env, Dictionary<string, NativeSourceRef> sources,
        Dictionary<string, long> caps, List<HGuard> guards, bool unmanaged,
        string language, NativeAnalysisResult result)
    {
        var size = Eval(sizeExpr, line, method, env, sources, caps, language);
        if (!size.Tainted) return;
        if (!unmanaged && !size.HasMul && !size.HasCastDown && !size.UnderflowRisk && !size.AddOverflowRisk)
            return;
        if (size.Const is not null) return;

        EmitFlows(NativeSinkKind.Allocation, "", "", null, size, "size", sizeExpr,
            line, text, method, sources, guards, unmanaged, result, language);
    }

    private void EmitFlows(
        NativeSinkKind kind, string dst, string dstExpr, long? cap, HVal dirty,
        string role, string sizeExpr, int line, string text, MethodDef method,
        Dictionary<string, NativeSourceRef> sources, List<HGuard> guards,
        bool unmanaged, NativeAnalysisResult result, string language = "csharp")
    {
        var roots = dirty.Roots.Count > 0
            ? dirty.Roots
            : new HashSet<string>(StringComparer.Ordinal);

        if (roots.Count == 0 && dirty.Tainted)
        {
            var src = EnsureSource(sources, method, $"expr:{method.Name}:{line}",
                NativeSourceKind.Unknown, sizeExpr, line, text, result.FilePath);
            roots.Add(src.Key);
        }

        foreach (var root in roots.Take(10))
        {
            if (!sources.TryGetValue(root, out var src)) continue;

            long? overflow = null;
            if (dirty.Const is long sc && cap is long c)
                overflow = Math.Max(0, sc - c);

            var flow = new NativeFlowPath
            {
                FilePath = result.FilePath,
                Function = method.Name,
                Language = language,
                SinkLine = line + 1,
                SinkCall = text.Trim(),
                SinkKind = kind,
                SinkRole = role,
                SizeExpression = sizeExpr,
                Destination = dst,
                DestinationCapacity = cap,
                OverflowBytes = overflow,
                Source = src,
                Steps = dirty.Trace.Take(20).ToList(),
                Guards = guards.Select(ToNativeGuard).ToList(),
                Reachable = true,
                Confidence = unmanaged ? 0.82f : 0.62f,
                Severity = unmanaged ? "High" : "Medium"
            };

            flow.Exploit = PocSynthesizer.Build(flow);
            result.Flows.Add(flow);
        }
    }

    private void EmitBypass(
        string condition, string text, int line, MethodDef method,
        Dictionary<string, HVal> env, List<HGuard> guards, string language,
        NativeAnalysisResult result)
    {
        if (!Regex.IsMatch(condition, @"(<=|>=|<|>|==|!=)")) return;
        if (!Regex.IsMatch(condition, @"[+\-*]|<<")) return;
        if (!IdentifierRegex.Matches(condition).Cast<Match>()
                .Any(m => env.TryGetValue(m.Value, out var v) && v.Tainted))
            return;

        NativeSourceRef? source = null;
        foreach (Match m in IdentifierRegex.Matches(condition))
        {
            if (env.TryGetValue(m.Value, out var v))
            {
                foreach (var root in v.Roots)
                {
                    source ??= new NativeSourceRef
                    {
                        Key = root,
                        Kind = NativeSourceKind.Unknown,
                        Variable = m.Value,
                        Function = method.Name,
                        FilePath = result.FilePath,
                        Line = line + 1,
                        CodeLine = text,
                        External = true
                    };
                }
            }
        }

        source ??= new NativeSourceRef
        {
            Key = $"check:{method.Name}:{line}",
            Kind = NativeSourceKind.Unknown,
            Variable = "condition",
            Function = method.Name,
            FilePath = result.FilePath,
            Line = line + 1,
            CodeLine = text,
            External = true
        };

        var flow = new NativeFlowPath
        {
            FilePath = result.FilePath,
            Function = method.Name,
            Language = language,
            SinkLine = line + 1,
            SinkCall = text.Trim(),
            SinkKind = NativeSinkKind.BoundsCheckBypass,
            SinkRole = "check",
            SizeExpression = condition,
            Source = source,
            Reachable = true,
            Confidence = 0.6f,
            Severity = "Medium",
            Guards = new List<NativeGuard>
            {
                new()
                {
                    Line = line + 1,
                    Condition = condition,
                    BypassRisk = true,
                    BypassReason = "managed check uses arithmetic that may overflow/underflow"
                }
            }
        };
        flow.Exploit = PocSynthesizer.Build(flow);
        result.Flows.Add(flow);
    }

    private static NativeGuard ToNativeGuard(HGuard g) => new()
    {
        Line = g.Line,
        Condition = $"{g.Variable} {g.Operator} {g.Bound}",
        Variable = g.Variable,
        Operator = g.Operator,
        Bound = g.Bound,
        EarlyExit = g.EarlyExit,
        PositiveScope = true,
        BypassRisk = g.BypassRisk
    };

    // ── Capacity / sources ──────────────────────────────────────────────

    private static Dictionary<string, long> CollectCapacities(string[] lines, MethodDef method, string language)
    {
        var caps = new Dictionary<string, long>(StringComparer.Ordinal);

        for (int i = method.Start; i <= method.End && i < lines.Length; i++)
        {
            var line = lines[i];

            foreach (Match m in ArrayCapacityRegex.Matches(line))
                if (long.TryParse(m.Groups["size"].Value, out var n))
                    caps[m.Groups["var"].Value] = n;

            foreach (Match m in StackAllocRegex.Matches(line))
                if (long.TryParse(m.Groups["size"].Value, out var n))
                    caps[m.Groups["var"].Value] = n;

            if (language.Equals("python", StringComparison.OrdinalIgnoreCase))
            {
                foreach (Match m in PythonCapacityRegex.Matches(line))
                    if (long.TryParse(m.Groups["size"].Value, out var n))
                        caps[m.Groups["var"].Value] = n;
            }
            else if (language.Equals("kotlin", StringComparison.OrdinalIgnoreCase))
            {
                foreach (Match m in KotlinCapacityRegex.Matches(line))
                    if (long.TryParse(m.Groups["size"].Value, out var n))
                        caps[m.Groups["var"].Value] = n;
            }
        }

        return caps;
    }

    private static NativeSourceRef EnsureSource(
        Dictionary<string, NativeSourceRef> sources, MethodDef method, string key,
        NativeSourceKind kind, string variable, int line, string code, string? resultPath)
    {
        if (sources.TryGetValue(key, out var existing)) return existing;

        var src = new NativeSourceRef
        {
            Key = key,
            Kind = kind,
            Variable = variable,
            Function = method.Name,
            FilePath = resultPath ?? "",
            Line = line + 1,
            CodeLine = code.Trim(),
            External = true
        };
        sources[key] = src;
        return src;
    }

    private static bool IsSourceCall(string name, string expression, string language)
    {
        if (expression.Length == 0) return false;

        var patterns = language.Equals("python", StringComparison.OrdinalIgnoreCase)
            ? new[]
            {
                @"\binput\s*\(", @"\bsys\.argv\b", @"\bsys\.stdin\b", @"\.read\s*\(",
                @"\bos\.read\s*\(", @"\brecv\s*\(", @"\brecvfrom\s*\(", @"\bstruct\.unpack\s*\(",
                @"\bbase64\.b64decode\s*\(", @"\bpickle\.loads\s*\(", @"\bjson\.loads\s*\(",
                @"\byaml\.load\s*\("
            }
            : new[]
            {
                @"\bConsole\.Read(?:Line)?\s*\(", @"\bRequest\.(?:Query|Form|Body|Headers)\b",
                @"\brequest\.(?:getParameter|getInputStream|getReader|getHeader)\b",
                @"\bScanner\.next\w*\s*\(", @"\bSystem\.in\b", @"\bFiles\.readAllBytes\s*\(",
                @"\bFile\.ReadAllBytes\s*\(", @"\bFile\.ReadAllText\s*\(",
                @"\.next(?:Int|Line|Long|Byte|Short|Float|Double|Boolean)?\s*\(",
                @"\.read\s*\(", @"\bInputStream\b", @"\bBase64\.getDecoder\(\)\.decode\s*\(",
                @"\bJsonSerializer\.Deserialize\b", @"\bJsonDocument\.Parse\s*\("
            };

        foreach (var pattern in patterns)
            if (Regex.IsMatch(expression, pattern, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

        return false;
    }

    // ── Generic helpers ─────────────────────────────────────────────────

    private static List<(string Name, List<string> Args)> FindCalls(string text)
    {
        var result = new List<(string, List<string>)>();
        foreach (Match m in CallRegex.Matches(text))
        {
            int open = m.Index + m.Length - 1;
            int depth = 0;
            int close = -1;
            for (int i = open; i < text.Length; i++)
            {
                if (text[i] == '(') depth++;
                else if (text[i] == ')')
                {
                    depth--;
                    if (depth == 0) { close = i; break; }
                }
            }
            if (close < 0) continue;
            var args = SplitTopLevel(text[(open + 1)..close], ',');
            result.Add((m.Groups["name"].Value, args));
        }
        return result;
    }

    private static bool TryParseAssignment(string text, out string lhs, out string rhs)
    {
        lhs = ""; rhs = "";
        int depth = 0;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is '(' or '[' or '{') depth++;
            else if (c is ')' or ']' or '}') depth = Math.Max(0, depth - 1);
            else if (c == '=' && depth == 0)
            {
                char prev = i > 0 ? text[i - 1] : ' ';
                char next = i + 1 < text.Length ? text[i + 1] : ' ';
                if (next == '=' || prev is '=' or '!' or '<' or '>') continue;
                lhs = text[..i].Trim();
                rhs = text[(i + 1)..].Trim().TrimEnd(';').Trim();
                return lhs.Length > 0;
            }
        }

        return false;
    }

    private static long? TryParseConst(string expr)
    {
        var t = expr.Trim();
        if (t.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            if (long.TryParse(t[2..].TrimEnd('u', 'U', 'l', 'L'),
                    System.Globalization.NumberStyles.HexNumber, null, out var hex))
                return hex;
            return null;
        }

        if (long.TryParse(t.TrimEnd('u', 'U', 'l', 'L'), out var dec))
            return dec;

        return null;
    }

    private static string ConditionPart(string forCondition)
    {
        var parts = SplitTopLevel(forCondition, ';');
        return parts.Count >= 2 ? parts[1].Trim() : forCondition;
    }

    private static string? ExtractCondition(string text, string keyword)
    {
        int idx = text.IndexOf(keyword, StringComparison.Ordinal);
        if (idx < 0) return null;
        int open = text.IndexOf('(', idx + keyword.Length);
        if (open < 0) return null;

        int depth = 0;
        for (int i = open; i < text.Length; i++)
        {
            if (text[i] == '(') depth++;
            else if (text[i] == ')')
            {
                depth--;
                if (depth == 0) return text[(open + 1)..i];
            }
        }

        return null;
    }

    private static int FindConditionClose(string text, string keyword)
    {
        int idx = text.IndexOf(keyword, StringComparison.Ordinal);
        if (idx < 0) return -1;
        int open = text.IndexOf('(', idx + keyword.Length);
        if (open < 0) return -1;

        int depth = 0;
        for (int i = open; i < text.Length; i++)
        {
            if (text[i] == '(') depth++;
            else if (text[i] == ')')
            {
                depth--;
                if (depth == 0) return i;
            }
        }

        return -1;
    }

    private static bool IsEarlyExit(string rest)
    {
        if (rest.Length == 0) return false;
        return Regex.IsMatch(rest, @"\b(return|throw|raise|break|continue)\b");
    }

    private static bool HasArithmetic(string text) => Regex.IsMatch(text, @"[+\-*]|<<");

    private static string StripOuterParens(string text)
    {
        var t = text.Trim();
        while (t.Length >= 2 && t[0] == '(' && t[^1] == ')')
        {
            int depth = 0;
            bool wraps = true;
            for (int i = 0; i < t.Length - 1; i++)
            {
                if (t[i] == '(') depth++;
                else if (t[i] == ')') depth--;
                if (depth == 0) { wraps = false; break; }
            }
            if (!wraps) break;
            t = t[1..^1].Trim();
        }
        return t;
    }

    private static string StripCastsAndParens(string text)
    {
        var t = StripOuterParens(text.Trim());
        while (true)
        {
            var m = CastRegex.Match(t);
            if (!m.Success) break;
            t = StripOuterParens(m.Groups["rest"].Value.Trim());
        }
        return t.Trim();
    }

    private static string LastName(string s)
    {
        var idx = s.LastIndexOf('.');
        return idx >= 0 ? s[(idx + 1)..] : s;
    }

    private static string? ExtractBaseIdentifier(string text)
    {
        var m = Regex.Match(text.Trim(), @"^(?:[&*\s]|\([^()]*\)\s*)*([A-Za-z_]\w*)",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? ExtractLastIdentifier(string text)
    {
        string? last = null;
        foreach (Match m in IdentifierRegex.Matches(text))
            last = m.Value;
        return last;
    }

    private static List<string> SplitTopLevel(string text, char separator)
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        int depth = 0;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is '(' or '[' or '{') depth++;
            else if (c is ')' or ']' or '}') depth = Math.Max(0, depth - 1);

            if (c == separator && depth == 0)
            {
                result.Add(sb.ToString());
                sb.Clear();
            }
            else sb.Append(c);
        }

        if (sb.Length > 0) result.Add(sb.ToString());
        return result;
    }

    // ── Internal models ─────────────────────────────────────────────────

    private sealed class MethodDef
    {
        public string Name = "";
        public string FilePath = "";
        public string Language = "";
        public int Start;
        public int End;
        public bool IsPython;
        public List<HParam> Params = new();
    }

    private sealed class ParsedHighLevelFile
    {
        public string Path = "";
        public string Language = "";
        public string[] Lines = Array.Empty<string>();
        public List<MethodDef> Methods = new();
    }

    private sealed class HParam
    {
        public string Name = "";
        public string Type = "";
        public bool IsSource;
        public bool IsLengthLike;
    }

    private sealed class HGuard
    {
        public int Line;
        public string Variable = "";
        public string Operator = "";
        public string Bound = "";
        public bool EarlyExit;
        public int Depth;
        public bool BypassRisk;
    }

    private sealed class HArg
    {
        public string Expr = "";
        public bool Tainted;
        public long? Capacity;
        public string CapacityName = "";
        public List<NativeSourceRef> Sources = new();
        public List<NativeFlowStep> Trace = new();
    }

    private sealed class HCallSite
    {
        public MethodDef Caller = null!;
        public int Line;
        public string Callee = "";
        public List<HArg> Args = new();
    }

    private sealed class HVal
    {
        public bool Tainted;
        public bool LengthLike;
        public bool HasMul;
        public bool HasCastDown;
        public bool UnderflowRisk;
        public bool AddOverflowRisk;
        public bool Checked;
        public bool Clamped;
        public bool Unmanaged;
        public bool Freed;
        public string SymbolicCap = "";
        public long? Const;
        public string Expr = "";
        public string Shape = "";
        public HashSet<string> Roots = new(StringComparer.Ordinal);
        public List<NativeFlowStep> Trace = new();

        public void Merge(HVal other)
        {
            Tainted |= other.Tainted;
            LengthLike |= other.LengthLike;
            HasMul |= other.HasMul;
            HasCastDown |= other.HasCastDown;
            UnderflowRisk |= other.UnderflowRisk;
            AddOverflowRisk |= other.AddOverflowRisk;
            Checked |= other.Checked;
            Clamped |= other.Clamped;
            Unmanaged |= other.Unmanaged;
            Freed |= other.Freed;
            if (SymbolicCap.Length == 0) SymbolicCap = other.SymbolicCap;
            if (Const is null) Const = other.Const;
            else if (other.Const is not null && Const != other.Const) Const = null;

            if (Shape.Length == 0) Shape = other.Shape;
            else if (other.Shape.Length > 0 && Shape != other.Shape) Shape = "";

            Roots.UnionWith(other.Roots);
            Trace.AddRange(other.Trace);
        }
    }

    private readonly record struct Statement
    {
        public int Line { get; init; }
        public string Text { get; init; }
        public int Indent { get; init; }
        public int Index { get; init; }
        public int StatementCount { get; init; }
    }
}
