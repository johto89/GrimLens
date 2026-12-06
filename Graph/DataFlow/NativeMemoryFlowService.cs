using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;

namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Lightweight C/C++ memory-corruption flow engine.
///
/// It is intentionally parser-free (line/statement based) but goes beyond regex
/// matching: it performs intra-procedural symbolic propagation of attacker-
/// controlled length values, recognises self-describing length fields, tracks
/// multiplication/shift/truncation, detects bounds guards (and assert-only
/// checks), enumerates every distinct source that reaches a sink, expands
/// parameter flows through call sites, resolves struct field offsets/sizes from
/// headers, and emits a deterministic exploit hint for each path.
///
/// Known limits: templates/macros/function pointers are not resolved and
/// inter-procedural taint is approximated by name-based call sites.
/// </summary>
public sealed class NativeMemoryFlowService
{
    private readonly NativeFlowOptions _options;
    private ProjectCache? _project;

    public NativeMemoryFlowService(NativeFlowOptions? options = null)
    {
        _options = options ?? new NativeFlowOptions();
    }

    // ── Static tables ───────────────────────────────────────────────────

    private static readonly HashSet<string> ControlKeywords = new(StringComparer.Ordinal)
    {
        "if", "for", "while", "switch", "catch", "sizeof", "return", "do", "else",
        "case", "default", "new", "delete", "throw", "try", "goto", "break", "continue"
    };

    private static readonly HashSet<string> NonSinkCalls = new(StringComparer.OrdinalIgnoreCase)
    {
        "if", "for", "while", "switch", "sizeof", "return", "assert", "defined",
        "min", "max", "MIN", "MAX", "offsetof", "likely", "unlikely"
    };

    private static readonly HashSet<string> SourceCalls = new(StringComparer.OrdinalIgnoreCase)
    {
        "read", "pread", "recv", "recvfrom", "recvmsg", "fread", "fgets", "gets",
        "getc", "fgetc", "getchar", "scanf", "fscanf", "sscanf", "getenv",
        "fopen", "open", "mmap", "memcpy", "memmove", "strcpy", "strncpy",
        "copy_from_user"
    };

    private static readonly HashSet<string> TaintReturningCalls = new(StringComparer.OrdinalIgnoreCase)
    {
        "atoi", "atol", "atoll", "strtol", "strtoul", "strtoull", "strtoll",
        "ntohl", "ntohs", "htonl", "htons", "bswap", "read_u8", "read_u16",
        "read_u32", "read_u64", "get_u8", "get_u16", "get_u32", "get_u64",
        "load_u8", "load_u16", "load_u32", "load_u64", "decode_u32",
        "be32toh", "le32toh", "be16toh", "le16toh", "strlen", "strnlen", "wcslen"
    };

    private static readonly Regex SignatureRegex = new(
        @"(?<name>[A-Za-z_]\w*)\s*\((?<params>[^;{}]*)\)\s*(?:const\s*)?(?:noexcept\s*)?(?:override\s*)?(?:final\s*)?$",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex ParamNameRegex = new(
        @"(?<name>[A-Za-z_]\w*)\s*(?<arr>\[\s*\d*\s*\])?\s*$",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex ArrayDeclRegex = new(
        @"\b(?<type>[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?)\s+(?<name>[A-Za-z_]\w*)\s*\[\s*(?<size>\d+)\s*\]",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex FpArrayDeclRegex = new(
        @"\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\[\s*(?<size>\d+)\s*\]\s*\)",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex AllocAssignRegex = new(
        @"\b(?<name>[A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?<fn>malloc|calloc|alloca|new)\s*\((?<args>[^;]*)\)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200));

    private static readonly Regex CastPrefixRegex = new(
        @"^\(\s*(?:const\s+)?(?<type>(?:unsigned\s+|signed\s+)?(?:char|short|int|long|long\s+long|size_t|ssize_t|u?int(?:8|16|32|64)_t|u?intptr_t|BYTE|WORD|DWORD|uint|ulong|ushort|uchar|void|struct\s+\w+))\s*(?<ptr>\*+)?\s*\)\s*(?<rest>.+)$",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex SizeofRegex = new(
        @"\bsizeof\s*(?:\(\s*(?<inner>[^()]+)\s*\)|(?<inner2>[A-Za-z_]\w*))",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex FieldAccessRegex = new(
        @"\b(?<base>[A-Za-z_]\w*)\s*(?:->|\.)\s*(?<field>[A-Za-z_]\w*)",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex IndexAccessRegex = new(
        @"\b(?<base>[A-Za-z_]\w*)\s*\[\s*(?<index>[^\]]+?)\s*\]",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex CallRegex = new(
        @"\b(?<name>[A-Za-z_]\w*)\s*\(",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex IdentRegex = new(
        @"\b[A-Za-z_]\w*\b",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly Regex EntryNameRegex = new(
        @"^(?:main|.*(?:_parse|_read|_load|_decode|_recv|_handle|_process|_import|_unpack|_dispatch|_open|_scan|_copy|_write|_from|_input|_file))$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200));

    private static readonly Dictionary<string, SinkSpec> SinkSpecs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["memcpy"] = new(NativeSinkKind.MemoryCopy, 0, 1, 2),
        ["mempcpy"] = new(NativeSinkKind.MemoryCopy, 0, 1, 2),
        ["memmove"] = new(NativeSinkKind.MemoryCopy, 0, 1, 2),
        ["memset"] = new(NativeSinkKind.MemoryCopy, 0, -1, 2),
        ["bcopy"] = new(NativeSinkKind.MemoryCopy, 1, 0, 2),
        ["strncpy"] = new(NativeSinkKind.MemoryCopy, 0, 1, 2),
        ["strncat"] = new(NativeSinkKind.MemoryCopy, 0, 1, 2),
        ["wcsncpy"] = new(NativeSinkKind.MemoryCopy, 0, 1, 2),
        ["strcpy"] = new(NativeSinkKind.UnboundedCopy, 0, 1, -1),
        ["strcat"] = new(NativeSinkKind.UnboundedCopy, 0, 1, -1),
        ["wcscpy"] = new(NativeSinkKind.UnboundedCopy, 0, 1, -1),
        ["gets"] = new(NativeSinkKind.UnboundedCopy, 0, -1, -1),
        ["sprintf"] = new(NativeSinkKind.FormatString, 0, -1, -1, 1),
        ["vsprintf"] = new(NativeSinkKind.FormatString, 0, -1, -1, 1),
        ["asprintf"] = new(NativeSinkKind.FormatString, -1, -1, -1, 0),
        ["snprintf"] = new(NativeSinkKind.MemoryCopy, 0, -1, 1, 2),
        ["vsnprintf"] = new(NativeSinkKind.MemoryCopy, 0, -1, 1, 2),
        ["alloca"] = new(NativeSinkKind.Allocation, -1, -1, 0),
        ["malloc"] = new(NativeSinkKind.Allocation, -1, -1, 0),
        ["calloc"] = new(NativeSinkKind.Allocation, -1, -1, 0, -1, 1),
        ["realloc"] = new(NativeSinkKind.Allocation, -1, -1, 1),
        ["recalloc"] = new(NativeSinkKind.Allocation, -1, -1, 1)
    };

    // ── Public API ──────────────────────────────────────────────────────

    public NativeAnalysisResult AnalyzeFile(string filePath)
    {
        if (_project != null && _project.ResultsByFile.TryGetValue(filePath, out var cached))
            return cached;

        var result = new NativeAnalysisResult { FilePath = filePath };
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
        if (raw.Length > _options.MaxLinesPerFile)
            raw = raw[.._options.MaxLinesPerFile];

        var lines = SanitizeLines(raw);
        var funcs = ParseFunctions(lines, filePath);
        result.FunctionsAnalyzed = funcs.Count;
        if (funcs.Count == 0) return result;

        var structs = ParseStructs(lines, filePath)
            .GroupBy(s => s.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        BuildCallGraph(funcs, lines);
        ComputeReachability(funcs);

        foreach (var fn in funcs)
        {
            if (result.Flows.Count >= _options.MaxSinksPerFile * _options.MaxFlowsPerSink)
                break;
            AnalyzeFunction(fn, lines, structs, result, project: null,
                fileCaps: ParseGlobalCapacities(lines));
        }

        return result;
    }

    /// <summary>
    /// Build a project-wide index (functions, struct layout, call sites) and
    /// pre-analyze every native file. This enables call-site flow expansion
    /// and struct-field capacity resolution across headers/implementations.
    /// Call once before parallel file scanning; AnalyzeFile then serves cached
    /// results.
    /// </summary>
    public void BuildProjectCache(IEnumerable<string> filePaths, CancellationToken ct = default)
    {
        _project = null;
        var nativeFiles = filePaths
            .Where(IsNativeSourceFile)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var cache = new ProjectCache();

        var parsedFiles = new ConcurrentBag<ParsedFile>();
        Parallel.ForEach(nativeFiles, new ParallelOptions { CancellationToken = ct }, path =>
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var pf = ParseFile(path);
                if (pf.Functions.Count > 0 || pf.Structs.Count > 0 || pf.Declarations.Count > 0)
                    parsedFiles.Add(pf);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[native-cache] {Path.GetFileName(path)}: {ex.Message}");
            }
        });

        foreach (var pf in parsedFiles)
        {
            cache.Files[pf.FilePath] = pf;

            foreach (var fn in pf.Functions)
            {
                if (!cache.FunctionsByName.TryGetValue(fn.Name, out var list))
                    cache.FunctionsByName[fn.Name] = list = new List<FuncDef>();
                list.Add(fn);
            }

            cache.StructsByFile[pf.FilePath] = pf.Structs;

            foreach (var sd in pf.Structs)
            {
                if (!cache.StructsByName.ContainsKey(sd.Name))
                    cache.StructsByName[sd.Name] = sd;
            }

            foreach (var declaration in pf.Declarations)
            {
                if (!cache.DeclarationsByName.TryGetValue(declaration.Name, out var list))
                    cache.DeclarationsByName[declaration.Name] = list = new List<DeclarationModel>();
                list.Add(declaration);
            }

            foreach (var (name, target) in pf.GlobalFuncPtrs)
            {
                if (!cache.GlobalFuncPtrs.ContainsKey(name))
                    cache.GlobalFuncPtrs[name] = target;
            }

            foreach (var (name, size) in pf.GlobalCaps)
            {
                if (!cache.GlobalCaps.ContainsKey(name))
                    cache.GlobalCaps[name] = size;
            }
        }

        ResolveIncludes(cache, ct);

        CollectUnsafeCheckFunctions(cache, ct);
        CollectVariableFunctionPointerBindings(cache, ct);
        CollectFieldFunctionPointerBindings(cache, ct);
        CollectTableFunctionPointerBindings(cache, ct);
        CollectParamFunctionPointerBindings(cache, ct);
        CollectReturnSummaries(cache, ct);

        BuildGlobalCallGraph(cache);
        ComputeGlobalReachability(cache);

        var results = new ConcurrentBag<NativeAnalysisResult>();
        Parallel.ForEach(parsedFiles, new ParallelOptions { CancellationToken = ct }, pf =>
        {
            ct.ThrowIfCancellationRequested();
            var r = AnalyzeParsedFile(pf, cache);
            results.Add(r);
        });

        foreach (var r in results)
        {
            ct.ThrowIfCancellationRequested();
            cache.ResultsByFile[r.FilePath] = ExpandCallSiteFlows(r, cache, ct);
        }

        _project = cache;
    }

    private static void ResolveIncludes(ProjectCache cache, CancellationToken ct)
    {
        var byShortName = cache.Files.Keys
            .Select(path => (Path: path, Name: Path.GetFileName(path)))
            .Where(x => !string.IsNullOrEmpty(x.Name))
            .GroupBy(x => x.Name!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => g.Select(x => x.Path).ToList(),
                StringComparer.OrdinalIgnoreCase);

        foreach (var pf in cache.Files.Values)
        {
            ct.ThrowIfCancellationRequested();

            var resolved = new List<string>();
            foreach (var raw in pf.RawIncludes)
            {
                var directory = Path.GetDirectoryName(pf.FilePath) ?? ".";
                try
                {
                    var local = Path.GetFullPath(Path.Combine(directory, raw));
                    if (cache.Files.ContainsKey(local))
                    {
                        resolved.Add(local);
                        continue;
                    }
                }
                catch
                {
                    // Invalid include path; fall through to short-name matching.
                }

                var shortName = Path.GetFileName(raw);
                if (byShortName.TryGetValue(shortName, out var matches) && matches.Count == 1)
                    resolved.Add(matches[0]);
            }

            pf.Includes = resolved
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            cache.IncludesByFile[pf.FilePath] = pf.Includes;
        }

        foreach (var file in cache.Files.Keys)
            cache.GetIncludeClosure(file);
    }

    private static void CollectParamFunctionPointerBindings(ProjectCache cache, CancellationToken ct)
    {
        foreach (var pf in cache.Files.Values)
        {
            ct.ThrowIfCancellationRequested();

            for (int i = 0; i < pf.Lines.Length; i++)
            {
                foreach (var call in FindCalls(pf.Lines[i]))
                {
                    if (call.Name is null || ControlKeywords.Contains(call.Name)) continue;

                    foreach (var candidate in cache.GetVisibleFunctions(pf.FilePath, call.Name))
                    {
                        if (!candidate.IsVariadic && call.Args.Count != candidate.Params.Count)
                            continue;

                        int count = Math.Min(call.Args.Count, candidate.Params.Count);
                        for (int a = 0; a < count; a++)
                        {
                            if (!candidate.Params[a].IsFunctionPointer) continue;

                            var arg = call.Args[a].Trim();
                            var targets = new List<string>();

                            var m = Regex.Match(arg,
                                @"^(?:&\s*)?(?<name>[A-Za-z_]\w*)$",
                                RegexOptions.None, TimeSpan.FromMilliseconds(100));
                            if (m.Success)
                            {
                                var name = m.Groups["name"].Value;
                                if (cache.FunctionsByName.ContainsKey(name))
                                    targets.Add(name);
                                else if (cache.VariableFuncPtrs.TryGetValue(name, out var variables))
                                    targets.AddRange(variables);
                            }
                            else
                            {
                                var field = FieldAccessRegex.Match(arg);
                                if (field.Success)
                                {
                                    var fieldName = field.Groups["field"].Value;
                                    if (cache.FieldFuncPtrTargets.TryGetValue(fieldName, out var fieldTargets))
                                        targets.AddRange(fieldTargets);
                                    else if (cache.VariableFuncPtrs.TryGetValue(fieldName, out var variables))
                                        targets.AddRange(variables);
                                }
                            }

                            targets = targets.Distinct(StringComparer.Ordinal).ToList();
                            if (targets.Count == 0) continue;

                            var key = FuncKey(candidate);
                            if (!cache.ParamFuncPtrBindings.TryGetValue(key, out var map))
                                cache.ParamFuncPtrBindings[key] = map =
                                    new Dictionary<string, List<string>>(StringComparer.Ordinal);

                            if (!map.TryGetValue(candidate.Params[a].Name, out var list))
                                map[candidate.Params[a].Name] = list = new List<string>();

                            foreach (var target in targets)
                            {
                                if (!list.Contains(target, StringComparer.Ordinal))
                                    list.Add(target);
                            }
                        }
                    }
                }
            }
        }
    }

    private static void CollectUnsafeCheckFunctions(ProjectCache cache, CancellationToken ct)
    {
        foreach (var pf in cache.Files.Values)
        {
            ct.ThrowIfCancellationRequested();

            foreach (var fn in pf.Functions)
            {
                bool looksLikeCheck = Regex.IsMatch(fn.Name,
                    @"check|avail|valid|ensure|bound|verify",
                    RegexOptions.IgnoreCase);
                bool anyUnsignedParam = fn.Params.Any(p => p.IsUnsigned);

                if (!looksLikeCheck && !anyUnsignedParam)
                    continue;

                for (int i = fn.BodyStart; i <= fn.BodyEnd && i < pf.Lines.Length; i++)
                {
                    foreach (Match m in Regex.Matches(pf.Lines[i],
                                 @"\breturn\s+(?<expr>[^;{}]+)",
                                 RegexOptions.None, TimeSpan.FromMilliseconds(100)))
                    {
                        var expr = m.Groups["expr"].Value.Trim();
                        if (!Regex.IsMatch(expr, @"[-+*]|<<")) continue;
                        if (!Regex.IsMatch(expr, @"<=|>=|<|>|==|!=")) continue;
                        if (!anyUnsignedParam) continue;

                        cache.UnsafeCheckFunctions[fn.Name] =
                            $"return expression uses unsigned arithmetic that may wrap: {expr}";
                        break;
                    }

                    if (cache.UnsafeCheckFunctions.ContainsKey(fn.Name))
                        break;
                }
            }
        }
    }

    private static void CollectVariableFunctionPointerBindings(ProjectCache cache, CancellationToken ct)
    {
        foreach (var pf in cache.Files.Values)
        {
            ct.ThrowIfCancellationRequested();

            foreach (var line in pf.Lines)
            {
                foreach (Match m in Regex.Matches(line,
                             @"\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\)[^=;]*=\s*(?:&\s*)?(?<target>[A-Za-z_]\w*)",
                             RegexOptions.None, TimeSpan.FromMilliseconds(100)))
                {
                    Add(cache, m.Groups["name"].Value, m.Groups["target"].Value);
                }

                foreach (Match m in Regex.Matches(line,
                             @"\b(?<name>[A-Za-z_]\w*)\s*=\s*(?:&\s*)?(?<target>[A-Za-z_]\w*)\s*;",
                             RegexOptions.None, TimeSpan.FromMilliseconds(100)))
                {
                    Add(cache, m.Groups["name"].Value, m.Groups["target"].Value);
                }
            }
        }

        static void Add(ProjectCache cache, string name, string target)
        {
            if (!cache.FunctionsByName.ContainsKey(target)) return;

            if (!cache.VariableFuncPtrs.TryGetValue(name, out var list))
                cache.VariableFuncPtrs[name] = list = new List<string>();

            if (!list.Contains(target, StringComparer.Ordinal))
                list.Add(target);
        }
    }

    private static void CollectFieldFunctionPointerBindings(ProjectCache cache, CancellationToken ct)
    {
        foreach (var structs in cache.StructsByFile.Values)
        {
            foreach (var sd in structs)
            {
                foreach (var field in sd.Fields.Values)
                {
                    if (field.IsFunctionPointer)
                        cache.FunctionPointerFieldNames.Add(field.Name);
                }
            }
        }

        foreach (var pf in cache.Files.Values)
        {
            ct.ThrowIfCancellationRequested();

            foreach (var line in pf.Lines)
            {
                var m = Regex.Match(line,
                    @"(?:->|\.)\s*(?<field>[A-Za-z_]\w*)\s*=\s*(?:&\s*)?(?<target>[A-Za-z_]\w*)\s*[,;}]",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (!m.Success) continue;

                var field = m.Groups["field"].Value;
                var target = m.Groups["target"].Value;
                if (!cache.FunctionPointerFieldNames.Contains(field)) continue;
                if (!cache.FunctionsByName.ContainsKey(target)) continue;

                if (!cache.FieldFuncPtrTargets.TryGetValue(field, out var list))
                    cache.FieldFuncPtrTargets[field] = list = new List<string>();

                if (!list.Contains(target, StringComparer.Ordinal))
                    list.Add(target);
            }
        }
    }

    private static void CollectTableFunctionPointerBindings(ProjectCache cache, CancellationToken ct)
    {
        foreach (var pf in cache.Files.Values)
        {
            ct.ThrowIfCancellationRequested();

            foreach (var line in pf.Lines)
            {
                foreach (Match m in Regex.Matches(line,
                             @"\b(?<name>[A-Za-z_]\w*)\s*\[[^\]]*\]\s*\)?[^=;{}]*=\s*\{(?<items>[^}]*)\}",
                             RegexOptions.None, TimeSpan.FromMilliseconds(100)))
                {
                    var name = m.Groups["name"].Value;
                    var targets = new List<string>();

                    foreach (var item in SplitTopLevel(m.Groups["items"].Value, ','))
                    {
                        var im = Regex.Match(item.Trim(),
                            @"(?:\[[^\]]*\]\s*=\s*)?(?:&\s*)?(?<target>[A-Za-z_]\w*)$",
                            RegexOptions.None, TimeSpan.FromMilliseconds(100));
                        if (!im.Success) continue;

                        var target = im.Groups["target"].Value;
                        if (cache.FunctionsByName.ContainsKey(target) &&
                            !targets.Contains(target, StringComparer.Ordinal))
                            targets.Add(target);
                    }

                    if (targets.Count > 0)
                    {
                        if (!cache.TableFuncPtrTargets.TryGetValue(name, out var existing))
                            cache.TableFuncPtrTargets[name] = targets;
                        else
                        {
                            foreach (var target in targets)
                            {
                                if (!existing.Contains(target, StringComparer.Ordinal))
                                    existing.Add(target);
                            }
                        }
                    }
                }

                // Runtime assignment: handlers[0] = f; or handlers[i] = f;
                var runtime = Regex.Match(line,
                    @"\b(?<name>[A-Za-z_]\w*)\s*\[\s*(?<idx>\d+)\s*\]\s*=\s*(?:&\s*)?(?<target>[A-Za-z_]\w*)\s*;",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (runtime.Success)
                {
                    var target = runtime.Groups["target"].Value;
                    if (cache.FunctionsByName.ContainsKey(target) &&
                        long.TryParse(runtime.Groups["idx"].Value, out var index))
                    {
                        var name = runtime.Groups["name"].Value;
                        if (!cache.TableFuncPtrByIndex.TryGetValue(name, out var byIndex))
                            cache.TableFuncPtrByIndex[name] = byIndex =
                                new Dictionary<long, string>();
                        byIndex[index] = target;
                    }
                }
                else
                {
                    var dynamicRuntime = Regex.Match(line,
                        @"\b(?<name>[A-Za-z_]\w*)\s*\[[^\]]+\]\s*=\s*(?:&\s*)?(?<target>[A-Za-z_]\w*)\s*;",
                        RegexOptions.None, TimeSpan.FromMilliseconds(100));
                    if (dynamicRuntime.Success)
                    {
                        var target = dynamicRuntime.Groups["target"].Value;
                        if (cache.FunctionsByName.ContainsKey(target))
                        {
                            var name = dynamicRuntime.Groups["name"].Value;
                            if (!cache.TableFuncPtrTargets.TryGetValue(name, out var list))
                                cache.TableFuncPtrTargets[name] = list = new List<string>();
                            if (!list.Contains(target, StringComparer.Ordinal))
                                list.Add(target);
                        }
                    }
                }
            }
        }
    }

    private void CollectReturnSummaries(ProjectCache cache, CancellationToken ct)
    {
        for (int round = 0; round < 3; round++)
        {
            bool changed = false;

            foreach (var pf in cache.Files.Values)
            {
                ct.ThrowIfCancellationRequested();
                var structs = cache.ResolveStructsForFile(pf.FilePath);

                foreach (var fn in pf.Functions)
                {
                    ct.ThrowIfCancellationRequested();
                    var summary = ComputeReturnSummary(fn, pf, cache, structs);
                    var key = FuncKey(fn);

                    if (!cache.ReturnSummaries.TryGetValue(key, out var existing))
                    {
                        cache.ReturnSummaries[key] = summary;
                        changed |= summary.Tainted;
                    }
                    else
                    {
                        changed |= MergeReturnSummary(existing, summary);
                    }
                }
            }

            if (!changed) break;
        }
    }

    private ReturnSummary ComputeReturnSummary(
        FuncDef fn, ParsedFile pf, ProjectCache cache, Dictionary<string, StructDef> structs)
    {
        var summary = new ReturnSummary();
        var frame = CreateFrame(fn, pf.Lines, structs, cache, pf.GlobalCaps);
        var statements = ReadStatements(pf.Lines, fn.BodyStart, fn.BodyEnd);

        foreach (var st in statements)
        {
            var text = st.Text.Trim();
            while (text.StartsWith("}"))
                text = text[1..].TrimStart();
            if (text.Length == 0) continue;

            var returnMatches = Regex.Matches(text,
                @"\breturn\s+(?<expr>[^;{}]+)",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (returnMatches.Count > 0)
            {
                foreach (Match rm in returnMatches)
                {
                    var expr = rm.Groups["expr"].Value.Trim();
                    if (expr.Length > 0)
                        AccumulateReturn(summary, expr, frame, fn, st.Line, text);
                }
                continue;
            }

            if (text.StartsWith("if") || text.StartsWith("else") ||
                text.StartsWith("assert") || text.StartsWith("switch") ||
                text.StartsWith("do"))
                continue;

            if (text.StartsWith("for") || text.StartsWith("while"))
            {
                HandleLoop(text, st.Line, frame, 0, new List<GuardRec>());
                continue;
            }

            HandleAssignment(text, st.Line, frame, new List<GuardRec>());
        }

        return summary;
    }

    private void AccumulateReturn(
        ReturnSummary summary, string expr, AnalysisFrame frame,
        FuncDef fn, int line, string text)
    {
        var v = Eval(expr, frame, line, text);
        if (!v.Tainted) return;

        summary.Tainted = true;
        summary.LengthLike |= v.LengthLike;
        summary.SelfDescribing |= v.SelfDescribing;
        summary.HasMulOrShift |= v.HasMulOrShift;
        summary.HasCastDown |= v.HasCastDown;
        summary.Trace.AddRange(v.Trace);
        TrimTrace(summary.Trace);

        foreach (var root in v.Roots)
        {
            if (root.StartsWith($"param:{fn.Name}:", StringComparison.Ordinal))
            {
                var name = root[(root.LastIndexOf(':') + 1)..];
                int index = fn.Params.FindIndex(p => p.Name == name);
                if (index >= 0 && !summary.ParamIndices.Contains(index))
                    summary.ParamIndices.Add(index);
                continue;
            }

            if (!frame.Sources.TryGetValue(root, out var src)) continue;

            bool mappedUnderlying = false;
            foreach (var underlying in src.UnderlyingSources)
            {
                if (!underlying.Key.StartsWith($"param:{fn.Name}:", StringComparison.Ordinal))
                    continue;

                var name = underlying.Key[(underlying.Key.LastIndexOf(':') + 1)..];
                int index = fn.Params.FindIndex(p => p.Name == name);
                if (index >= 0 && !summary.ParamIndices.Contains(index))
                {
                    summary.ParamIndices.Add(index);
                    mappedUnderlying = true;
                }
            }

            if (!mappedUnderlying &&
                !summary.DirectSources.Any(s => s.Key == src.Key))
            {
                summary.DirectSources.Add(src);
            }
        }
    }

    private static bool MergeReturnSummary(ReturnSummary existing, ReturnSummary incoming)
    {
        bool changed = false;

        if (incoming.Tainted && !existing.Tainted)
        {
            existing.Tainted = true;
            changed = true;
        }
        if (incoming.LengthLike && !existing.LengthLike)
        {
            existing.LengthLike = true;
            changed = true;
        }
        if (incoming.SelfDescribing && !existing.SelfDescribing)
        {
            existing.SelfDescribing = true;
            changed = true;
        }
        if (incoming.HasMulOrShift && !existing.HasMulOrShift)
        {
            existing.HasMulOrShift = true;
            changed = true;
        }
        if (incoming.HasCastDown && !existing.HasCastDown)
        {
            existing.HasCastDown = true;
            changed = true;
        }

        foreach (var index in incoming.ParamIndices)
        {
            if (!existing.ParamIndices.Contains(index))
            {
                existing.ParamIndices.Add(index);
                changed = true;
            }
        }

        foreach (var source in incoming.DirectSources)
        {
            if (!existing.DirectSources.Any(s => s.Key == source.Key))
            {
                existing.DirectSources.Add(source);
                changed = true;
            }
        }

        if (incoming.Trace.Count > 0)
        {
            existing.Trace.AddRange(incoming.Trace);
            if (existing.Trace.Count > 24)
                existing.Trace.RemoveRange(0, existing.Trace.Count - 24);
        }

        return changed;
    }

    private NativeAnalysisResult AnalyzeParsedFile(ParsedFile pf, ProjectCache cache)
    {
        var result = new NativeAnalysisResult { FilePath = pf.FilePath };
        result.FunctionsAnalyzed = pf.Functions.Count;
        var structs = cache.ResolveStructsForFile(pf.FilePath);

        foreach (var fn in pf.Functions)
        {
            if (result.Flows.Count >= _options.MaxSinksPerFile * _options.MaxFlowsPerSink)
                break;
            AnalyzeFunction(fn, pf.Lines, structs, result, cache, pf.GlobalCaps);
        }

        return result;
    }

    private static bool IsNativeSourceFile(string path)
    {
        var ext = Path.GetExtension(path);
        return ext.Equals(".c", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".h", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".cpp", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".cc", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".cxx", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".hpp", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".hh", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".hxx", StringComparison.OrdinalIgnoreCase);
    }

    private ParsedFile ParseFile(string path)
    {
        var raw = File.ReadAllLines(path);
        if (raw.Length > _options.MaxLinesPerFile)
            raw = raw[.._options.MaxLinesPerFile];
        var lines = SanitizeLines(raw);
        return new ParsedFile
        {
            FilePath = path,
            Lines = lines,
            Functions = ParseFunctions(lines, path),
            Structs = ParseStructs(lines, path),
            RawIncludes = ParseIncludes(raw),
            Declarations = ParseDeclarations(lines, path),
            GlobalFuncPtrs = ParseGlobalFunctionPointers(lines),
            GlobalCaps = ParseGlobalCapacities(lines)
        };
    }

    private Dictionary<string, long> ParseGlobalCapacities(string[] lines)
    {
        var result = new Dictionary<string, long>(StringComparer.Ordinal);
        int depth = 0;

        foreach (var line in lines)
        {
            var t = line.Trim();
            if (depth == 0 && t.Length > 0 && !t.StartsWith("#"))
            {
                foreach (Match m in ArrayDeclRegex.Matches(t))
                {
                    if (long.TryParse(m.Groups["size"].Value, out var size))
                        result[m.Groups["name"].Value] = size;
                }

                foreach (Match m in FpArrayDeclRegex.Matches(t))
                {
                    if (long.TryParse(m.Groups["size"].Value, out var size))
                        result[m.Groups["name"].Value] = size;
                }

                foreach (Match m in AllocAssignRegex.Matches(t))
                {
                    var allocName = m.Groups["fn"].Value;
                    var args = SplitTopLevel(m.Groups["args"].Value, ',');
                    if (allocName.Equals("calloc", StringComparison.OrdinalIgnoreCase) && args.Count >= 2)
                    {
                        if (TryEvalConst(args[0], new Dictionary<string, long>(), null, out var a) &&
                            TryEvalConst(args[1], new Dictionary<string, long>(), null, out var b))
                            result[m.Groups["name"].Value] = a * b;
                    }
                    else if (args.Count >= 1 &&
                             TryEvalConst(args[0], new Dictionary<string, long>(), null, out var n))
                    {
                        result[m.Groups["name"].Value] = n;
                    }
                }
            }

            depth += t.Count(c => c == '{') - t.Count(c => c == '}');
            if (depth < 0) depth = 0;
        }

        return result;
    }

    private static List<string> ParseIncludes(string[] rawLines)
    {
        var result = new List<string>();
        foreach (var line in rawLines)
        {
            var m = Regex.Match(line,
                @"^\s*#\s*include\s*[<""](?<path>[^"">]+)[>""]",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (m.Success)
                result.Add(m.Groups["path"].Value.Trim());
        }
        return result;
    }

    private static List<DeclarationModel> ParseDeclarations(string[] lines, string filePath)
    {
        var result = new List<DeclarationModel>();
        int depth = 0;

        foreach (var line in lines)
        {
            var t = line.Trim();
            if (t.Length == 0) continue;
            if (depth == 0 && t.EndsWith(';') && t.Contains('(') &&
                !t.StartsWith("#", StringComparison.Ordinal) && !t.Contains("(*"))
            {
                var firstWord = FirstWord(t);
                if (!ControlKeywords.Contains(firstWord))
                {
                    var m = Regex.Match(t,
                        @"(?<name>[A-Za-z_]\w*)\s*\((?<params>[^;{}]*)\)\s*(?:const\s*)?;$",
                        RegexOptions.None, TimeSpan.FromMilliseconds(100));
                    if (m.Success)
                    {
                        var name = m.Groups["name"].Value;
                        if (!ControlKeywords.Contains(name))
                        {
                            var paramText = m.Groups["params"].Value.Trim();
                            int count = paramText.Length == 0 || paramText == "void"
                                ? 0
                                : SplitTopLevel(paramText, ',').Count;
                            result.Add(new DeclarationModel
                            {
                                Name = name,
                                FilePath = filePath,
                                ParamCount = count,
                                IsVariadic = paramText.Contains("...", StringComparison.Ordinal)
                            });
                        }
                    }
                }
            }

            if (!t.StartsWith("extern", StringComparison.Ordinal) &&
                !t.StartsWith("namespace", StringComparison.Ordinal))
            {
                depth += t.Count(c => c == '{') - t.Count(c => c == '}');
                if (depth < 0) depth = 0;
            }
        }

        return result;
    }

    private static Dictionary<string, string> ParseGlobalFunctionPointers(string[] lines)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        int depth = 0;

        foreach (var line in lines)
        {
            var t = line.Trim();
            if (depth == 0 && t.Length > 0)
            {
                var m = Regex.Match(t,
                    @"\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\)[^=;]*=\s*(?:&\s*)?(?<target>[A-Za-z_]\w*)\s*;",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (m.Success)
                    result[m.Groups["name"].Value] = m.Groups["target"].Value;
            }

            if (!t.StartsWith("extern", StringComparison.Ordinal) &&
                !t.StartsWith("namespace", StringComparison.Ordinal))
            {
                depth += t.Count(c => c == '{') - t.Count(c => c == '}');
                if (depth < 0) depth = 0;
            }
        }

        return result;
    }

    // ── Project index: call graph, call sites, struct layout ────────────

    private void BuildGlobalCallGraph(ProjectCache cache)
    {
        foreach (var fn in cache.FunctionsByName.Values.SelectMany(list => list))
        {
            if (!cache.Files.TryGetValue(fn.FilePath, out var pf)) continue;
            for (int i = fn.BodyStart; i <= fn.BodyEnd && i < pf.Lines.Length; i++)
            {
                foreach (Match m in CallRegex.Matches(pf.Lines[i]))
                {
                    var callee = m.Groups["name"].Value;
                    if (callee == fn.Name) continue;
                    if (ControlKeywords.Contains(callee)) continue;
                    if (cache.FunctionsByName.ContainsKey(callee))
                        fn.Callees.Add(callee);
                }
            }
        }
    }

    private static void ComputeGlobalReachability(ProjectCache cache)
    {
        var all = cache.FunctionsByName.Values.SelectMany(list => list).ToList();
        if (all.Count == 0) return;

        var entries = all.Where(f => f.IsEntry).ToList();
        var apiEntries = all
            .Where(f => !f.IsStatic && cache.HasHeaderDeclaration(f.Name))
            .ToList();
        entries = entries.Concat(apiEntries).Distinct().ToList();
        if (entries.Count == 0)
            entries = all.Where(f => !f.IsStatic).ToList();
        if (entries.Count == 0)
            entries = all;

        var queue = new Queue<FuncDef>(entries);
        var seen = new HashSet<string>(entries.Select(FuncKey), StringComparer.Ordinal);
        while (queue.Count > 0)
        {
            var fn = queue.Dequeue();
            fn.Reachable = true;
            foreach (var callee in fn.Callees)
            {
                foreach (var target in cache.GetVisibleFunctions(fn.FilePath, callee))
                {
                    if (seen.Add(FuncKey(target)))
                        queue.Enqueue(target);
                }
            }
        }
    }

    private static string FuncKey(FuncDef fn) => $"{fn.FilePath}::{fn.Name}";

    private static FuncDef? FindFunction(ProjectCache cache, string name, string filePath)
    {
        if (!cache.FunctionsByName.TryGetValue(name, out var list) || list.Count == 0)
            return null;
        return list.FirstOrDefault(f => f.FilePath.Equals(filePath, StringComparison.OrdinalIgnoreCase))
               ?? list[0];
    }

    /// <summary>Record call-site arg taint so parameter flows can be expanded to callers.</summary>
    private void RecordCallSites(string text, int line, AnalysisFrame frame, ProjectCache? project)
    {
        if (project == null) return;

        foreach (var call in FindCalls(text))
        {
            if (call.Name is null || ControlKeywords.Contains(call.Name)) continue;

            var callbackParam = frame.Fn.Params
                .FirstOrDefault(p => p.IsFunctionPointer && p.Name == call.Name);

            foreach (var callee in ResolveCallTargets(call.Name, text, frame, project))
            {
                AddCallSite(callee, call.Args, line, text, frame, project,
                    callbackParam?.Name ?? "",
                    callbackParam != null ? call.Args : null);
            }
        }

        RecordArrayCallSites(text, line, frame, project);
    }

    private static List<string> ResolveCallTargets(
        string callName, string text, AnalysisFrame frame, ProjectCache project)
    {
        var result = new List<string>();

        void Add(string? name)
        {
            if (string.IsNullOrEmpty(name)) return;
            if (!result.Contains(name, StringComparer.Ordinal))
                result.Add(name);
        }

        // Local/global/parameter function pointer.
        if (frame.FuncPtrs.TryGetValue(callName, out var pointerTargets))
        {
            foreach (var target in pointerTargets)
                Add(target);
        }

        // Direct function call.
        if (project.FunctionsByName.ContainsKey(callName))
            Add(callName);

        // Struct-field callback: ops->read(...) / ops.read(...).
        var fieldCall = Regex.Match(text,
            @"\b[A-Za-z_]\w*\s*(?:->|\.)\s*" + Regex.Escape(callName) + @"\s*\(",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (fieldCall.Success &&
            project.FieldFuncPtrTargets.TryGetValue(callName, out var fieldTargets))
        {
            foreach (var target in fieldTargets)
                Add(target);
        }

        return result;
    }

    private void AddCallSite(
        string calleeName, IReadOnlyList<string> args, int line, string text,
        AnalysisFrame frame, ProjectCache project,
        string callbackParamName = "",
        IReadOnlyList<string>? callbackArgs = null)
    {
        if (calleeName == frame.Fn.Name) return;
        if (!project.FunctionsByName.ContainsKey(calleeName)) return;

        // A reachable caller invoking a function pointer makes the target reachable.
        if (frame.Fn.Reachable && project.FunctionsByName.TryGetValue(calleeName, out var targets))
        {
            foreach (var target in targets)
                target.Reachable = true;
        }

        var site = new CallSiteModel
        {
            CallerName = frame.Fn.Name,
            CallerFile = frame.Fn.FilePath,
            CalleeName = calleeName,
            Line = line + 1,
            Code = text,
            CallerReachable = frame.Fn.Reachable,
            CallbackOwnerName = callbackParamName.Length > 0 ? frame.Fn.Name : "",
            CallbackOwnerFile = callbackParamName.Length > 0 ? frame.Fn.FilePath : "",
            CallbackParamName = callbackParamName
        };

        if (callbackArgs is not null)
            site.CallbackArgs = callbackArgs.Select(a => a.Trim()).ToList();

        // Map function-pointer arguments of this outer call to their concrete targets.
        if (project.FunctionsByName.TryGetValue(calleeName, out var calleeDefs) &&
            calleeDefs.Count > 0)
        {
            var callee = calleeDefs.FirstOrDefault(c => c.Params.Count == args.Count)
                         ?? calleeDefs[0];
            int count = Math.Min(args.Count, callee.Params.Count);
            for (int i = 0; i < count; i++)
            {
                if (!callee.Params[i].IsFunctionPointer) continue;

                var arg = args[i].Trim();
                var argTargets = new List<string>();

                var m = Regex.Match(arg,
                    @"^(?:&\s*)?(?<name>[A-Za-z_]\w*)$",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (m.Success)
                {
                    var target = m.Groups["name"].Value;
                    if (project.FunctionsByName.ContainsKey(target))
                        argTargets.Add(target);
                    else if (frame.FuncPtrs.TryGetValue(target, out var localTargets))
                        argTargets.AddRange(localTargets);
                }
                else
                {
                    var field = FieldAccessRegex.Match(arg);
                    if (field.Success)
                    {
                        var fieldName = field.Groups["field"].Value;
                        if (frame.FuncPtrs.TryGetValue(fieldName, out var fieldTargets))
                            argTargets.AddRange(fieldTargets);
                        else if (project.FieldFuncPtrTargets.TryGetValue(fieldName, out var projectTargets))
                            argTargets.AddRange(projectTargets);
                    }
                }

                argTargets = argTargets.Distinct(StringComparer.Ordinal).ToList();
                if (argTargets.Count > 0)
                    site.FuncPtrArgTargets[i] = argTargets;
            }
        }

        foreach (var argExpr in args)
        {
            var v = Eval(argExpr, frame, line, text);
            var arg = new CallArgModel
            {
                Expr = argExpr.Trim(),
                Tainted = v.Tainted,
                Shape = v.Shape,
                Trace = v.Trace.Take(_options.MaxTraceSteps).ToList()
            };
            foreach (var root in v.Roots)
            {
                if (frame.Sources.TryGetValue(root, out var src))
                    arg.Sources.Add(src);
            }
            site.Args.Add(arg);
        }

        project.AddCallSite(site);
    }

    /// <summary>Resolve function-pointer tables: handlers[i](buf, n).</summary>
    private void RecordArrayCallSites(
        string text, int line, AnalysisFrame frame, ProjectCache project)
    {
        foreach (var call in FindArrayCalls(text))
        {
            bool hasStatic = project.TableFuncPtrTargets.TryGetValue(call.Name, out var staticTargets);
            bool hasLocal = frame.TablePtrs.TryGetValue(call.Name, out var localTargets);
            bool hasWildcard = frame.TableWildcard.TryGetValue(call.Name, out var wildcardTargets);
            bool hasProjectRuntime = project.TableFuncPtrByIndex.TryGetValue(call.Name, out var projectRuntime);
            if (!hasStatic && !hasLocal && !hasWildcard && !hasProjectRuntime) continue;

            var selected = new List<string>();
            if (long.TryParse(call.Index.Trim(), out var index))
            {
                if (hasLocal && localTargets!.TryGetValue(index, out var localTarget))
                    selected.Add(localTarget);
                else if (hasProjectRuntime && projectRuntime!.TryGetValue(index, out var projectTarget))
                    selected.Add(projectTarget);
                else if (hasStatic && index >= 0 && index < staticTargets!.Count)
                    selected.Add(staticTargets[(int)index]);
            }

            if (selected.Count == 0)
            {
                if (hasStatic) selected.AddRange(staticTargets!);
                if (hasLocal) selected.AddRange(localTargets!.Values);
                if (hasWildcard) selected.AddRange(wildcardTargets!);
                if (hasProjectRuntime) selected.AddRange(projectRuntime!.Values);
                selected = selected.Distinct(StringComparer.Ordinal).ToList();
            }

            foreach (var target in selected)
                AddCallSite(target, call.Args, line, text, frame, project);
        }
    }

    private static List<(string Name, string Index, List<string> Args)> FindArrayCalls(string text)
    {
        var result = new List<(string, string, List<string>)>();
        var prefix = new Regex(@"\b(?<name>[A-Za-z_]\w*)\s*\[",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));

        foreach (Match m in prefix.Matches(text))
        {
            int openBracket = m.Index + m.Length;
            int closeBracket = text.IndexOf(']', openBracket);
            if (closeBracket < 0) continue;

            var index = text[openBracket..closeBracket];
            int i = closeBracket + 1;
            while (i < text.Length && char.IsWhiteSpace(text[i])) i++;
            if (i >= text.Length || text[i] != '(') continue;

            int open = i;
            int depth = 0;
            int k = i;
            for (; k < text.Length; k++)
            {
                if (text[k] == '(') depth++;
                else if (text[k] == ')')
                {
                    depth--;
                    if (depth == 0) break;
                }
            }

            if (k >= text.Length) continue;
            var args = SplitTopLevel(text[(open + 1)..k], ',');
            result.Add((m.Groups["name"].Value, index, args));
        }

        return result;
    }

    /// <summary>Replace parameter-source flows with one flow per caller path.</summary>
    private NativeAnalysisResult ExpandCallSiteFlows(
        NativeAnalysisResult input, ProjectCache cache, CancellationToken ct = default)
    {
        var output = new NativeAnalysisResult
        {
            FilePath = input.FilePath,
            FunctionsAnalyzed = input.FunctionsAnalyzed
        };

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var flow in input.Flows)
        {
            ct.ThrowIfCancellationRequested();
            foreach (var expanded in ExpandFlow(flow, cache,
                         new HashSet<string>(StringComparer.Ordinal), 0, ct))
            {
                var signature = FlowSignature(expanded);
                if (seen.Add(signature))
                {
                    expanded.Severity = ComputeSeverity(expanded, expanded.DestinationCapacity);
                    expanded.Exploit = PocSynthesizer.Build(expanded);
                    output.Flows.Add(expanded);
                }
            }
        }

        return output;
    }

    private List<NativeFlowPath> ExpandFlow(
        NativeFlowPath flow, ProjectCache cache, HashSet<string> visited, int depth,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (depth >= 4)
            return new List<NativeFlowPath> { flow };

        // A self-describing field is read through a parameter/read source:
        // first expand that underlying source, then expand the parameter to callers.
        if (flow.Source.Kind == NativeSourceKind.StructField)
        {
            if (flow.Source.UnderlyingSources.Count == 0)
                return new List<NativeFlowPath> { flow };

            var viaField = new List<NativeFlowPath>();
            foreach (var underlying in flow.Source.UnderlyingSources)
            {
                var proxy = CloneFlow(flow);
                proxy.FieldOrigin ??= flow.Source;
                proxy.Source = underlying;
                viaField.AddRange(ExpandFlow(proxy, cache,
                    new HashSet<string>(visited, StringComparer.Ordinal), depth + 1, ct));
            }

            if (viaField.Count == 0)
                return new List<NativeFlowPath> { flow };

            return viaField
                .GroupBy(FlowSignature)
                .Select(g => g.OrderByDescending(x => x.Confidence).First())
                .ToList();
        }

        if (flow.Source.Kind != NativeSourceKind.Parameter)
            return new List<NativeFlowPath> { flow };

        var fnName = flow.Source.Function;
        if (string.IsNullOrEmpty(fnName) || !visited.Add(fnName))
            return new List<NativeFlowPath> { flow };

        var fn = FindFunction(cache, fnName, flow.Source.FilePath);
        if (fn == null)
            return new List<NativeFlowPath> { flow };

        int paramIndex = fn.Params.FindIndex(p => p.Name == flow.Source.Variable);
        if (paramIndex < 0)
            return new List<NativeFlowPath> { flow };

        var sites = cache.GetCallSitesFor(fn);
        if (sites.Count == 0)
            return new List<NativeFlowPath> { flow };

        var expanded = new List<NativeFlowPath>();
        bool anyContextualMapped = false;

        foreach (var site in sites)
        {
            if (site.Args.Count <= paramIndex) continue;

            // Context-sensitive callback: pair the handler target with the
            // specific outer call that supplied it.
            if (!string.IsNullOrEmpty(site.CallbackOwnerName))
            {
                var contextual = ExpandCallbackSite(
                    flow, site, paramIndex, cache, visited, depth, ct);
                if (contextual != null)
                {
                    anyContextualMapped = true;
                    expanded.AddRange(contextual);
                    continue;
                }
            }

            var arg = site.Args[paramIndex];
            if (!arg.Tainted || arg.Sources.Count == 0) continue;

            foreach (var src in arg.Sources)
            {
                var clone = CloneFlow(flow);
                clone.Source = src;
                clone.Caller = site.CallerName;
                clone.CallerLine = site.Line;

                var chain = new List<string> { site.CallerName };
                chain.AddRange(flow.CallChain.Count > 0
                    ? flow.CallChain
                    : new List<string> { flow.Function });
                clone.CallChain = chain;

                clone.Steps = arg.Trace
                    .Concat(flow.Steps)
                    .Take(_options.MaxTraceSteps)
                    .ToList();
                clone.Reachable = site.CallerReachable || flow.Reachable;
                clone.Confidence = Math.Clamp(flow.Confidence + 0.02f, 0.3f, 0.98f);
                clone.Severity = ComputeSeverity(clone, clone.DestinationCapacity);
                clone.Exploit = PocSynthesizer.Build(clone);

                var sub = ExpandFlow(clone, cache,
                    new HashSet<string>(visited, StringComparer.Ordinal), depth + 1, ct);
                expanded.AddRange(sub);
            }
        }

        if (expanded.Count == 0)
        {
            // A callback path was fully mapped and produced no attacker data:
            // suppress internal/static functions instead of falling back to the
            // context-insensitive parameter flow.
            if (anyContextualMapped &&
                (fn.IsStatic || !cache.HasHeaderDeclaration(fn.Name)))
                return new List<NativeFlowPath>();

            // If every known caller passes a safe value to a non-API function,
            // there is no attacker-controlled path.
            bool allSafe = sites.Count > 0 &&
                           sites.All(s => s.Args.Count > paramIndex && !s.Args[paramIndex].Tainted);
            if (allSafe && (fn.IsStatic || !cache.HasHeaderDeclaration(fn.Name)))
                return new List<NativeFlowPath>();

            // Restore the original self-describing field if we were only a proxy.
            if (flow.FieldOrigin is { } field)
            {
                var restored = CloneFlow(flow);
                restored.Source = field;
                restored.FieldOrigin = null;
                restored.Exploit = PocSynthesizer.Build(restored);
                return new List<NativeFlowPath> { restored };
            }

            return new List<NativeFlowPath> { flow };
        }

        // Exported API functions can also be reached by callers outside the project.
        if (!fn.IsStatic && (cache.HasHeaderDeclaration(fn.Name) || fn.IsEntry))
        {
            var external = CloneFlow(flow);
            external.Confidence = Math.Clamp(external.Confidence - 0.08f, 0.3f, 0.95f);
            external.Severity = ComputeSeverity(external, external.DestinationCapacity);
            external.Exploit = PocSynthesizer.Build(external);
            expanded.Add(external);
        }

        return expanded
            .GroupBy(FlowSignature)
            .Select(g => g.OrderByDescending(x => x.Confidence).First())
            .ToList();
    }

    private List<NativeFlowPath>? ExpandCallbackSite(
        NativeFlowPath flow, CallSiteModel site, int paramIndex,
        ProjectCache cache, HashSet<string> visited, int depth, CancellationToken ct)
    {
        var owner = FindFunction(cache, site.CallbackOwnerName, site.CallbackOwnerFile);
        if (owner == null || site.CallbackArgs.Count <= paramIndex)
            return null;

        // Map the callback argument back to an owner parameter: cb(p, n) -> n,
        // cb(p, n + 1) -> n, cb(p, (size_t)n) -> n.
        var cbArg = site.CallbackArgs[paramIndex].Trim();
        if (!TryMapCallbackArgToOwnerParam(cbArg, owner, out int ownerParamIndex))
            return null;

        int ownerCallbackParam = owner.Params.FindIndex(
            p => p.IsFunctionPointer && p.Name == site.CallbackParamName);

        var outerCalls = cache.GetCallSitesFor(owner);
        if (outerCalls.Count == 0) return null;

        var results = new List<NativeFlowPath>();

        foreach (var outer in outerCalls)
        {
            ct.ThrowIfCancellationRequested();
            if (outer.Args.Count <= ownerParamIndex) continue;

            // Only pair callers that actually passed this handler.
            if (ownerCallbackParam >= 0 &&
                outer.FuncPtrArgTargets.TryGetValue(ownerCallbackParam, out var boundTargets) &&
                !boundTargets.Contains(flow.Source.Function, StringComparer.Ordinal))
                continue;

            var outerArg = outer.Args[ownerParamIndex];
            if (!outerArg.Tainted || outerArg.Sources.Count == 0) continue;

            foreach (var src in outerArg.Sources)
            {
                var clone = CloneFlow(flow);
                clone.Source = src;
                clone.Caller = outer.CallerName;
                clone.CallerLine = outer.Line;

                var chain = new List<string>();
                if (outer.CallChain.Count > 0)
                    chain.AddRange(outer.CallChain);
                else
                    chain.Add(outer.CallerName);
                if (chain[^1] != owner.Name) chain.Add(owner.Name);
                if (chain[^1] != flow.Function) chain.Add(flow.Function);
                clone.CallChain = chain;

                var cbArgTrace = site.Args.Count > paramIndex
                    ? site.Args[paramIndex].Trace
                    : new List<NativeFlowStep>();
                clone.Steps = outerArg.Trace
                    .Concat(cbArgTrace)
                    .Concat(flow.Steps)
                    .Take(_options.MaxTraceSteps)
                    .ToList();

                clone.Reachable = outer.CallerReachable || flow.Reachable;
                clone.Confidence = Math.Clamp(flow.Confidence + 0.02f, 0.3f, 0.98f);
                clone.Severity = ComputeSeverity(clone, clone.DestinationCapacity);
                clone.Exploit = PocSynthesizer.Build(clone);

                var sub = ExpandFlow(clone, cache,
                    new HashSet<string>(visited, StringComparer.Ordinal), depth + 1, ct);
                results.AddRange(sub);
            }
        }

        return results;
    }

    private static bool TryMapCallbackArgToOwnerParam(
        string expression, FuncDef owner, out int paramIndex)
    {
        paramIndex = -1;

        var identifiers = Regex.Matches(expression, @"\b[A-Za-z_]\w*\b")
            .Select(m => m.Value)
            .Where(id => !IsTypeKeyword(id) && !ControlKeywords.Contains(id))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var ownerParams = identifiers
            .Where(id => owner.Params.Any(p => p.Name == id))
            .ToList();
        if (ownerParams.Count != 1) return false;

        var ownerParam = ownerParams[0];
        foreach (var id in identifiers)
        {
            if (id == ownerParam) continue;
            if (owner.Params.Any(p => p.Name == id)) return false;
            return false; // another variable/function in the expression
        }

        paramIndex = owner.Params.FindIndex(p => p.Name == ownerParam);
        return paramIndex >= 0;
    }

    private static NativeFlowPath CloneFlow(NativeFlowPath f) => new()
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

    private static string FlowSignature(NativeFlowPath f) =>
        $"{f.FilePath}|{f.SinkLine}|{f.SinkCall}|{f.Source.Key}|{f.FieldOrigin?.Key}|{f.CallerLine}|" +
        string.Join(">", f.CallChain);

    // ── Struct layout ───────────────────────────────────────────────────

    private static List<StructDef> ParseStructs(string[] lines, string filePath)
    {
        var result = new List<StructDef>();

        for (int i = 0; i < lines.Length; i++)
        {
            var header = lines[i].Trim();
            if (header.Length == 0 || header.StartsWith("#")) continue;

            int braceLine = i;
            int look = 0;
            while (!header.Contains('{') && look < 3 && i + look + 1 < lines.Length)
            {
                look++;
                header += " " + lines[i + look].Trim();
                braceLine = i + look;
            }

            var hm = Regex.Match(header,
                @"(?:typedef\s+)?(?<kind>struct|union)\s*(?<name>[A-Za-z_]\w*)?\s*\{",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (!hm.Success) continue;

            int end = FindBlockEnd(lines, braceLine);
            if (end < braceLine) continue;

            var name = hm.Groups["name"].Value;
            bool isTypedef = header.Contains("typedef", StringComparison.OrdinalIgnoreCase);
            string aliasName = "";
            if (isTypedef || name.Length == 0)
            {
                var alias = Regex.Match(lines[end].Trim(), @"\}\s*(?<alias>[A-Za-z_]\w*)",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (alias.Success) aliasName = alias.Groups["alias"].Value;
            }
            if (name.Length == 0) name = aliasName;
            if (name.Length == 0) continue;

            var sd = new StructDef
            {
                Name = name,
                FilePath = filePath,
                Packed = IsPackedStruct(lines, i, end)
            };
            bool isUnion = hm.Groups["kind"].Value.Equals("union", StringComparison.OrdinalIgnoreCase);

            long offset = 0;
            long maxSize = 0;
            int maxAlign = 1;

            var bodyLines = new List<string>();
            if (end == braceLine)
            {
                int open = header.IndexOf('{');
                int close = header.LastIndexOf('}');
                if (open >= 0 && close > open)
                    bodyLines.Add(header[(open + 1)..close]);
            }
            else
            {
                for (int j = braceLine + 1; j < end; j++)
                    bodyLines.Add(lines[j]);
            }

            foreach (var bodyLine in bodyLines)
            {
                var body = bodyLine.Trim();
                if (body.Length == 0 || body.StartsWith("#")) continue;
                if (body.StartsWith("struct") || body.StartsWith("union") || body.StartsWith("enum"))
                    continue;

                foreach (var decl in SplitTopLevel(body.TrimEnd(';'), ';'))
                {
                    var d = decl.Trim();
                    if (d.Length == 0 || d.StartsWith("}")) continue;
                    if (d.StartsWith("typedef", StringComparison.OrdinalIgnoreCase)) continue;

                    var fpField = Regex.Match(d,
                        @"\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\)",
                        RegexOptions.None, TimeSpan.FromMilliseconds(100));
                    if (fpField.Success)
                    {
                        int fpAlign = sd.Packed ? 1 : 8;
                        if (!sd.Packed)
                            offset = Align(offset, fpAlign);

                        var fp = new FieldDef
                        {
                            Name = fpField.Groups["name"].Value,
                            Type = d,
                            Offset = isUnion ? 0 : offset,
                            Size = 8,
                            IsFunctionPointer = true
                        };
                        sd.Fields[fp.Name] = fp;

                        if (isUnion)
                            maxSize = Math.Max(maxSize, fp.Size);
                        else
                            offset += fp.Size;
                        maxAlign = Math.Max(maxAlign, fpAlign);
                        continue;
                    }

                    var dm = Regex.Match(d,
                        @"^(?<type>(?:(?:const|volatile|struct|union|enum)\s+)*(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*(?:\s*\*+)?)\s+(?<decls>.+)$",
                        RegexOptions.None, TimeSpan.FromMilliseconds(100));
                    if (!dm.Success) continue;

                    var type = dm.Groups["type"].Value.Trim();
                    if (type.Contains("(*")) continue;

                    foreach (var rawDecl in SplitTopLevel(dm.Groups["decls"].Value, ','))
                    {
                        var fm = Regex.Match(rawDecl.Trim(),
                            @"^(?<name>[A-Za-z_]\w*)\s*(?:\[\s*(?<n>\d+)\s*\])?\s*(?::\s*\d+)?$",
                            RegexOptions.None, TimeSpan.FromMilliseconds(100));
                        if (!fm.Success) continue;

                        bool isArray = fm.Groups["n"].Success;
                        long arrayLength = isArray && long.TryParse(fm.Groups["n"].Value, out var n) ? n : 1;
                        int elementSize = SizeOfType(type, result);
                        int align = sd.Packed ? 1 : Math.Min(elementSize, 8);
                        if (align < 1) align = 1;

                        if (!sd.Packed)
                            offset = Align(offset, align);

                        var field = new FieldDef
                        {
                            Name = fm.Groups["name"].Value,
                            Type = type,
                            Offset = isUnion ? 0 : offset,
                            Size = elementSize * arrayLength,
                            IsArray = isArray,
                            ArrayLength = arrayLength
                        };
                        sd.Fields[field.Name] = field;

                        if (isUnion)
                            maxSize = Math.Max(maxSize, field.Size);
                        else
                            offset += field.Size;

                        maxAlign = Math.Max(maxAlign, align);
                    }
                }
            }

            sd.Size = isUnion
                ? maxSize
                : sd.Packed
                    ? offset
                    : Align(offset, maxAlign);
            result.Add(sd);

            // typedef struct hdr { ... } hdr_t; -> expose both names.
            if (isTypedef && aliasName.Length > 0 &&
                !aliasName.Equals(name, StringComparison.Ordinal))
            {
                result.Add(new StructDef
                {
                    Name = aliasName,
                    FilePath = filePath,
                    Packed = sd.Packed,
                    Size = sd.Size,
                    Fields = sd.Fields
                });
            }

            i = end;
        }

        return result;
    }

    private static bool IsPackedStruct(string[] lines, int start, int end)
    {
        for (int i = Math.Max(0, start - 3); i <= end && i < lines.Length; i++)
        {
            var l = lines[i];
            if (l.Contains("packed", StringComparison.OrdinalIgnoreCase)) return true;
            if (l.Contains("#pragma pack", StringComparison.OrdinalIgnoreCase) &&
                (l.Contains("(1)") || l.Contains("push, 1") || l.Contains("push,1")))
                return true;
        }
        return false;
    }

    private static long Align(long value, int alignment)
        => alignment <= 1 ? value : (value + alignment - 1) / alignment * alignment;

    private static int SizeOfType(string type, List<StructDef>? known)
    {
        var t = type.ToLowerInvariant();
        if (t.Contains('*')) return 8;
        if (t.Contains("char") || t.Contains("int8") || t.Contains("uint8") ||
            t.Contains("bool") || t.Contains("byte")) return 1;
        if (t.Contains("long long") || t.Contains("int64") || t.Contains("uint64") ||
            t.Contains("double") || t.Contains("size_t") || t.Contains("ssize_t")) return 8;
        if (t.Contains("short") || t.Contains("int16") || t.Contains("uint16")) return 2;
        if (t.Contains("dword")) return 4;
        if (t.Contains("word")) return 2;
        if (t.Contains("long")) return 8;
        if (t.Contains("int") || t.Contains("uint") || t.Contains("float")) return 4;

        if (known != null)
        {
            var structName = StructNameFromType(type);
            var sd = known.FirstOrDefault(x => x.Name.Equals(structName, StringComparison.Ordinal));
            if (sd != null) return (int)sd.Size;
        }

        return 8;
    }

    private static string StructNameFromType(string type)
    {
        var t = Regex.Replace(type, @"\b(const|volatile|static|register|struct|union|enum)\b", " ");
        t = t.Replace("*", " ").Replace("&", " ");
        t = Regex.Replace(t, @"\s+", " ").Trim();
        var parts = t.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? parts[^1] : "";
    }

    private static Dictionary<string, string> CollectVariableStructTypes(
        string[] lines, FuncDef fn, Dictionary<string, StructDef> structs)
    {        var map = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var p in fn.Params)
        {
            var structName = StructNameFromType(p.Type);
            if (structs.ContainsKey(structName))
                map[p.Name] = structName;
        }

        for (int i = fn.BodyStart; i <= fn.BodyEnd && i < lines.Length; i++)
        {
            var line = lines[i];
            foreach (Match m in Regex.Matches(line,
                         @"\b(?<type>[A-Za-z_]\w*)\s*\*+\s*(?<var>[A-Za-z_]\w*)",
                         RegexOptions.None, TimeSpan.FromMilliseconds(100)))
            {
                var type = m.Groups["type"].Value;
                if (structs.ContainsKey(type))
                    map[m.Groups["var"].Value] = type;
            }

            foreach (Match m in Regex.Matches(line,
                         @"\b(?<type>[A-Za-z_]\w*)\s+(?<var>[A-Za-z_]\w*)\s*(?:=|;|\[)",
                         RegexOptions.None, TimeSpan.FromMilliseconds(100)))
            {
                var type = m.Groups["type"].Value;
                if (structs.ContainsKey(type))
                    map[m.Groups["var"].Value] = type;
            }
        }

        return map;
    }

    private static HashSet<string> CollectUnsignedVars(string[] lines, FuncDef fn)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);

        foreach (var p in fn.Params)
        {
            if (p.IsUnsigned)
                set.Add(p.Name);
        }

        for (int i = fn.BodyStart; i <= fn.BodyEnd && i < lines.Length; i++)
        {
            foreach (Match m in Regex.Matches(lines[i],
                         @"\b(?<type>[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?)\s*\*?\s+(?<var>[A-Za-z_]\w*)",
                         RegexOptions.None, TimeSpan.FromMilliseconds(100)))
            {
                if (IsUnsignedType(m.Groups["type"].Value))
                    set.Add(m.Groups["var"].Value);
            }
        }

        return set;
    }

    private static HashSet<string> CollectPointerVars(string[] lines, FuncDef fn)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in fn.Params)
        {
            if (p.IsPointer || p.IsArray)
                set.Add(p.Name);
        }

        for (int i = fn.BodyStart; i <= fn.BodyEnd && i < lines.Length; i++)
        {
            foreach (Match m in Regex.Matches(lines[i],
                         @"\b[A-Za-z_]\w*\s*\*+\s*(?<var>[A-Za-z_]\w*)",
                         RegexOptions.None, TimeSpan.FromMilliseconds(100)))
            {
                set.Add(m.Groups["var"].Value);
            }
        }

        return set;
    }

    /// <summary>Find function-pointer local declarations such as void (*cb)(int).</summary>
    private static Dictionary<string, List<string>> CollectFunctionPointers(string[] lines, FuncDef fn)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        for (int i = fn.BodyStart + 1; i <= fn.BodyEnd && i < lines.Length; i++)
        {
            foreach (Match m in Regex.Matches(lines[i],
                         @"\b(?!if\b|for\b|while\b|return\b|switch\b|sizeof\b|typedef\b)[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\)",
                         RegexOptions.None, TimeSpan.FromMilliseconds(100)))
            {
                map[m.Groups["name"].Value] = new List<string>();
            }
        }

        return map;
    }

    private static void AttachFieldMetadata(
        NativeSourceRef source, AnalysisFrame frame, string baseName, string fieldName)
    {
        if (!frame.VarStructs.TryGetValue(baseName, out var structName)) return;
        if (!frame.Structs.TryGetValue(structName, out var sd)) return;
        if (!sd.Fields.TryGetValue(fieldName, out var field)) return;

        source.StructName = structName;
        source.FieldOffset = field.Offset;
        source.FieldSize = field.Size;
    }

    // ── Source sanitisation ─────────────────────────────────────────────

    /// <summary>Remove comments and mask string/char literal contents (keeps quotes).</summary>
    private static string[] SanitizeLines(string[] raw)
    {
        var result = new string[raw.Length];
        bool blockComment = false;

        for (int li = 0; li < raw.Length; li++)
        {
            var line = raw[li];
            var sb = new StringBuilder(line.Length);
            bool inString = false, inChar = false, escape = false;

            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                char next = i + 1 < line.Length ? line[i + 1] : '\0';

                if (blockComment)
                {
                    if (c == '*' && next == '/') { blockComment = false; i++; }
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
                if (c == '/' && next == '*') { blockComment = true; i++; continue; }
                if (c == '"') { inString = true; sb.Append('"'); continue; }
                if (c == '\'') { inChar = true; sb.Append('\''); continue; }

                sb.Append(c);
            }

            result[li] = sb.ToString();
        }

        return result;
    }

    // ── Function parsing ────────────────────────────────────────────────

    private static List<FuncDef> ParseFunctions(string[] lines, string filePath)
    {
        var funcs = new List<FuncDef>();

        for (int i = 0; i < lines.Length; i++)
        {
            var first = lines[i].Trim();
            if (first.Length == 0 || first.StartsWith("#")) continue;
            if (!first.Contains('(')) continue;

            // Accumulate a logical header until '{' or ';'
            var header = new StringBuilder();
            int j = i;
            bool sawSemicolon = false;
            int lookahead = 0;
            while (j < lines.Length && lookahead < 12)
            {
                var part = lines[j].Trim();
                if (part.Length > 0) header.Append(part).Append(' ');
                if (part.Contains(';') && !part.Contains('{')) { sawSemicolon = true; break; }
                if (part.Contains('{')) break;
                j++;
                lookahead++;
            }

            if (sawSemicolon || header.Length == 0) { i = j; continue; }

            var text = header.ToString().Trim();
            int brace = text.IndexOf('{');
            if (brace < 0) { i = j; continue; }
            var signature = text[..brace].Trim();

            if (signature.Contains("typedef")) { i = j; continue; }
            var firstWord = FirstWord(signature);
            if (ControlKeywords.Contains(firstWord) ||
                firstWord is "struct" or "class" or "union" or "enum" or "namespace" or "extern")
            {
                i = j;
                continue;
            }

            var m = SignatureRegex.Match(signature);
            if (!m.Success) { i = j; continue; }

            var name = m.Groups["name"].Value;
            if (name.Length == 0 || ControlKeywords.Contains(name)) { i = j; continue; }

            int bodyStart = j;
            int bodyEnd = FindBlockEnd(lines, bodyStart);
            if (bodyEnd < bodyStart) { i = j; continue; }

            var fn = new FuncDef
            {
                Name = name,
                FilePath = filePath,
                HeaderLine = i,
                BodyStart = bodyStart,
                BodyEnd = bodyEnd,
                IsStatic = Regex.IsMatch(signature, @"(^|\s)static\s", RegexOptions.IgnoreCase),
                IsEntry = EntryNameRegex.IsMatch(name)
            };

            fn.Params.AddRange(ParseParams(m.Groups["params"].Value));
            fn.IsVariadic = m.Groups["params"].Value.Contains("...", StringComparison.Ordinal);
            funcs.Add(fn);
            i = bodyEnd;
        }

        return funcs;
    }

    private static string FirstWord(string text)
    {
        int i = 0;
        while (i < text.Length && char.IsWhiteSpace(text[i])) i++;
        int start = i;
        while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '_')) i++;
        return text[start..i];
    }

    private static List<ParamDef> ParseParams(string text)
    {
        var result = new List<ParamDef>();
        if (string.IsNullOrWhiteSpace(text)) return result;
        if (text.Trim() == "void" || text.Trim() == "...") return result;

        foreach (var raw in SplitTopLevel(text, ','))
        {
            var p = raw.Trim();
            if (p.Length == 0 || p.StartsWith("...")) continue;
            if (p.Contains("(*"))
            {
                var fp = Regex.Match(p, @"\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\)",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (fp.Success)
                {
                    result.Add(new ParamDef
                    {
                        Name = fp.Groups["name"].Value,
                        Type = p,
                        IsPointer = true,
                        IsFunctionPointer = true
                    });
                }
                continue;
            }

            var m = ParamNameRegex.Match(p);
            if (!m.Success) continue;

            var name = m.Groups["name"].Value;
            if (name.Length == 0 || name is "void" or "const" or "struct") continue;

            var type = p[..m.Index].Trim();
            bool isPointer = type.Contains('*') || m.Groups["arr"].Success;
            bool isArray = m.Groups["arr"].Success;
            long? arraySize = null;
            if (isArray)
            {
                var digits = Regex.Match(m.Groups["arr"].Value, @"\d+");
                if (digits.Success && long.TryParse(digits.Value, out var size))
                    arraySize = size;
            }

            result.Add(new ParamDef
            {
                Name = name,
                Type = type,
                IsPointer = isPointer,
                IsArray = isArray,
                ArraySize = arraySize,
                IsUnsigned = IsUnsignedType(type),
                IsLengthLike = IsLengthName(name) || IsLengthType(type)
            });
        }

        return result;
    }

    private static int FindBlockEnd(string[] lines, int startLine)
    {
        int depth = 0;
        bool opened = false;

        for (int i = startLine; i < lines.Length; i++)
        {
            foreach (char c in lines[i])
            {
                if (c == '{') { depth++; opened = true; }
                else if (c == '}') depth--;
            }

            if (opened && depth <= 0) return i;
        }

        return Math.Min(startLine + 400, lines.Length - 1);
    }

    // ── Call graph / reachability ───────────────────────────────────────

    private static void BuildCallGraph(List<FuncDef> funcs, string[] lines)
    {
        var byName = funcs
            .GroupBy(f => f.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        foreach (var fn in funcs)
        {
            for (int i = fn.BodyStart; i <= fn.BodyEnd && i < lines.Length; i++)
            {
                foreach (Match m in CallRegex.Matches(lines[i]))
                {
                    var callee = m.Groups["name"].Value;
                    if (callee == fn.Name) continue;
                    if (ControlKeywords.Contains(callee)) continue;
                    if (byName.ContainsKey(callee))
                        fn.Callees.Add(callee);
                }
            }
        }
    }

    private static void ComputeReachability(List<FuncDef> funcs)
    {
        if (funcs.Count == 0) return;

        var byName = funcs
            .GroupBy(f => f.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        var entries = funcs.Where(f => f.IsEntry).ToList();
        if (entries.Count == 0)
            entries = funcs.Where(f => !f.IsStatic).ToList();
        if (entries.Count == 0)
            entries = funcs;

        var queue = new Queue<FuncDef>(entries);
        var seen = new HashSet<string>(entries.Select(f => f.Name), StringComparer.Ordinal);
        while (queue.Count > 0)
        {
            var fn = queue.Dequeue();
            fn.Reachable = true;
            foreach (var callee in fn.Callees)
            {
                if (byName.TryGetValue(callee, out var target) && seen.Add(target.Name))
                    queue.Enqueue(target);
            }
        }
    }

    // ── Function analysis ───────────────────────────────────────────────

    private AnalysisFrame CreateFrame(
        FuncDef fn, string[] lines, Dictionary<string, StructDef> structs,
        ProjectCache? project, Dictionary<string, long>? fileCaps)
    {
        var frame = new AnalysisFrame
        {
            Fn = fn,
            Project = project,
            Structs = structs,
            Caps = CollectCapacities(lines, fn)
        };

        foreach (var p in fn.Params)
        {
            if (p.ArraySize is long arraySize)
                frame.Caps[p.Name] = arraySize;
        }

        var globalCaps = project is null
            ? new Dictionary<string, long>(StringComparer.Ordinal)
            : new Dictionary<string, long>(project.GlobalCaps, StringComparer.Ordinal);
        if (fileCaps is not null)
        {
            foreach (var (name, size) in fileCaps)
                globalCaps[name] = size;
        }
        else if (project is null)
        {
            foreach (var (name, size) in ParseGlobalCapacities(lines))
                globalCaps[name] = size;
        }
        foreach (var (name, size) in globalCaps)
        {
            if (!frame.Caps.ContainsKey(name))
                frame.Caps[name] = size;
        }

        frame.VarStructs = CollectVariableStructTypes(lines, fn, structs);
        frame.PointerVars = CollectPointerVars(lines, fn);
        frame.UnsignedVars = CollectUnsignedVars(lines, fn);

        if (project != null)
        {
            foreach (var (name, target) in project.GlobalFuncPtrs)
                frame.FuncPtrs[name] = new List<string> { target };
            foreach (var name in project.FunctionsByName.Keys)
                frame.FunctionNames.Add(name);

            if (project.ParamFuncPtrBindings.TryGetValue(FuncKey(fn), out var paramBindings))
            {
                foreach (var (param, targets) in paramBindings)
                {
                    if (targets.Count > 0)
                        frame.FuncPtrs[param] = new List<string>(targets);
                }
            }
        }
        foreach (var (name, targets) in CollectFunctionPointers(lines, fn))
            frame.FuncPtrs[name] = targets;

        // A struct value (not a pointer) has a known size; useful for
        // memcpy(&m, data, sizeof(m)) and m.len access.
        foreach (var (varName, structName) in frame.VarStructs)
        {
            if (frame.PointerVars.Contains(varName)) continue;
            if (frame.Structs.TryGetValue(structName, out var sd) &&
                !frame.Caps.ContainsKey(varName))
                frame.Caps[varName] = sd.Size;
        }

        foreach (var p in fn.Params)
        {
            bool potentiallyExternal = !p.IsFunctionPointer &&
                                       (p.IsPointer || p.IsArray || p.IsLengthLike || fn.IsEntry);
            if (!potentiallyExternal) continue;

            var key = $"param:{fn.Name}:{p.Name}";
            var src = new NativeSourceRef
            {
                Key = key,
                Kind = NativeSourceKind.Parameter,
                Variable = p.Name,
                Function = fn.Name,
                FilePath = fn.FilePath,
                Line = fn.HeaderLine + 1,
                CodeLine = lines[fn.HeaderLine].Trim(),
                External = fn.Reachable
            };
            frame.Sources[key] = src;

            var v = new Val
            {
                Tainted = true,
                LengthLike = p.IsLengthLike,
                Expr = p.Name,
                Shape = p.Name,
                Bits = 64
            };
            v.Roots.Add(key);
            frame.Env[p.Name] = v;
        }

        return frame;
    }

    private void EmitCheckBypassFindings(
        string condition, string text, int line, AnalysisFrame frame, NativeAnalysisResult result)
    {
        if (frame.Project is null) return;

        foreach (var call in FindCalls(condition))
        {
            if (call.Name is null) continue;
            if (!frame.Project.UnsafeCheckFunctions.TryGetValue(call.Name, out var reason))
                continue;

            var source = ResolveCheckSource(call.Args, frame, line, text, call.Name);
            AddCheckBypassFlow(condition, text, line, frame, result, source, reason);
        }

        if (Regex.IsMatch(condition, @"(<=|>=|<|>|==|!=)") &&
            ContainsUnsafeUnsignedArithmetic(condition, frame))
        {
            var source = ResolveCheckSource(
                new List<string> { condition }, frame, line, text, "check");
            AddCheckBypassFlow(condition, text, line, frame, result, source,
                "bounds check uses unsigned addition/subtraction/multiplication that may wrap");
        }
    }

    private static bool ContainsUnsafeUnsignedArithmetic(string condition, AnalysisFrame frame)
    {
        var clean = Regex.Replace(condition, @"(\+\+|--|->)", " ");

        if (!Regex.IsMatch(clean, @"[+\-*]|<<"))
            return false;

        foreach (Match m in Regex.Matches(clean, @"\b[A-Za-z_]\w*\b"))
        {
            var id = m.Value;
            if (frame.UnsignedVars.Contains(id)) return true;
            if (frame.Env.TryGetValue(id, out var v) &&
                (v.Tainted || v.HasMulOrShift || v.HasCastDown))
                return true;
        }

        return false;
    }

    private NativeSourceRef ResolveCheckSource(
        IReadOnlyList<string> args, AnalysisFrame frame, int line, string text, string label)
    {
        foreach (var arg in args)
        {
            var v = Eval(arg, frame, line, text);
            foreach (var root in v.Roots)
            {
                if (frame.Sources.TryGetValue(root, out var src))
                    return src;
            }
        }

        var variable = args.Count > 0
            ? ExtractLastIdentifier(args[0]) ?? label
            : label;

        var created = EnsureSource(frame.Sources, frame.Fn,
            $"check:{frame.Fn.Name}:{label}:{line}",
            NativeSourceKind.Unknown, variable, line, text);
        created.External = frame.Fn.Params.Any(p => p.Name == variable);
        return created;
    }

    private void AddCheckBypassFlow(
        string condition, string text, int line, AnalysisFrame frame,
        NativeAnalysisResult result, NativeSourceRef source, string reason)
    {
        if (result.Flows.Any(f =>
                f.SinkKind == NativeSinkKind.BoundsCheckBypass &&
                f.SinkLine == line + 1 &&
                f.SizeExpression == condition))
            return;

        var flow = new NativeFlowPath
        {
            FilePath = frame.Fn.FilePath,
            Function = frame.Fn.Name,
            SinkLine = line + 1,
            SinkCall = text.Trim(),
            SinkKind = NativeSinkKind.BoundsCheckBypass,
            SinkRole = "check",
            SizeExpression = condition,
            Destination = "",
            Source = source,
            Reachable = frame.Fn.Reachable,
            Confidence = 0.62f,
            Guards = new List<NativeGuard>
            {
                new()
                {
                    Line = line + 1,
                    Condition = condition,
                    BypassRisk = true,
                    BypassReason = reason
                }
            }
        };

        flow.Severity = ComputeSeverity(flow, null);
        flow.Exploit = PocSynthesizer.Build(flow);
        result.Flows.Add(flow);
    }

    private void ProcessStatementBody(
        string text, int line, AnalysisFrame frame,
        List<GuardRec> earlyGuards, List<GuardRec> blockGuards,
        List<GuardRec> asserts, int depth, NativeAnalysisResult result)
    {
        if (text.Length == 0) return;

        RecordCallSites(text, line, frame, frame.Project);
        var guards = earlyGuards.Concat(blockGuards).ToList();
        HandleAssignment(text, line, frame, guards);
        InspectSourceCalls(text, line, frame);
        InspectSinks(text, line, frame, guards, asserts, depth, result);
        InspectArrayIndexes(text, line, frame, guards, asserts, depth, result);
    }

    private void AnalyzeFunction(
        FuncDef fn, string[] lines, Dictionary<string, StructDef> structs,
        NativeAnalysisResult result, ProjectCache? project,
        Dictionary<string, long>? fileCaps = null)
    {
        var frame = CreateFrame(fn, lines, structs, project, fileCaps);

        var earlyGuards = new List<GuardRec>();
        var blockGuards = new List<GuardRec>();
        var asserts = new List<GuardRec>();

        var statements = ReadStatements(lines, fn.BodyStart, fn.BodyEnd);
        int depth = 0;

        for (int si = 0; si < statements.Count; si++)
        {
            if (result.Flows.Count >= _options.MaxSinksPerFile * _options.MaxFlowsPerSink)
                return;

            var st = statements[si];
            int line = st.Line;
            var text = st.Text.Trim();
            if (text.Length == 0) continue;

            // Consume leading closing braces and pop their guard scopes.
            while (text.StartsWith("}"))
            {
                depth = Math.Max(0, depth - 1);
                blockGuards.RemoveAll(g => g.Depth > depth);
                text = text[1..].TrimStart();
            }
            if (text.Length == 0) continue;

            // Record calls to project functions with the current taint state.
            RecordCallSites(text, line, frame, project);

            if (text.StartsWith("else if"))
                text = text[5..].Trim();
            else if (text.StartsWith("else"))
            {
                var elseBody = text[4..].Trim();
                if (elseBody.Length > 0 && !elseBody.StartsWith("{"))
                    ProcessStatementBody(elseBody, line, frame, earlyGuards, blockGuards,
                        asserts, depth, result);
                if (text.Contains('{')) depth++;
                continue;
            }

            if (text.StartsWith("assert"))
            {
                var cond = ExtractCondition(text, "assert");
                if (cond != null)
                {
                    foreach (var g in ParseGuards(cond, earlyExit: false, line, text, assert: true))
                        asserts.Add(new GuardRec { Public = g, Depth = depth, PositiveScope = true });
                }
                continue;
            }

            if (text.StartsWith("if"))
            {
                var cond = ExtractCondition(text, "if");
                if (cond != null)
                {
                    EmitCheckBypassFindings(cond, text, line, frame, result);
                    int close = FindConditionClose(text, "if");
                    var rest = close >= 0 && close + 1 < text.Length
                        ? text[(close + 1)..].Trim()
                        : "";

                    bool opens = text.Contains('{');
                    bool earlyExit = IsEarlyExit(rest, statements, si);

                    if (earlyExit)
                    {
                        foreach (var g in ParseGuards(cond, earlyExit: true, line, text, assert: false))
                        {
                            g.EarlyExit = true;
                            earlyGuards.Add(new GuardRec
                            {
                                Public = g,
                                Depth = depth,
                                PositiveScope = true
                            });
                        }
                    }
                    else if (opens)
                    {
                        var guards = ParseGuards(cond, earlyExit: false, line, text, assert: false);
                        if (guards.Count > 0)
                        {
                            depth++;
                            foreach (var g in guards)
                                blockGuards.Add(new GuardRec
                                {
                                    Public = g,
                                    Depth = depth,
                                    PositiveScope = true
                                });
                            continue;
                        }
                    }
                }

                if (text.Contains('{')) depth++;

                // Single-statement body: if (cond) memcpy(...);
                int ifClose = FindConditionClose(text, "if");
                var ifBody = ifClose >= 0 && ifClose + 1 < text.Length
                    ? text[(ifClose + 1)..].Trim()
                    : "";
                if (ifBody.Length > 0 && !ifBody.StartsWith("{"))
                {
                    ProcessStatementBody(ifBody, line, frame, earlyGuards, blockGuards,
                        asserts, depth, result);
                }
                continue;
            }

            if (text.StartsWith("for") || text.StartsWith("while") || text.StartsWith("switch") ||
                text.StartsWith("do"))
            {
                HandleLoop(text, line, frame, depth, blockGuards);

                string? loopKeyword = text.StartsWith("for") ? "for" :
                    text.StartsWith("while") ? "while" : null;
                if (loopKeyword != null)
                {
                    var loopCondition = ExtractCondition(text, loopKeyword);
                    if (loopCondition != null)
                    {
                        var condition = loopCondition;
                        if (loopKeyword == "for")
                        {
                            var parts = SplitTopLevel(loopCondition, ';');
                            if (parts.Count >= 2)
                                condition = parts[1].Trim();
                        }
                        EmitCheckBypassFindings(condition, text, line, frame, result);
                    }
                }

                if (text.Contains('{'))
                {
                    depth++;
                    continue;
                }

                // Single-statement loop body: for (...) memcpy(...);
                string? keyword = loopKeyword;
                if (keyword != null)
                {
                    int close = FindConditionClose(text, keyword);
                    var body = close >= 0 && close + 1 < text.Length
                        ? text[(close + 1)..].Trim()
                        : "";
                    if (body.Length > 0)
                    {
                        ProcessStatementBody(body, line, frame, earlyGuards, blockGuards,
                            asserts, depth, result);
                    }
                }
                continue;
            }

            // Regular statement: update net braces then inspect.
            int opensCount = text.Count(c => c == '{');
            int closesCount = text.Count(c => c == '}');
            depth = Math.Max(0, depth + opensCount - closesCount);
            if (closesCount > 0)
                blockGuards.RemoveAll(g => g.Depth > depth);

            var activeGuards = earlyGuards.Concat(blockGuards).ToList();
            HandleAssignment(text, line, frame, activeGuards);
            InspectSourceCalls(text, line, frame);
            InspectSinks(text, line, frame, activeGuards, asserts, depth, result);
            InspectArrayIndexes(text, line, frame, activeGuards, asserts, depth, result);
        }
    }

    private bool IsEarlyExit(string rest, List<Statement> statements, int index)
    {
        if (rest.Length == 0) return false;
        if (ContainsExit(rest)) return true;

        if (rest.StartsWith("{"))
        {
            // Look at the statements inside the block: any exit before the
            // matching close brace makes this an early-exit guard.
            for (int i = index + 1; i < statements.Count && i < index + 6; i++)
            {
                var next = statements[i].Text.Trim();
                if (next.Length == 0) continue;
                if (next.StartsWith("}")) return false;
                if (ContainsExit(next)) return true;
            }
        }

        return false;
    }

    private static bool ContainsExit(string text)
    {
        return Regex.IsMatch(text,
            @"\b(?:return|goto|break|continue|exit|abort|longjmp|throw)\b",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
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

    private void HandleLoop(
        string text, int line, AnalysisFrame frame, int depth, List<GuardRec> blockGuards)
    {
        var inner = ExtractCondition(text, text.StartsWith("for") ? "for" : text.StartsWith("while") ? "while" : "switch");
        if (inner == null) return;

        if (text.StartsWith("for"))
        {
            var parts = SplitTopLevel(inner, ';');
            if (parts.Count >= 2)
            {
                // init: int i = 0  -> constant
                var init = parts[0];
                int eq = init.IndexOf('=');
                if (eq > 0)
                {
                    var name = ExtractLastIdentifier(init[..eq]);
                    if (name != null && TryEvalConst(init[(eq + 1)..], frame.Caps, frame.Env, out var initVal))
                        frame.Env[name] = new Val { Const = initVal, Expr = name, Shape = name, Bits = 64 };
                }

                var cond = parts[1].Trim();
                TryBindLoopVariable(cond, frame, line, text, depth, blockGuards);
            }
        }
        else if (text.StartsWith("while"))
        {
            TryBindLoopVariable(inner, frame, line, text, depth, blockGuards);
        }
    }

    private void TryBindLoopVariable(
        string cond, AnalysisFrame frame, int line, string text,
        int depth, List<GuardRec> blockGuards)
    {
        var m = Regex.Match(cond,
            @"^(?<var>[A-Za-z_]\w*)\s*(?<op><=|>=|<|>)\s*(?<bound>.+)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (!m.Success) return;

        var varName = m.Groups["var"].Value;
        var bound = m.Groups["bound"].Value.Trim();
        var boundVal = Eval(bound, frame, line, text);

        if (boundVal.Tainted)
        {
            var v = new Val
            {
                Tainted = true,
                LengthLike = true,
                Expr = varName,
                Shape = varName,
                Bits = 64
            };
            v.MergeFrom(boundVal);
            v.Expr = varName;
            v.Shape = varName;
            v.Trace.Add(new NativeFlowStep
            {
                Line = line,
                CodeLine = text,
                Kind = "flow",
                Variable = varName
            });
            frame.Env[varName] = v;

            var op = m.Groups["op"].Value;
            var guard = new NativeGuard
            {
                Line = line,
                Condition = cond,
                Variable = varName,
                Operator = op,
                Bound = bound
            };
            blockGuards.Add(new GuardRec
            {
                Public = guard,
                Depth = depth + 1,
                PositiveScope = true
            });
        }
    }

    // ── Assignment handling ─────────────────────────────────────────────

    private void HandleAssignment(
        string text, int line, AnalysisFrame frame, List<GuardRec> guards)
    {
        if (!TryParseAssignment(text, out var lhs, out var op, out var rhs))
            return;

        var fpDeclaration = Regex.Match(lhs,
            @"\(\s*\*\s*(?<name>[A-Za-z_]\w*)\s*\)",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        var target = fpDeclaration.Success
            ? fpDeclaration.Groups["name"].Value
            : ExtractLastIdentifier(lhs);
        if (target == null) return;

        var value = Eval(rhs, frame, line, text);
        value.Shape = rhs.Trim();

        // Narrow declaration truncation: uint16_t size = width * height;
        if (value.Tainted && !lhs.Contains('*'))
        {
            var narrow = Regex.Match(lhs,
                @"\b(?<type>uint8_t|int8_t|uint16_t|int16_t|unsigned\s+char|signed\s+char|unsigned\s+short|short|char)\b",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (narrow.Success)
            {
                value.HasCastDown = true;
                value.Shape = $"({narrow.Groups["type"].Value})({rhs.Trim()})";
            }
        }

        // Remember the symbolic allocation size for this buffer.
        var allocCall = FindCalls(rhs).FirstOrDefault(c =>
            c.Name is not null &&
            (c.Name.Equals("malloc", StringComparison.OrdinalIgnoreCase) ||
             c.Name.Equals("calloc", StringComparison.OrdinalIgnoreCase) ||
             c.Name.Equals("realloc", StringComparison.OrdinalIgnoreCase) ||
             c.Name.Equals("alloca", StringComparison.OrdinalIgnoreCase)));

        if (allocCall.Name is not null)
        {
            string? allocExpr = null;
            if (allocCall.Name.Equals("malloc", StringComparison.OrdinalIgnoreCase) ||
                allocCall.Name.Equals("alloca", StringComparison.OrdinalIgnoreCase))
            {
                if (allocCall.Args.Count > 0) allocExpr = allocCall.Args[0];
            }
            else if (allocCall.Name.Equals("calloc", StringComparison.OrdinalIgnoreCase))
            {
                if (allocCall.Args.Count > 1)
                    allocExpr = $"({allocCall.Args[0]})*({allocCall.Args[1]})";
            }
            else if (allocCall.Name.Equals("realloc", StringComparison.OrdinalIgnoreCase))
            {
                if (allocCall.Args.Count > 1) allocExpr = allocCall.Args[1];
            }

            if (!string.IsNullOrWhiteSpace(allocExpr))
                frame.SymbolicCaps[target] = NormalizeSizeExpression(allocExpr, frame);
        }

        // Function pointer assignment: cb = handler; &handler; ops->read = handler;
        if (frame.FunctionNames.Count > 0)
        {
            var rhsName = Regex.Match(rhs.Trim(),
                @"^(?:&\s*)?(?<name>[A-Za-z_]\w*)$",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (rhsName.Success &&
                frame.FunctionNames.Contains(rhsName.Groups["name"].Value))
            {
                var targetName = rhsName.Groups["name"].Value;
                var fieldAssign = FieldAccessRegex.Match(lhs);
                var tableAssign = Regex.Match(lhs,
                    @"^(?<name>[A-Za-z_]\w*)\s*\[\s*(?<idx>\d+)\s*\]$",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));

                if (fpDeclaration.Success || frame.FuncPtrs.ContainsKey(target))
                {
                    frame.FuncPtrs[target] = new List<string> { targetName };
                }
                else if (fieldAssign.Success)
                {
                    frame.FuncPtrs[fieldAssign.Groups["field"].Value] =
                        new List<string> { targetName };
                }
                else if (tableAssign.Success)
                {
                    var tableName = tableAssign.Groups["name"].Value;
                    if (long.TryParse(tableAssign.Groups["idx"].Value, out var tableIndex))
                    {
                        if (!frame.TablePtrs.TryGetValue(tableName, out var table))
                            frame.TablePtrs[tableName] = table = new Dictionary<long, string>();
                        table[tableIndex] = targetName;
                    }
                    else
                    {
                        if (!frame.TableWildcard.TryGetValue(tableName, out var wildcard))
                            frame.TableWildcard[tableName] = wildcard = new List<string>();
                        if (!wildcard.Contains(targetName, StringComparer.Ordinal))
                            wildcard.Add(targetName);
                    }
                }
            }
        }

        if (op != "=")
        {
            if (frame.Env.TryGetValue(target, out var existing))
                value.MergeFrom(existing);

            if (op is "*=" or "<<=")
                value.HasMulOrShift = value.Tainted;
        }

        // read()/recv()/fread() fill the target buffer with attacker data.
        var call = FindSingleCall(rhs);
        if (call.Name != null && SourceCalls.Contains(call.Name))
        {
            var src = EnsureSource(frame.Sources, frame.Fn, $"read:{frame.Fn.Name}:{call.Name}:{line}",
                NativeSourceKind.ReadCall, call.Name, line, text);
            value.Tainted = true;
            value.Roots.Add(src.Key);
            value.SelfDescribing = true;
        }

        if (value.Tainted)
        {
            value.Expr = target;
            value.Trace.Add(new NativeFlowStep
            {
                Line = line,
                CodeLine = text,
                Kind = value.HasCastDown ? "cast" : value.HasMulOrShift ? "arithmetic" : "flow",
                Variable = target
            });
            TrimTrace(value.Trace);
        }

        frame.Env[target] = value;

        // Also expose struct-field assignments under their field name for
        // guard matching (len = hdr->len is already handled above).
        var field = FieldAccessRegex.Match(lhs);
        if (field.Success)
            frame.Env[field.Groups["field"].Value] = value;
    }

    private void InspectSourceCalls(string text, int line, AnalysisFrame frame)
    {
        foreach (var call in FindCalls(text))
        {
            if (call.Name is null || !SourceCalls.Contains(call.Name)) continue;

            // Copies propagate taint from the source argument into the destination.
            if (call.Name is "memcpy" or "memmove" or "strcpy" or "strncpy" or "strncat")
            {
                if (call.Args.Count < 2) continue;
                var srcVal = Eval(call.Args[1], frame, line, text);
                if (!srcVal.Tainted) continue;
                var copyDst = ExtractLastIdentifier(call.Args[0]);
                if (copyDst == null) continue;

                if (!frame.Env.TryGetValue(copyDst, out var copyVal))
                    copyVal = new Val { Expr = copyDst, Bits = 64 };

                copyVal.Tainted = true;
                copyVal.SelfDescribing |= srcVal.SelfDescribing;
                copyVal.Roots.UnionWith(srcVal.Roots);
                copyVal.Trace.Add(new NativeFlowStep
                {
                    Line = line,
                    CodeLine = text,
                    Kind = "call",
                    Variable = copyDst
                });
                TrimTrace(copyVal.Trace);
                frame.Env[copyDst] = copyVal;
                continue;
            }

            int bufferIndex = call.Name.ToLowerInvariant() switch
            {
                "read" or "pread" or "recv" or "recvfrom" or "recvmsg" or "copy_from_user" => 1,
                "fread" or "fgets" or "gets" or "scanf" => 0,
                _ => -1
            };
            if (bufferIndex < 0 || bufferIndex >= call.Args.Count) continue;

            var buffer = ExtractLastIdentifier(call.Args[bufferIndex]);
            if (buffer == null) continue;

            var src = EnsureSource(frame.Sources, frame.Fn, $"read:{frame.Fn.Name}:{call.Name}:{line}",
                NativeSourceKind.ReadCall, call.Name, line, text);

            if (!frame.Env.TryGetValue(buffer, out var v))
                v = new Val { Expr = buffer, Bits = 64 };

            v.Tainted = true;
            v.SelfDescribing = true;
            v.Roots.Add(src.Key);
            v.Trace.Add(new NativeFlowStep
            {
                Line = line,
                CodeLine = text,
                Kind = "call",
                Variable = buffer
            });
            TrimTrace(v.Trace);
            frame.Env[buffer] = v;
        }
    }

    // ── Expression evaluation ───────────────────────────────────────────

    private Val Eval(string rawExpr, AnalysisFrame frame, int line, string code)
    {
        var v = new Val { Expr = rawExpr.Trim() };
        if (v.Expr.Length == 0) return v;

        var expr = StripOuterParens(v.Expr);

        // Cast prefix: (uint32_t)value
        var cast = CastPrefixRegex.Match(expr);
        if (cast.Success)
        {
            var inner = Eval(cast.Groups["rest"].Value, frame, line, code);
            int targetBits = BitsForType(cast.Groups["type"].Value);
            bool targetSigned = !cast.Groups["type"].Value.Contains("unsigned", StringComparison.OrdinalIgnoreCase) &&
                                !cast.Groups["type"].Value.StartsWith('u');

            inner.Bits = targetBits;
            inner.Signed = targetSigned;
            if (inner.Tainted && targetBits < 64)
                inner.HasCastDown = true;
            inner.Expr = rawExpr.Trim();
            inner.Shape = expr;
            return inner;
        }

        // Entire expression is a function call.
        var singleCall = FindSingleCall(expr);
        if (singleCall.Name != null)
        {
            var ret = EvalReturningCall(singleCall, frame, line, code);
            if (ret != null) return ret;
        }

        // Constant folding (also replaces sizeof with numeric literals).
        if (TryEvalConst(expr, frame.Caps, frame.Env, out var constVal))
        {
            v.Const = constVal;
            return v;
        }

        // Struct field access: hdr->len / hdr.len
        var fieldBases = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match fm in FieldAccessRegex.Matches(expr))
        {
            var baseName = fm.Groups["base"].Value;
            var fieldName = fm.Groups["field"].Value;
            var fieldExpr = fm.Value.Trim();
            fieldBases.Add(baseName);

            if (frame.Env.TryGetValue(baseName, out var baseVal))
            {
                v.MergeFrom(baseVal);
                v.Shape = fieldExpr;
                if (IsLengthName(fieldName))
                {
                    v.LengthLike = true;
                    v.SelfDescribing = true;

                    // A length field read from tainted input is a self-describing
                    // size: make it the flow source so multiple fields yield
                    // multiple distinct paths.
                    if (frame.Fn != null && baseVal.Tainted)
                    {
                        var src = EnsureSource(frame.Sources, frame.Fn, $"field:{frame.Fn.Name}:{fieldExpr}",
                            NativeSourceKind.StructField, fieldExpr, line, code);
                        AttachFieldMetadata(src, frame, baseName, fieldName);
                        foreach (var root in baseVal.Roots)
                        {
                            if (frame.Sources.TryGetValue(root, out var under) && !ReferenceEquals(under, src))
                                src.UnderlyingSources.Add(under);
                        }
                        v.Roots.Clear();
                        v.Roots.Add(src.Key);
                        v.Trace.Add(new NativeFlowStep
                        {
                            Line = line,
                            CodeLine = code,
                            Kind = "flow",
                            Variable = fieldExpr
                        });
                    }
                }
                continue;
            }

            // Pointer parameter that was never assigned: treat the field as a
            // self-describing length read straight from attacker data.
            if (frame.Fn != null && frame.Fn.Params.Any(p => p.Name == baseName && (p.IsPointer || p.IsArray)))
            {
                var src = EnsureSource(frame.Sources, frame.Fn, $"field:{frame.Fn.Name}:{fieldExpr}",
                    NativeSourceKind.StructField, fieldExpr, line, code);
                AttachFieldMetadata(src, frame, baseName, fieldName);
                var paramKey = $"param:{frame.Fn.Name}:{baseName}";
                if (frame.Sources.TryGetValue(paramKey, out var paramSource) &&
                    !ReferenceEquals(paramSource, src))
                    src.UnderlyingSources.Add(paramSource);
                v.Tainted = true;
                v.SelfDescribing = true;
                v.LengthLike = IsLengthName(fieldName);
                v.Shape = fieldExpr;
                v.Roots.Add(src.Key);
                v.Trace.Add(new NativeFlowStep
                {
                    Line = line,
                    CodeLine = code,
                    Kind = "flow",
                    Variable = fieldExpr
                });
            }
        }

        // Index access: buf[i]
        foreach (Match im in IndexAccessRegex.Matches(expr))
        {
            var baseName = im.Groups["base"].Value;
            if (frame.Env.TryGetValue(baseName, out var baseVal))
                v.MergeFrom(baseVal);

            var idx = Eval(im.Groups["index"].Value, frame, line, code);
            if (idx.Tainted)
            {
                v.Tainted = true;
                v.Roots.UnionWith(idx.Roots);
                v.LengthLike |= idx.LengthLike;
            }
        }

        // Free identifiers.
        foreach (Match idm in IdentRegex.Matches(expr))
        {
            var id = idm.Value;
            if (ControlKeywords.Contains(id)) continue;
            if (IsTypeKeyword(id)) continue;
            if (fieldBases.Contains(id)) continue;
            if (frame.Env.TryGetValue(id, out var ev))
                v.MergeFrom(ev);
        }

        // argv / environment.
        if (frame.Fn != null && Regex.IsMatch(expr, @"\bargv\s*\[", RegexOptions.None, TimeSpan.FromMilliseconds(100)))
        {
            var src = EnsureSource(frame.Sources, frame.Fn, $"argv:{frame.Fn.Name}", NativeSourceKind.Argv,
                "argv", line, code);
            v.Tainted = true;
            v.Roots.Clear();
            v.Roots.Add(src.Key);
        }

        if (ContainsMulOrShift(expr) && v.Tainted)
            v.HasMulOrShift = true;

        if (v.Tainted)
        {
            v.Expr = rawExpr.Trim();

            var simple = Regex.IsMatch(expr, @"^[A-Za-z_]\w*$") ||
                         Regex.IsMatch(expr, @"^[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)+$");
            if (!simple)
                v.Shape = expr;
            else if (v.Shape.Length == 0)
                v.Shape = expr;
            TrimTrace(v.Trace);
        }

        return v;
    }

    private Val? EvalReturningCall(
        (string? Name, List<string> Args) call, AnalysisFrame frame, int line, string code)
    {
        if (call.Name == null) return null;

        // Project function return summary: propagate taint from the caller's
        // arguments according to what the callee actually returns.
        if (frame.Project != null &&
            frame.Project.FunctionsByName.ContainsKey(call.Name))
        {
            var visible = frame.Project.GetVisibleFunctions(frame.Fn.FilePath, call.Name);
            var summaries = new List<ReturnSummary>();
            foreach (var target in visible)
            {
                if (frame.Project.ReturnSummaries.TryGetValue(FuncKey(target), out var summary))
                    summaries.Add(summary);
            }

            if (summaries.Count > 0)
            {
                var result = new Val
                {
                    Tainted = false,
                    Expr = call.Name,
                    Shape = call.Name,
                    Bits = 64
                };

                foreach (var summary in summaries)
                {
                    if (!summary.Tainted) continue;
                    result.Tainted = true;
                    result.LengthLike |= summary.LengthLike;
                    result.SelfDescribing |= summary.SelfDescribing;
                    result.HasMulOrShift |= summary.HasMulOrShift;
                    result.HasCastDown |= summary.HasCastDown;

                    foreach (var index in summary.ParamIndices)
                    {
                        if (index < call.Args.Count)
                            result.MergeFrom(Eval(call.Args[index], frame, line, code));
                    }

                    foreach (var src in summary.DirectSources)
                    {
                        frame.Sources[src.Key] = src;
                        result.Roots.Add(src.Key);
                    }

                    result.Trace.AddRange(summary.Trace);
                }

                result.Expr = call.Name;
                result.Shape = call.Name;
                TrimTrace(result.Trace);
                return result;
            }
        }

        if (call.Name.Equals("sizeof", StringComparison.OrdinalIgnoreCase))
        {
            var inner = call.Args.Count > 0 ? call.Args[0].Trim() : "";
            if (frame.Caps.TryGetValue(inner, out var cap))
                return new Val { Const = cap, Expr = $"sizeof({inner})", Bits = 64 };
            return new Val { Expr = $"sizeof({inner})", Bits = 64 };
        }

        if (call.Name is "min" or "max" or "MIN" or "MAX" or "clamp" or "CLAMP")
        {
            var result = new Val { Expr = call.Name, Shape = call.Name, Bits = 64 };
            foreach (var arg in call.Args)
                result.MergeFrom(Eval(arg, frame, line, code));
            result.Clamped = true;
            result.Shape = call.Name;
            return result;
        }

        if (TaintReturningCalls.Contains(call.Name))
        {
            var result = new Val { Tainted = false, Expr = call.Name, Shape = call.Name, Bits = 32 };
            if (call.Args.Count > 0)
                result.MergeFrom(Eval(call.Args[0], frame, line, code));
            result.Tainted = true;
            result.LengthLike = true;
            result.SelfDescribing = true;
            result.Shape = call.Name;
            if (result.Roots.Count == 0 && frame.Fn != null)
            {
                var src = EnsureSource(frame.Sources, frame.Fn, $"field:{frame.Fn.Name}:{call.Name}:{line}",
                    NativeSourceKind.ReadCall, call.Name, line, code);
                result.Roots.Add(src.Key);
            }
            return result;
        }

        if (SourceCalls.Contains(call.Name))
        {
            var result = new Val { Tainted = true, Expr = call.Name, Shape = call.Name, Bits = 64, SelfDescribing = true };
            if (frame.Fn != null)
            {
                var src = EnsureSource(frame.Sources, frame.Fn, $"read:{frame.Fn.Name}:{call.Name}:{line}",
                    NativeSourceKind.ReadCall, call.Name, line, code);
                result.Roots.Add(src.Key);
            }
            return result;
        }

        return null;
    }

    // ── Sink inspection ─────────────────────────────────────────────────

    private void InspectSinks(
        string text, int line, AnalysisFrame frame,
        List<GuardRec> guards, List<GuardRec> asserts, int depth, NativeAnalysisResult result)
    {
        foreach (var call in FindCalls(text))
        {
            if (call.Name is null || NonSinkCalls.Contains(call.Name)) continue;
            if (!SinkSpecs.TryGetValue(call.Name, out var spec)) continue;
            if (result.Flows.Count >= _options.MaxSinksPerFile * _options.MaxFlowsPerSink) return;

            InspectSinkCall(call, spec, line, text, frame, guards, asserts, depth, result);
        }
    }

    private void InspectSinkCall(
        (string? Name, List<string> Args) call, SinkSpec spec, int line, string text,
        AnalysisFrame frame, List<GuardRec> guards, List<GuardRec> asserts,
        int depth, NativeAnalysisResult result)
    {
        var args = call.Args;
        if (args.Count == 0) return;

        string dstExpr = spec.DstIndex >= 0 && spec.DstIndex < args.Count ? args[spec.DstIndex].Trim() : "";
        string dstBase = ExtractBaseIdentifier(dstExpr) ?? dstExpr;
        var fieldAccess = FieldAccessRegex.Match(dstExpr);
        string dstLabel = fieldAccess.Success ? fieldAccess.Value.Trim() : dstBase;
        long? capacity = ResolveDestinationCapacity(dstExpr, dstBase, frame);

        // sprintf/vsprintf/asprintf: format string in attacker hands.
        if (spec.FormatIndex >= 0 && spec.FormatIndex < args.Count)
        {
            var fmt = Eval(args[spec.FormatIndex], frame, line, text);
            if (fmt.Tainted)
            {
                EmitFlows(spec.Kind, dstLabel, dstBase, capacity, fmt, "format", "unbounded", line, text,
                    frame, guards, asserts, depth, result, integerWrap: false);
                return;
            }
        }

        if (spec.Kind == NativeSinkKind.UnboundedCopy)
        {
            var srcExpr = spec.SrcIndex >= 0 && spec.SrcIndex < args.Count ? args[spec.SrcIndex].Trim() : "";
            var src = spec.SrcIndex >= 0
                ? Eval(srcExpr, frame, line, text)
                : new Val { Tainted = true, Expr = "stdin", Bits = 64, SelfDescribing = true };

            if (call.Name?.Equals("gets", StringComparison.OrdinalIgnoreCase) == true)
            {
                src = new Val { Tainted = true, Expr = "stdin", Bits = 64, SelfDescribing = true };
                var stdinSrc = EnsureSource(frame.Sources, frame.Fn, $"stdin:{frame.Fn.Name}:{line}",
                    NativeSourceKind.Stdin, "stdin", line, text);
                src.Roots.Add(stdinSrc.Key);
            }

            if (!src.Tainted) return;
            EmitFlows(spec.Kind, dstLabel, dstBase, capacity, src, "src", "unbounded", line, text,
                frame, guards, asserts, depth, result, integerWrap: false);
            return;
        }

        if (spec.Kind == NativeSinkKind.Allocation)
        {
            Val size;
            if (spec.SizeIndex2 >= 0 && spec.SizeIndex2 < args.Count && spec.SizeIndex >= 0)
            {
                var a = Eval(args[spec.SizeIndex], frame, line, text);
                var b = Eval(args[spec.SizeIndex2], frame, line, text);
                size = new Val { Expr = $"{args[spec.SizeIndex]} * {args[spec.SizeIndex2]}", Bits = 64 };
                size.MergeFrom(a);
                size.MergeFrom(b);
                size.HasMulOrShift = size.Tainted;
            }
            else
            {
                if (spec.SizeIndex < 0 || spec.SizeIndex >= args.Count) return;
                size = Eval(args[spec.SizeIndex], frame, line, text);
            }

            if (!size.Tainted) return;
            if (call.Name?.Equals("alloca", StringComparison.OrdinalIgnoreCase) != true &&
                !size.HasMulOrShift && !size.HasCastDown) return;
            if (size.Const is not null) return; // constant allocation is not attacker-sized

            EmitFlows(spec.Kind, "", "", null, size, "size", size.Expr, line, text,
                frame, guards, asserts, depth, result, integerWrap: true);
            return;
        }

        // Bounded copy / memset.
        if (spec.SizeIndex < 0 || spec.SizeIndex >= args.Count) return;
        var sizeArg = args[spec.SizeIndex].Trim();
        if (IsSizeofOf(dstBase, sizeArg)) return; // memcpy(dst, src, sizeof(dst))

        var normalizedCopy = NormalizeSizeExpression(sizeArg, frame);
        bool exactDst = dstExpr.Trim().Equals(dstBase, StringComparison.Ordinal) ||
                        dstExpr.Trim().Equals("&" + dstBase, StringComparison.Ordinal);
        if (exactDst && frame.SymbolicCaps.TryGetValue(dstBase, out var allocExpr))
        {
            if (allocExpr == normalizedCopy)
                return; // same allocation size: both wrap identically (no overflow)

            if (TryEvalConst(normalizedCopy, frame.Caps, frame.Env, out var copySize) &&
                TryEvalConst(allocExpr, frame.Caps, frame.Env, out var allocSize) &&
                copySize <= allocSize)
                return;
        }

        var sizeVal = Eval(sizeArg, frame, line, text);
        if (!sizeVal.Tainted) return;
        if (sizeVal.Const is long cv && capacity is long cap0 && cv <= cap0) return;

        EmitFlows(spec.Kind, dstLabel, dstBase, capacity, sizeVal, "size", sizeArg, line, text,
            frame, guards, asserts, depth, result, integerWrap: sizeVal.HasMulOrShift || sizeVal.HasCastDown);
    }

    /// <summary>
    /// Resolve destination capacity from a local array, a constant allocation,
    /// or a struct field such as s->buf[64] (thanks to header parsing).
    /// </summary>
    private static long? ResolveDestinationCapacity(string dstExpr, string dstBase, AnalysisFrame frame)
    {
        var m = FieldAccessRegex.Match(dstExpr);
        if (m.Success)
        {
            var baseName = m.Groups["base"].Value;
            var fieldName = m.Groups["field"].Value;
            if (frame.VarStructs.TryGetValue(baseName, out var structName) &&
                frame.Structs.TryGetValue(structName, out var sd) &&
                sd.Fields.TryGetValue(fieldName, out var fd))
                return fd.Size;
        }

        return dstBase.Length > 0 && frame.Caps.TryGetValue(dstBase, out var c) ? c : null;
    }

    private void EmitFlows(
        NativeSinkKind kind, string dstLabel, string dstBase, long? capacity, Val dirty,
        string role, string sizeExpr, int line, string text, AnalysisFrame frame,
        List<GuardRec> guards, List<GuardRec> asserts,
        int depth, NativeAnalysisResult result, bool integerWrap)
    {
        var roots = dirty.Roots.Count > 0
            ? dirty.Roots
            : new HashSet<string>(StringComparer.Ordinal);

        if (roots.Count == 0 && dirty.Tainted)
        {
            var src = EnsureSource(frame.Sources, frame.Fn, $"expr:{frame.Fn.Name}:{line}:{sizeExpr}",
                NativeSourceKind.Unknown, sizeExpr, line, text);
            roots.Add(src.Key);
        }

        bool guarded = IsGuarded(dirty, dstBase, capacity, guards, out _);
        if (guarded) return;

        bool assertOnly = IsAssertGuarded(dirty, dstBase, capacity, asserts);

        foreach (var root in roots.Take(_options.MaxFlowsPerSink))
        {
            if (!frame.Sources.TryGetValue(root, out var src)) continue;

            long? overflow = null;
            if (dirty.Const is long sizeConst && capacity is long cap)
                overflow = Math.Max(0, sizeConst - cap);

            var flow = new NativeFlowPath
            {
                FilePath = frame.Fn.FilePath,
                Function = frame.Fn.Name,
                SinkLine = line + 1,
                SinkCall = $"{text}",
                SinkKind = kind,
                SinkRole = role,
                SizeExpression = sizeExpr,
                Destination = dstLabel,
                DestinationCapacity = capacity,
                OverflowBytes = overflow,
                Source = src,
                Steps = dirty.Trace.Take(_options.MaxTraceSteps).ToList(),
                Guards = guards.Select(g => g.Public).ToList(),
                Guarded = false,
                AssertOnly = assertOnly,
                Reachable = frame.Fn.Reachable,
                IntegerWrapRisk = integerWrap
            };

            flow.Confidence = ComputeConfidence(flow, dirty, capacity);
            flow.Severity = ComputeSeverity(flow, capacity);
            flow.Exploit = PocSynthesizer.Build(flow);
            result.Flows.Add(flow);

            if (result.Flows.Count >= _options.MaxSinksPerFile * _options.MaxFlowsPerSink)
                return;
        }
    }

    private void InspectArrayIndexes(
        string text, int line, AnalysisFrame frame,
        List<GuardRec> guards, List<GuardRec> asserts, int depth, NativeAnalysisResult result)
    {
        // Declarations and sizeof() are not accesses.
        if (text.Contains("sizeof")) return;
        if (Regex.IsMatch(text, @"^\s*(?:const\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?\s+\w+\s*\[\s*\d*\s*\]\s*(?:=|;|,|\))",
                RegexOptions.None, TimeSpan.FromMilliseconds(100)))
            return;

        foreach (Match m in IndexAccessRegex.Matches(text))
        {
            var baseName = m.Groups["base"].Value;
            if (IsTypeKeyword(baseName)) continue;
            var indexExpr = m.Groups["index"].Value.Trim();
            if (indexExpr.Length == 0) continue;

            var idx = Eval(indexExpr, frame, line, text);
            if (!idx.Tainted) continue;

            long? cap = frame.Caps.TryGetValue(baseName, out var c) ? c : null;
            if (idx.Const is long ic && cap is long cc && ic >= 0 && ic < cc) continue;
            if (cap is long capacity && IsIndexBoundedByArithmetic(indexExpr, capacity)) continue;

            bool guarded = IsGuarded(idx, baseName, cap, guards, out _);
            if (guarded) continue;

            bool assertOnly = IsAssertGuarded(idx, baseName, cap, asserts);
            var roots = idx.Roots.Count > 0
                ? idx.Roots
                : new HashSet<string>(StringComparer.Ordinal);

            if (roots.Count == 0)
            {
                var src = EnsureSource(frame.Sources, frame.Fn, $"expr:{frame.Fn.Name}:{line}:{indexExpr}",
                    NativeSourceKind.Unknown, indexExpr, line, text);
                roots.Add(src.Key);
            }

            foreach (var root in roots.Take(_options.MaxFlowsPerSink))
            {
                if (!frame.Sources.TryGetValue(root, out var src)) continue;

                long? overflow = null;
                if (idx.Const is long iv && cap is long cv)
                    overflow = Math.Max(0, iv - cv + 1);

                var flow = new NativeFlowPath
                {
                    FilePath = frame.Fn.FilePath,
                    Function = frame.Fn.Name,
                    SinkLine = line + 1,
                    SinkCall = $"{baseName}[{indexExpr}]",
                    SinkKind = NativeSinkKind.ArrayIndex,
                    SinkRole = "index",
                    SizeExpression = indexExpr,
                    Destination = baseName,
                    DestinationCapacity = cap,
                    OverflowBytes = overflow,
                    Source = src,
                    Steps = idx.Trace.Take(_options.MaxTraceSteps).ToList(),
                    Guards = guards.Select(g => g.Public).ToList(),
                    AssertOnly = assertOnly,
                    Reachable = frame.Fn.Reachable,
                    IntegerWrapRisk = idx.HasMulOrShift || idx.HasCastDown
                };
                flow.Confidence = ComputeConfidence(flow, idx, cap) * 0.9f;
                flow.Severity = ComputeSeverity(flow, cap);
                flow.Exploit = PocSynthesizer.Build(flow);
                result.Flows.Add(flow);

                if (result.Flows.Count >= _options.MaxSinksPerFile * _options.MaxFlowsPerSink)
                    return;
            }
        }
    }

    // ── Guard analysis ──────────────────────────────────────────────────

    private List<NativeGuard> ParseGuards(
        string condition, bool earlyExit, int line, string text, bool assert)
    {
        var result = new List<NativeGuard>();
        var cond = StripOuterParens(condition.Trim());
        if (cond.Length == 0) return result;

        // For an early-exit guard, !(A || B) => !A && !B, so each disjunct
        // becomes a bound. For a positive block guard, A && B holds.
        var parts = SplitTopLevel(cond, earlyExit ? '|' : '&', requireDouble: true);
        if (parts.Count == 1) parts = new List<string> { cond };

        foreach (var rawPart in parts)
        {
            var part = rawPart.Trim();
            if (part.Length == 0) continue;

            bool negate = false;
            while (part.StartsWith("!"))
            {
                negate = !negate;
                part = part[1..].Trim();
            }
            part = StripOuterParens(part);

            var m = Regex.Match(part,
                @"^(?<lhs>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]+\])*)\s*(?<op>==|!=|<=|>=|<|>)\s*(?<rhs>.+)$",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));

            string variable, op, bound;
            if (m.Success)
            {
                variable = m.Groups["lhs"].Value.Trim();
                op = m.Groups["op"].Value;
                bound = m.Groups["rhs"].Value.Trim();
            }
            else
            {
                var m2 = Regex.Match(part,
                    @"^(?<rhs>.+)\s*(?<op>==|!=|<=|>=|<|>)\s*(?<lhs>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]+\])*)$",
                    RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (!m2.Success) continue;
                variable = m2.Groups["lhs"].Value.Trim();
                op = InvertOperator(m2.Groups["op"].Value);
                bound = m2.Groups["rhs"].Value.Trim();
            }

            if (negate) op = InvertOperator(op);
            if (earlyExit) op = InvertOperator(op);

            // Keep only constraints that can prove an upper bound.
            if (op is not ("<" or "<=" or "==")) continue;

            result.Add(new NativeGuard
            {
                Line = line + 1,
                Condition = condition,
                Variable = variable,
                Operator = op,
                Bound = bound,
                EarlyExit = earlyExit,
                PositiveScope = true,
                IsAssert = assert
            });
        }

        return result;
    }

    private static bool IsIndexBoundedByArithmetic(string expression, long capacity)
    {
        if (capacity <= 0) return false;

        var expr = StripOuterParens(expression.Trim());

        var mod = Regex.Match(expr, @"%\s*(?<n>\d+)\s*$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (mod.Success && long.TryParse(mod.Groups["n"].Value, out var n) &&
            n > 0 && n <= capacity)
            return true;

        var mask = Regex.Match(expr, @"&\s*(?<n>\d+)\s*$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (mask.Success && long.TryParse(mask.Groups["n"].Value, out var m) &&
            m >= 0 && m + 1 <= capacity)
            return true;

        return false;
    }

    private bool IsGuarded(
        Val value, string dstBase, long? capacity, List<GuardRec> guards, out NativeGuard? matched)
    {
        matched = null;
        if (value.Clamped) return true;

        foreach (var rec in guards)
        {
            var g = rec.Public;
            if (!SameVariable(value, g.Variable)) continue;

            var boundVal = ResolveBound(g.Bound, dstBase, capacity);
            bool boundIsSizeofDst = g.Bound.Contains("sizeof") &&
                (g.Bound.Contains(dstBase) || dstBase.Length == 0);

            if (boundVal is long bv)
            {
                if (capacity is long cap && bv <= cap)
                {
                    matched = g;
                    return true;
                }
                if (capacity is null && boundIsSizeofDst)
                {
                    matched = g;
                    return true;
                }
            }
            else if (boundIsSizeofDst)
            {
                matched = g;
                return true;
            }
        }

        return false;
    }

    private bool IsAssertGuarded(Val value, string dstBase, long? capacity, List<GuardRec> asserts)
    {
        foreach (var rec in asserts)
        {
            var g = rec.Public;
            if (!SameVariable(value, g.Variable)) continue;
            var boundVal = ResolveBound(g.Bound, dstBase, capacity);
            if (boundVal is long bv && capacity is long cap && bv <= cap) return true;
            if (g.Bound.Contains("sizeof") && g.Bound.Contains(dstBase)) return true;
        }
        return false;
    }

    private long? ResolveBound(string bound, string dstBase, long? capacity)
    {
        if (bound.Contains("sizeof"))
        {
            if (dstBase.Length > 0 && bound.Contains(dstBase))
                return capacity;
            var m = SizeofRegex.Match(bound);
            if (m.Success)
            {
                var inner = m.Groups["inner"].Success ? m.Groups["inner"].Value.Trim() : m.Groups["inner2"].Value.Trim();
                if (inner == dstBase) return capacity;
            }
            return null;
        }

        if (TryEvalConst(bound, new Dictionary<string, long>(), null, out var v))
            return v;

        if (bound.Contains("SIZE_MAX") || bound.Contains("UINT_MAX") ||
            bound.Contains("UINT32_MAX") || bound.Contains("UINT64_MAX"))
            return long.MaxValue;

        return null;
    }

    private static bool SameVariable(Val value, string guardVariable)
    {
        var expr = StripCastsAndParens(value.Expr);
        if (expr.Equals(guardVariable, StringComparison.Ordinal)) return true;

        var shape = StripCastsAndParens(value.Shape.Length > 0 ? value.Shape : value.Expr);
        if (shape.Equals(guardVariable, StringComparison.Ordinal)) return true;

        // Only a simple lvalue may be bounded by a guard on its source. An
        // arithmetic expression such as "n + 1" is NOT bounded by a check on n.
        if (!IsSimpleLValue(shape)) return false;

        var guardLast = LastName(guardVariable);
        foreach (var root in value.Roots)
        {
            var lastColon = root.LastIndexOf(':');
            var tail = lastColon >= 0 ? root[(lastColon + 1)..] : root;
            if (tail.Equals(guardVariable, StringComparison.Ordinal)) return true;
            if (LastName(tail).Equals(guardLast, StringComparison.Ordinal)) return true;
        }

        return false;
    }

    private static bool IsSimpleLValue(string s) => Regex.IsMatch(s,
        @"^[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*$",
        RegexOptions.None, TimeSpan.FromMilliseconds(50));

    private static string LastName(string s)
    {
        var idx = s.LastIndexOf("->", StringComparison.Ordinal);
        if (idx >= 0) return s[(idx + 2)..];
        idx = s.LastIndexOf('.');
        if (idx >= 0) return s[(idx + 1)..];
        idx = s.LastIndexOf('[');
        if (idx >= 0) return s[..idx];
        return s;
    }

    private static string InvertOperator(string op) => op switch
    {
        ">" => "<=",
        ">=" => "<",
        "<" => ">=",
        "<=" => ">",
        "==" => "!=",
        "!=" => "==",
        _ => op
    };

    // ── Confidence / severity ───────────────────────────────────────────

    private static float ComputeConfidence(NativeFlowPath flow, Val dirty, long? capacity)
    {
        float c = 0.82f;
        if (flow.Source.SelfDescribingOrField()) c += 0.08f;
        if (flow.IntegerWrapRisk) c += 0.04f;
        if (capacity is not null) c += 0.04f;
        if (dirty.Const is not null) c += 0.04f;
        if (!flow.Reachable) c -= 0.28f;
        if (flow.Source.Kind == NativeSourceKind.Parameter && !flow.Source.External) c -= 0.08f;
        if (flow.AssertOnly) c -= 0.05f;
        return Math.Clamp(c, 0.3f, 0.97f);
    }

    private static string ComputeSeverity(NativeFlowPath flow, long? capacity)
    {
        if (!flow.Reachable)
            return flow.SinkKind == NativeSinkKind.UnboundedCopy ? "High" : "Medium";

        return flow.SinkKind switch
        {
            NativeSinkKind.UnboundedCopy or NativeSinkKind.FormatString => "Critical",
            NativeSinkKind.Allocation => "High",
            NativeSinkKind.BoundsCheckBypass =>
                flow.Source.External ||
                flow.Source.Kind is NativeSourceKind.ReadCall or NativeSourceKind.StructField
                    ? "High"
                    : "Medium",
            NativeSinkKind.ArrayIndex => capacity is not null ? "High" : "Medium",
            NativeSinkKind.MemoryCopy => capacity is not null ? "Critical" : "High",
            _ => "Medium"
        };
    }

    // ── Capacity collection ─────────────────────────────────────────────

    private Dictionary<string, long> CollectCapacities(string[] lines, FuncDef fn)
    {
        var caps = new Dictionary<string, long>(StringComparer.Ordinal);

        for (int i = fn.BodyStart; i <= fn.BodyEnd && i < lines.Length; i++)
        {
            var line = lines[i];

            foreach (Match m in ArrayDeclRegex.Matches(line))
            {
                var name = m.Groups["name"].Value;
                if (long.TryParse(m.Groups["size"].Value, out var size))
                    caps[name] = size;
            }

            foreach (Match m in FpArrayDeclRegex.Matches(line))
            {
                var name = m.Groups["name"].Value;
                if (long.TryParse(m.Groups["size"].Value, out var size))
                    caps[name] = size;
            }

            foreach (Match m in AllocAssignRegex.Matches(line))
            {
                var name = m.Groups["name"].Value;
                var allocName = m.Groups["fn"].Value;
                var args = SplitTopLevel(m.Groups["args"].Value, ',');

                if (allocName.Equals("calloc", StringComparison.OrdinalIgnoreCase) && args.Count >= 2)
                {
                    if (TryEvalConst(args[0], new Dictionary<string, long>(), null, out var a) &&
                        TryEvalConst(args[1], new Dictionary<string, long>(), null, out var b))
                        caps[name] = a * b;
                }
                else if (args.Count >= 1 &&
                         TryEvalConst(args[0], new Dictionary<string, long>(), null, out var n))
                {
                    caps[name] = n;
                }
            }
        }

        return caps;
    }

    // ── Statement reader ────────────────────────────────────────────────

    private readonly record struct Statement(int Line, string Text);

    private static List<Statement> ReadStatements(string[] lines, int start, int end)
    {
        var result = new List<Statement>();
        var sb = new StringBuilder();
        int startLine = -1;
        int paren = 0, bracket = 0;

        for (int i = start; i <= end && i < lines.Length; i++)
        {
            var raw = lines[i].Trim();
            if (raw.Length == 0) continue;
            if (raw.StartsWith("#")) continue;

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
                            (raw.EndsWith(';') || raw.EndsWith('{') || raw.EndsWith('}') ||
                             raw.StartsWith('}'));

            if (boundary)
            {
                result.Add(new Statement(startLine, sb.ToString().Trim()));
                sb.Clear();
                startLine = -1;
                paren = 0;
                bracket = 0;
            }
            else if (sb.Length > 4000)
            {
                result.Add(new Statement(startLine, sb.ToString().Trim()));
                sb.Clear();
                startLine = -1;
            }
        }

        if (sb.Length > 0)
            result.Add(new Statement(startLine, sb.ToString().Trim()));

        return result;
    }

    // ── Parsing helpers ─────────────────────────────────────────────────

    private static (string? Name, List<string> Args) FindSingleCall(string expression)
    {
        var expr = expression.Trim();
        var m = Regex.Match(expr,
            @"^(?<name>[A-Za-z_]\w*)\s*\((?<args>.*)\)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (!m.Success) return (null, new List<string>());
        return (m.Groups["name"].Value, SplitTopLevel(m.Groups["args"].Value, ','));
    }

    private static List<(string? Name, List<string> Args)> FindCalls(string text)
    {
        var calls = new List<(string?, List<string>)>();
        int i = 0;

        while (i < text.Length)
        {
            if (!IsIdentStart(text[i])) { i++; continue; }

            int start = i;
            while (i < text.Length && IsIdentChar(text[i])) i++;
            var name = text[start..i];

            int j = i;
            while (j < text.Length && char.IsWhiteSpace(text[j])) j++;
            if (j >= text.Length || text[j] != '(') continue;

            int depth = 0, k = j;
            bool closed = false;
            for (; k < text.Length; k++)
            {
                if (text[k] == '(') depth++;
                else if (text[k] == ')')
                {
                    depth--;
                    if (depth == 0) { closed = true; break; }
                }
            }

            if (!closed) break;
            var args = SplitTopLevel(text[(j + 1)..k], ',');
            calls.Add((name, args));
            i = k + 1;
        }

        return calls;
    }

    private static List<string> SplitTopLevel(string text, char separator, bool requireDouble = false)
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        int depth = 0;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];

            if (c is '(' or '[' or '{') depth++;
            else if (c is ')' or ']' or '}') depth = Math.Max(0, depth - 1);

            bool match = c == separator && depth == 0;
            if (requireDouble)
            {
                char next = i + 1 < text.Length ? text[i + 1] : '\0';
                match = match && separator == next;
                if (match) i++;
            }

            if (match)
            {
                result.Add(sb.ToString());
                sb.Clear();
            }
            else
            {
                sb.Append(c);
            }
        }

        if (sb.Length > 0) result.Add(sb.ToString());
        return result;
    }

    private static bool TryParseAssignment(string text, out string lhs, out string op, out string rhs)
    {
        lhs = "";
        op = "";
        rhs = "";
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

                if (next == '=') { i++; continue; }
                if (prev is '!' or '<' or '>' or '=') continue;

                if (i >= 2 && prev == '<' && text[i - 2] == '<')
                {
                    op = "<<=";
                    lhs = text[..(i - 2)].Trim();
                    rhs = text[(i + 1)..].Trim().TrimEnd(';').Trim();
                    return lhs.Length > 0;
                }
                if (i >= 2 && prev == '>' && text[i - 2] == '>')
                {
                    op = ">>=";
                    lhs = text[..(i - 2)].Trim();
                    rhs = text[(i + 1)..].Trim().TrimEnd(';').Trim();
                    return lhs.Length > 0;
                }
                if (prev is '+' or '-' or '*' or '/' or '%' or '&' or '|' or '^')
                {
                    op = $"{prev}=";
                    lhs = text[..(i - 1)].Trim();
                    rhs = text[(i + 1)..].Trim().TrimEnd(';').Trim();
                    return lhs.Length > 0;
                }

                op = "=";
                lhs = text[..i].Trim();
                rhs = text[(i + 1)..].Trim().TrimEnd(';').Trim();
                return lhs.Length > 0;
            }
        }

        return false;
    }

    private static string? ExtractBaseIdentifier(string text)
    {
        var m = Regex.Match(text.Trim(),
            @"^(?:[&*\s]|\([^()]*\)\s*)*([A-Za-z_]\w*)",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? ExtractLastIdentifier(string text)
    {
        string? last = null;
        foreach (Match m in IdentRegex.Matches(text))
            last = m.Value;
        return last;
    }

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
            var m = CastPrefixRegex.Match(t);
            if (!m.Success) break;
            t = StripOuterParens(m.Groups["rest"].Value.Trim());
        }
        return t.Trim();
    }

    private static string NormalizeSizeExpression(string expression, AnalysisFrame frame)
    {
        var t = StripOuterParens(expression.Trim());

        if (Regex.IsMatch(t, @"^[A-Za-z_]\w*$") &&
            frame.Env.TryGetValue(t, out var v) &&
            v.Shape.Length > 0)
        {
            t = v.Shape;
        }

        return Regex.Replace(t, @"\s+", "");
    }

    private static bool IsSizeofOf(string dstBase, string expression)
    {
        if (dstBase.Length == 0) return false;
        var m = SizeofRegex.Match(expression);
        if (!m.Success) return false;
        var inner = m.Groups["inner"].Success ? m.Groups["inner"].Value.Trim() : m.Groups["inner2"].Value.Trim();
        return inner == dstBase || inner.EndsWith("." + dstBase) || inner.EndsWith("->" + dstBase);
    }

    /// <summary>True for a multiplication or left shift, ignoring leading casts.</summary>
    private static bool ContainsMulOrShift(string expression)
    {
        var clean = expression.Trim();
        while (true)
        {
            var stripped = Regex.Replace(clean, @"^\(\s*[^()]*\)\s*", "",
                RegexOptions.None, TimeSpan.FromMilliseconds(50));
            if (stripped == clean) break;
            clean = stripped;
        }

        if (clean.Contains("<<")) return true;
        return Regex.IsMatch(clean, @"[\w\)\]]\s*\*\s*[\w\(]",
            RegexOptions.None, TimeSpan.FromMilliseconds(50));
    }

    private static bool IsLengthName(string name)
    {
        var n = name.ToLowerInvariant();
        if (n is "n" or "sz" or "len" or "size" or "length" or "count" or "cnt" or "num" or
            "idx" or "index" or "off" or "offset" or "cap" or "capacity" or "total" or
            "bytes" or "remain" or "remaining" or "avail" or "available" or "pos" or "end")
            return true;
        return n.Contains("len") || n.Contains("size") || n.Contains("count") ||
               n.Contains("offset") || n.Contains("index") || n.Contains("capacity");
    }

    private static bool IsLengthType(string type)
    {
        var t = type.ToLowerInvariant();
        return t.Contains("size_t") || t.Contains("ssize_t") || t.Contains("uint") ||
               t.Contains("ulong") || t.Contains("unsigned") || t.Contains("intptr") ||
               t.Contains("dword") || t.Contains("word");
    }

    private static bool IsUnsignedType(string type)
    {
        var t = type.ToLowerInvariant();
        return t.Contains("unsigned") || t.Contains("uint") || t.Contains("size_t") ||
               t.Contains("idx_t") || t.Contains("u32") || t.Contains("u64") ||
               t.Contains("dword") || t.Contains("word") || t.Contains("byte");
    }

    private static bool IsTypeKeyword(string id) => id is
        "char" or "short" or "int" or "long" or "float" or "double" or "unsigned" or "signed" or
        "void" or "const" or "volatile" or "static" or "struct" or "union" or "enum" or "typedef" or
        "size_t" or "ssize_t" or "uint8_t" or "uint16_t" or "uint32_t" or "uint64_t" or
        "int8_t" or "int16_t" or "int32_t" or "int64_t" or "bool" or "true" or "false" or
        "NULL" or "nullptr" or "BYTE" or "WORD" or "DWORD" or "uint" or "ulong" or "ushort" or
        "uchar" or "return" or "if" or "for" or "while" or "switch" or "sizeof";

    private static bool IsIdentStart(char c) => char.IsLetter(c) || c == '_';
    private static bool IsIdentChar(char c) => char.IsLetterOrDigit(c) || c == '_';

    private static int BitsForType(string type)
    {
        var t = type.ToLowerInvariant();
        if (t.Contains("64")) return 64;
        if (t.Contains("32") || t.Contains("int") || t.Contains("long") || t.Contains("uint")) return 32;
        if (t.Contains("16") || t.Contains("short")) return 16;
        if (t.Contains("char") || t.Contains("8")) return 8;
        return 32;
    }

    private NativeSourceRef EnsureSource(
        Dictionary<string, NativeSourceRef> sources, FuncDef? fn, string key,
        NativeSourceKind kind, string variable, int line, string code)
    {
        if (sources.TryGetValue(key, out var existing))
            return existing;

        var src = new NativeSourceRef
        {
            Key = key,
            Kind = kind,
            Variable = variable,
            Function = fn?.Name ?? "",
            FilePath = fn?.FilePath ?? "",
            Line = line + 1,
            CodeLine = code.Trim(),
            External = fn?.Reachable ?? false
        };
        sources[key] = src;
        return src;
    }

    private void TrimTrace(List<NativeFlowStep> trace)
    {
        if (trace.Count > _options.MaxTraceSteps)
            trace.RemoveRange(0, trace.Count - _options.MaxTraceSteps);
    }

    // ── Constant folding ────────────────────────────────────────────────

    private bool TryEvalConst(
        string expression, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        value = 0;
        if (string.IsNullOrWhiteSpace(expression)) return false;

        var text = ReplaceSizeof(expression, caps).Trim();
        text = StripCastsAndParens(text);
        if (text.Length == 0) return false;

        int pos = 0;
        if (!ParseBitOr(text, ref pos, caps, env, out value)) return false;
        SkipWs(text, ref pos);
        return pos >= text.Length;
    }

    private static string ReplaceSizeof(string expression, Dictionary<string, long> caps)
    {
        return SizeofRegex.Replace(expression, m =>
        {
            var inner = m.Groups["inner"].Success
                ? m.Groups["inner"].Value.Trim()
                : m.Groups["inner2"].Value.Trim();

            if (caps.TryGetValue(inner, out var cap))
                return cap.ToString();
            return "0";
        });
    }

    private static bool ParseBitOr(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        if (!ParseBitXor(s, ref pos, caps, env, out value)) return false;
        while (true)
        {
            SkipWs(s, ref pos);
            if (pos >= s.Length || s[pos] != '|') return true;
            pos++;
            if (!ParseBitXor(s, ref pos, caps, env, out var rhs)) return false;
            value = unchecked(value | rhs);
        }
    }

    private static bool ParseBitXor(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        if (!ParseBitAnd(s, ref pos, caps, env, out value)) return false;
        while (true)
        {
            SkipWs(s, ref pos);
            if (pos >= s.Length || s[pos] != '^') return true;
            pos++;
            if (!ParseBitAnd(s, ref pos, caps, env, out var rhs)) return false;
            value = unchecked(value ^ rhs);
        }
    }

    private static bool ParseBitAnd(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        if (!ParseShift(s, ref pos, caps, env, out value)) return false;
        while (true)
        {
            SkipWs(s, ref pos);
            if (pos >= s.Length || s[pos] != '&') return true;
            pos++;
            if (!ParseShift(s, ref pos, caps, env, out var rhs)) return false;
            value = unchecked(value & rhs);
        }
    }

    private static bool ParseShift(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        if (!ParseAdd(s, ref pos, caps, env, out value)) return false;
        while (true)
        {
            SkipWs(s, ref pos);
            if (pos + 1 >= s.Length) return true;
            bool left = s[pos] == '<' && s[pos + 1] == '<';
            bool right = s[pos] == '>' && s[pos + 1] == '>';
            if (!left && !right) return true;
            pos += 2;
            if (!ParseAdd(s, ref pos, caps, env, out var rhs)) return false;
            if (rhs < 0 || rhs > 63) return false;
            value = left ? unchecked(value << (int)rhs) : unchecked(value >> (int)rhs);
        }
    }

    private static bool ParseAdd(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        if (!ParseMul(s, ref pos, caps, env, out value)) return false;
        while (true)
        {
            SkipWs(s, ref pos);
            if (pos >= s.Length || (s[pos] != '+' && s[pos] != '-')) return true;
            char op = s[pos++];
            if (!ParseMul(s, ref pos, caps, env, out var rhs)) return false;
            value = op == '+' ? unchecked(value + rhs) : unchecked(value - rhs);
        }
    }

    private static bool ParseMul(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        if (!ParseUnary(s, ref pos, caps, env, out value)) return false;
        while (true)
        {
            SkipWs(s, ref pos);
            if (pos >= s.Length || (s[pos] != '*' && s[pos] != '/' && s[pos] != '%')) return true;
            char op = s[pos++];
            if (!ParseUnary(s, ref pos, caps, env, out var rhs)) return false;
            if ((op == '/' || op == '%') && rhs == 0) return false;
            value = op switch
            {
                '*' => unchecked(value * rhs),
                '/' => value / rhs,
                _ => value % rhs
            };
        }
    }

    private static bool ParseUnary(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        SkipWs(s, ref pos);
        if (pos >= s.Length) { value = 0; return false; }

        if (s[pos] is '-' or '+' or '~' or '!')
        {
            char op = s[pos++];
            if (!ParseUnary(s, ref pos, caps, env, out var inner)) { value = 0; return false; }
            value = op switch
            {
                '-' => unchecked(-inner),
                '+' => inner,
                '~' => ~inner,
                _ => inner == 0 ? 1 : 0
            };
            return true;
        }

        return ParsePrimary(s, ref pos, caps, env, out value);
    }

    private static bool ParsePrimary(string s, ref int pos, Dictionary<string, long> caps, Dictionary<string, Val>? env, out long value)
    {
        value = 0;
        SkipWs(s, ref pos);
        if (pos >= s.Length) return false;

        if (s[pos] == '(')
        {
            pos++;
            if (!ParseBitOr(s, ref pos, caps, env, out value)) return false;
            SkipWs(s, ref pos);
            if (pos >= s.Length || s[pos] != ')') return false;
            pos++;
            return true;
        }

        if (char.IsDigit(s[pos]))
        {
            int start = pos;
            bool hex = pos + 1 < s.Length && s[pos] == '0' && (s[pos + 1] == 'x' || s[pos + 1] == 'X');
            if (hex) pos += 2;
            int digitsStart = pos;
            while (pos < s.Length && (hex ? Uri.IsHexDigit(s[pos]) : char.IsDigit(s[pos]))) pos++;
            if (pos == digitsStart) return false;

            var token = s[digitsStart..pos];
            while (pos < s.Length && "uUlL".Contains(s[pos])) pos++;

            try
            {
                value = Convert.ToInt64(token, hex ? 16 : 10);
            }
            catch
            {
                return false;
            }
            return true;
        }

        if (s[pos] == '\'')
        {
            int end = s.IndexOf('\'', pos + 1);
            if (end < 0) return false;
            var inner = s[(pos + 1)..end];
            if (inner.Length == 0) return false;
            value = inner[0];
            pos = end + 1;
            return true;
        }

        if (IsIdentStart(s[pos]))
        {
            int start = pos;
            while (pos < s.Length && IsIdentChar(s[pos])) pos++;
            var id = s[start..pos];
            if (id is "SIZE_MAX" or "UINT64_MAX") { value = long.MaxValue; return true; }
            if (id == "UINT32_MAX") { value = uint.MaxValue; return true; }
            if (id is "INT_MAX" or "INT32_MAX") { value = int.MaxValue; return true; }
            if (id == "UINT16_MAX") { value = ushort.MaxValue; return true; }
            if (id == "UINT8_MAX") { value = byte.MaxValue; return true; }
            if (id is "true") { value = 1; return true; }
            if (id is "false" or "NULL" or "nullptr") { value = 0; return true; }

            if (env != null && env.TryGetValue(id, out var v) && v.Const is long c)
            {
                value = c;
                return true;
            }
            return false;
        }

        return false;
    }

    private static void SkipWs(string s, ref int pos)
    {
        while (pos < s.Length && char.IsWhiteSpace(s[pos])) pos++;
    }

    // ── Internal data types ─────────────────────────────────────────────

    private sealed class AnalysisFrame
    {
        public FuncDef Fn = null!;
        public ProjectCache? Project;
        public Dictionary<string, Val> Env = new(StringComparer.Ordinal);
        public Dictionary<string, long> Caps = new(StringComparer.Ordinal);
        public Dictionary<string, NativeSourceRef> Sources = new(StringComparer.Ordinal);
        public Dictionary<string, StructDef> Structs = new(StringComparer.Ordinal);
        public Dictionary<string, string> VarStructs = new(StringComparer.Ordinal);
        public HashSet<string> PointerVars = new(StringComparer.Ordinal);
        public Dictionary<string, List<string>> FuncPtrs = new(StringComparer.Ordinal);
        public Dictionary<string, Dictionary<long, string>> TablePtrs = new(StringComparer.Ordinal);
        public Dictionary<string, List<string>> TableWildcard = new(StringComparer.Ordinal);
        public Dictionary<string, string> SymbolicCaps = new(StringComparer.Ordinal);
        public HashSet<string> UnsignedVars = new(StringComparer.Ordinal);
        public HashSet<string> FunctionNames = new(StringComparer.Ordinal);
    }

    private sealed class ParsedFile
    {
        public string FilePath = "";
        public string[] Lines = Array.Empty<string>();
        public List<FuncDef> Functions = new();
        public List<StructDef> Structs = new();
        public List<DeclarationModel> Declarations = new();
        public List<string> RawIncludes = new();
        public List<string> Includes = new();
        public Dictionary<string, string> GlobalFuncPtrs = new(StringComparer.Ordinal);
        public Dictionary<string, long> GlobalCaps = new(StringComparer.Ordinal);
    }

    private sealed class DeclarationModel
    {
        public string Name = "";
        public string FilePath = "";
        public int ParamCount;
        public bool IsVariadic;
    }

    private sealed class StructDef
    {
        public string Name = "";
        public string FilePath = "";
        public bool Packed;
        public long Size;
        public Dictionary<string, FieldDef> Fields = new(StringComparer.Ordinal);
    }

    private sealed class FieldDef
    {
        public string Name = "";
        public string Type = "";
        public long Offset;
        public long Size;
        public bool IsArray;
        public long ArrayLength;
        public bool IsFunctionPointer;
    }

    private sealed class CallArgModel
    {
        public string Expr = "";
        public bool Tainted;
        public string Shape = "";
        public List<NativeSourceRef> Sources = new();
        public List<NativeFlowStep> Trace = new();
    }

    private sealed class ReturnSummary
    {
        public bool Tainted;
        public bool LengthLike;
        public bool SelfDescribing;
        public bool HasMulOrShift;
        public bool HasCastDown;
        public List<int> ParamIndices = new();
        public List<NativeSourceRef> DirectSources = new();
        public List<NativeFlowStep> Trace = new();
    }

    private sealed class CallSiteModel
    {
        public string CallerName = "";
        public string CallerFile = "";
        public string CalleeName = "";
        public int Line;
        public string Code = "";
        public bool CallerReachable;
        public List<CallArgModel> Args = new();
        public List<string> CallChain = new();

        // Context-sensitive callback metadata: the function-pointer parameter
        // invocation (cb(...)) inside CallbackOwner, and the args it forwards.
        public string CallbackOwnerName = "";
        public string CallbackOwnerFile = "";
        public string CallbackParamName = "";
        public List<string> CallbackArgs = new();

        // For an outer call: function-pointer argument index -> concrete targets.
        public Dictionary<int, List<string>> FuncPtrArgTargets = new();
    }

    private sealed class ProjectCache
    {
        public Dictionary<string, ParsedFile> Files = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<FuncDef>> FunctionsByName = new(StringComparer.Ordinal);
        public Dictionary<string, StructDef> StructsByName = new(StringComparer.Ordinal);
        public Dictionary<string, List<StructDef>> StructsByFile = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<DeclarationModel>> DeclarationsByName = new(StringComparer.Ordinal);
        public Dictionary<string, List<CallSiteModel>> CallSitesByName = new(StringComparer.Ordinal);
        public Dictionary<string, List<string>> IncludesByFile = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, HashSet<string>> IncludeClosures = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> GlobalFuncPtrs = new(StringComparer.Ordinal);
        public Dictionary<string, List<string>> VariableFuncPtrs = new(StringComparer.Ordinal);
        public Dictionary<string, long> GlobalCaps = new(StringComparer.Ordinal);
        public Dictionary<string, Dictionary<string, List<string>>> ParamFuncPtrBindings = new(StringComparer.Ordinal);
        public Dictionary<string, List<string>> FieldFuncPtrTargets = new(StringComparer.Ordinal);
        public Dictionary<string, List<string>> TableFuncPtrTargets = new(StringComparer.Ordinal);
        public Dictionary<string, Dictionary<long, string>> TableFuncPtrByIndex = new(StringComparer.Ordinal);
        public Dictionary<string, ReturnSummary> ReturnSummaries = new(StringComparer.Ordinal);
        public Dictionary<string, string> UnsafeCheckFunctions = new(StringComparer.Ordinal);
        public HashSet<string> FunctionPointerFieldNames = new(StringComparer.Ordinal);
        public Dictionary<string, NativeAnalysisResult> ResultsByFile = new(StringComparer.OrdinalIgnoreCase);
        private readonly object _callSiteLock = new();

        public void AddCallSite(CallSiteModel site)
        {
            lock (_callSiteLock)
            {
                if (!CallSitesByName.TryGetValue(site.CalleeName, out var list))
                    CallSitesByName[site.CalleeName] = list = new List<CallSiteModel>();

                // Same statement may be processed twice (header + single body).
                int existingIndex = list.FindIndex(s =>
                    s.CallerName == site.CallerName &&
                    s.Line == site.Line &&
                    s.CalleeName == site.CalleeName &&
                    s.Code == site.Code);
                if (existingIndex >= 0)
                {
                    var existing = list[existingIndex];
                    int oldTainted = existing.Args.Count(a => a.Tainted);
                    int newTainted = site.Args.Count(a => a.Tainted);
                    if (newTainted > oldTainted)
                        list[existingIndex] = site;
                    return;
                }

                list.Add(site);
            }
        }

        public HashSet<string> GetIncludeClosure(string file)
        {
            if (IncludeClosures.TryGetValue(file, out var cached))
                return cached;

            var closure = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { file };
            var queue = new Queue<string>();
            queue.Enqueue(file);

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                if (!IncludesByFile.TryGetValue(current, out var includes)) continue;
                foreach (var inc in includes)
                {
                    if (closure.Add(inc))
                        queue.Enqueue(inc);
                }
            }

            IncludeClosures[file] = closure;
            return closure;
        }

        public Dictionary<string, StructDef> ResolveStructsForFile(string file)
        {
            var result = new Dictionary<string, StructDef>(StringComparer.Ordinal);

            void AddFile(string candidate)
            {
                if (!StructsByFile.TryGetValue(candidate, out var structs)) return;
                foreach (var sd in structs)
                {
                    if (!result.ContainsKey(sd.Name))
                        result[sd.Name] = sd;
                }
            }

            AddFile(file);
            var closure = GetIncludeClosure(file);
            foreach (var inc in closure)
            {
                if (!inc.Equals(file, StringComparison.OrdinalIgnoreCase))
                    AddFile(inc);
            }

            // Fallback for projects without usable include info.
            foreach (var (name, sd) in StructsByName)
            {
                if (!result.ContainsKey(name))
                    result[name] = sd;
            }

            return result;
        }

        public bool HasHeaderDeclaration(string name)
        {
            if (!DeclarationsByName.TryGetValue(name, out var declarations))
                return false;

            return declarations.Any(d =>
                d.FilePath.EndsWith(".h", StringComparison.OrdinalIgnoreCase) ||
                d.FilePath.EndsWith(".hpp", StringComparison.OrdinalIgnoreCase) ||
                d.FilePath.EndsWith(".hh", StringComparison.OrdinalIgnoreCase) ||
                d.FilePath.EndsWith(".hxx", StringComparison.OrdinalIgnoreCase));
        }

        public List<CallSiteModel> GetCallSitesFor(FuncDef fn)
        {
            if (!CallSitesByName.TryGetValue(fn.Name, out var sites))
                return new List<CallSiteModel>();

            var result = new List<CallSiteModel>();
            foreach (var site in sites)
            {
                if (!ArgCountMatches(fn, site)) continue;
                if (site.CallerFile.Equals(fn.FilePath, StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(site);
                    continue;
                }

                if (fn.IsStatic) continue;
                if (IsCallerVisible(site.CallerFile, fn))
                    result.Add(site);
            }

            return result;
        }

        /// <summary>
        /// Resolve a call name to the definitions visible from the caller file.
        /// Handles same-named static functions, headers and simple overloads.
        /// </summary>
        public List<FuncDef> GetVisibleFunctions(string callerFile, string name)
        {
            if (!FunctionsByName.TryGetValue(name, out var candidates) || candidates.Count == 0)
                return new List<FuncDef>();

            var closure = GetIncludeClosure(callerFile);
            var result = new List<FuncDef>();

            foreach (var fn in candidates)
            {
                if (fn.FilePath.Equals(callerFile, StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(fn);
                    continue;
                }

                if (fn.IsStatic) continue;

                if (closure.Contains(fn.FilePath))
                {
                    result.Add(fn);
                    continue;
                }

                if (DeclarationsByName.TryGetValue(name, out var declarations) &&
                    declarations.Any(d => closure.Contains(d.FilePath) &&
                                          (d.IsVariadic
                                              ? fn.Params.Count <= d.ParamCount + 1
                                              : d.ParamCount == fn.Params.Count)))
                {
                    result.Add(fn);
                }
            }

            // No include information: a single definition is safe to use as a
            // global approximation; multiple definitions are ambiguous.
            if (result.Count == 0 && candidates.Count == 1 && closure.Count <= 1)
                result.Add(candidates[0]);

            return result;
        }

        private bool IsCallerVisible(string callerFile, FuncDef fn)
        {
            var closure = GetIncludeClosure(callerFile);
            if (closure.Contains(fn.FilePath)) return true;

            if (DeclarationsByName.TryGetValue(fn.Name, out var declarations) &&
                declarations.Any(d => closure.Contains(d.FilePath)))
                return true;

            // If the caller has no include information at all, keep the old
            // global-name approximation — but only when the project has a
            // single definition of this name (avoids cross-file collisions).
            bool ambiguous = FunctionsByName.TryGetValue(fn.Name, out var definitions) &&
                             definitions.Count > 1;
            return !ambiguous && closure.Count <= 1;
        }

        private static bool ArgCountMatches(FuncDef fn, CallSiteModel site)
        {
            if (fn.IsVariadic)
                return site.Args.Count >= fn.Params.Count;
            return site.Args.Count == fn.Params.Count;
        }
    }

    private sealed class FuncDef
    {
        public string Name = "";
        public string FilePath = "";
        public int HeaderLine;
        public int BodyStart;
        public int BodyEnd;
        public bool IsStatic;
        public bool IsEntry;
        public bool Reachable;
        public bool IsVariadic;
        public List<ParamDef> Params = new();
        public HashSet<string> Callees = new(StringComparer.Ordinal);
    }

    private sealed class ParamDef
    {
        public string Name = "";
        public string Type = "";
        public bool IsPointer;
        public bool IsArray;
        public bool IsFunctionPointer;
        public bool IsUnsigned;
        public long? ArraySize;
        public bool IsLengthLike;
    }

    private sealed class Val
    {
        public bool Tainted;
        public bool LengthLike;
        public bool SelfDescribing;
        public bool HasMulOrShift;
        public bool HasCastDown;
        public bool Clamped;
        public long? Const;
        public int Bits = 64;
        public bool Signed = true;
        public string Expr = "";
        public string Shape = "";
        public HashSet<string> Roots = new(StringComparer.Ordinal);
        public List<NativeFlowStep> Trace = new();

        public void MergeFrom(Val other)
        {
            Tainted |= other.Tainted;
            LengthLike |= other.LengthLike;
            SelfDescribing |= other.SelfDescribing;
            HasMulOrShift |= other.HasMulOrShift;
            HasCastDown |= other.HasCastDown;
            Clamped |= other.Clamped;
            Bits = Math.Max(Bits, other.Bits);

            if (Const is null) Const = other.Const;
            else if (other.Const is not null && Const != other.Const) Const = null;

            if (Shape.Length == 0) Shape = other.Shape;
            else if (other.Shape.Length > 0 && !Shape.Equals(other.Shape, StringComparison.Ordinal))
                Shape = ""; // two different shapes -> not a simple guarded value

            Roots.UnionWith(other.Roots);
            Trace.AddRange(other.Trace);
        }
    }

    private sealed class GuardRec
    {
        public NativeGuard Public = new();
        public int Depth;
        public bool PositiveScope;
    }

    private sealed record SinkSpec(
        NativeSinkKind Kind, int DstIndex, int SrcIndex, int SizeIndex,
        int FormatIndex = -1, int SizeIndex2 = -1);
}

internal static class NativeSourceRefExtensions
{
    public static bool SelfDescribingOrField(this NativeSourceRef source)
        => source.Kind is NativeSourceKind.StructField or NativeSourceKind.ReadCall or NativeSourceKind.Stdin;
}
