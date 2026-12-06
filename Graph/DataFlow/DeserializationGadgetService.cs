using System.Text;
using System.Text.RegularExpressions;

namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Detects insecure deserialization flows and gadget-chain potential in .NET
/// (C#/VB/F#) and Java/Kotlin source. The flow model is shared with the memory
/// engines: source (request/file/stream/parameter) -> deserializer/formatter ->
/// object graph, plus project-level gadget/library indicators.
/// </summary>
public sealed class DeserializationGadgetService
{
    private readonly HashSet<string> _dotnetGadgets = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _javaGadgets = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _sinkWrappers = new(StringComparer.OrdinalIgnoreCase);
    private Regex? _sinkWrapperPattern;
    private bool _dotnetTypeHandling;
    private bool _javaDefaultTyping;

    private static readonly string[] SourcePatterns =
    {
        @"\bConsole\.Read(?:Line)?\s*\(", @"\bRequest\.(?:Form|Body|Query|Headers|InputStream)\b",
        @"\brequest\.(?:getParameter|getInputStream|getReader|getHeader)\b",
        @"\bReadAllBytes\s*\(", @"\bReadAllText\s*\(", @"\bReadToEnd\s*\(",
        @"\bReadAs(?:String|ByteArray)Async\s*\(", @"\breadBytes\s*\(",
        @"\breadLine\s*\(", @"\bReadToEndAsync\s*\(",
        @"\bFiles\s*\.\s*(?:readAllBytes|readString|newInputStream)\s*\(",
        @"\bFileInputStream\b", @"\bEnvironment\.GetCommandLineArgs\s*\(",
        @"\.Read\s*\(", @"\bgetInputStream\s*\(", @"\bSystem\.in\b",
        @"\bScanner\b.*?\bnext\w*\s*\(", @"\binput\s*\(", @"\bsys\.stdin\b",
        @"\bsys\.argv\b", @"\.recv\s*\(", @"\bHttpServletRequest\b"
    };

    // Gadget chain / type names were compiled from the public ysoserial.net
    // generator catalogue (https://github.com/pwntester/ysoserial.net, MIT).
    // Only names and public technique descriptions are used; no payload code is
    // copied. See docs/third-party-notes.md for attribution.
    private static readonly string[] DotNetGadgetIndicators =
    {
        // Named ysoserial.net gadget chains.
        "ObjectDataProvider", "ActivitySurrogateSelector", "ActivitySurrogateDisableTypeCheck",
        "AxHostState", "ClaimsIdentity", "ClaimsPrincipal", "DataSetOldBehaviour",
        "DataSetTypeSpoof", "GenericPrincipal", "GetterCompilerResults",
        "GetterSecurityException", "GetterSettingsPropertyValue", "PSObject",
        "ResourceSet", "RolePrincipal", "SessionSecurityToken", "SessionViewStateHistoryItem",
        "TextFormattingRunProperties", "ToolboxItemContainer", "TypeConfuseDelegate",
        "WindowsClaimsIdentity", "WindowsIdentity", "WindowsPrincipal",
        "XamlAssemblyLoadFromFile", "ExpandedWrapper", "ObjRef"
    };

    private static readonly string[] JavaGadgetIndicators =
    {
        "InvokerTransformer", "ChainedTransformer", "ConstantTransformer", "TemplatesImpl",
        "LazyMap", "AnnotationInvocationHandler", "JdbcRowSetImpl",
        "BadAttributeValueExpException", "PriorityQueue", "TransformedMap", "TiedMapEntry",
        "BeanComparator", "JndiObjectFactory"
    };

    private static readonly string[] DotNetGadgetLibraries =
    {
        "Newtonsoft.Json", "YamlDotNet", "System.Data.DataSet", "System.Web",
        "System.IdentityModel", "Microsoft.IdentityModel", "System.Management",
        "Telerik", "DevExpress", "Microsoft.Exchange", "Microsoft.SharePoint",
        "System.Configuration.Install", "System.Workflow"
    };

    private static readonly string[] JavaGadgetLibraries =
    {
        "commons-collections", "commons-beanutils", "xstream", "fastjson", "snakeyaml",
        "jackson-databind", "hessian", "kryo", "c3p0", "spring-beans", "rome",
        "clojure", "groovy", "bsh", "jython", "rhino", "wicket", "vaadin", "myfaces"
    };

    private static readonly string[] GadgetLibraries =
        DotNetGadgetLibraries.Concat(JavaGadgetLibraries).ToArray();

    // Manifest markers map dependency coordinates / package ids to the gadget
    // library names used above. Manifests are authoritative: a transitively
    // available gadget library is exploitable even when no source file mentions it.
    private static readonly (string Marker, string Library)[] DotNetManifestMarkers =
        DotNetGadgetLibraries.Select(l => (l, l))
            .Concat(new (string, string)[]
            {
                ("System.Data.Common", "System.Data.DataSet"),
                ("System.Data.DataSetExtensions", "System.Data.DataSet"),
                ("Microsoft.AspNet", "System.Web"),
                ("System.Web.Extensions", "System.Web")
            })
            .ToArray();

    private static readonly (string Marker, string Library)[] JavaManifestMarkers =
        JavaGadgetLibraries.Select(l => (l, l)).ToArray();

    public void BuildProjectCache(
        IEnumerable<string> filePaths,
        CancellationToken ct = default,
        string? rootDirectory = null)
    {
        _dotnetGadgets.Clear();
        _javaGadgets.Clear();
        _sinkWrappers.Clear();
        _sinkWrapperPattern = null;
        _dotnetTypeHandling = false;
        _javaDefaultTyping = false;

        var paths = filePaths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        foreach (var path in paths)
        {
            ct.ThrowIfCancellationRequested();

            if (TryGetManifestFlavor(path, out var manifestFlavor))
            {
                ScanManifestFile(path, manifestFlavor, ct);
                continue;
            }

            var lang = DetectLanguage(path);
            if (lang is not ("dotnet" or "java")) continue;

            try
            {
                var raw = File.ReadAllLines(path);
                var sanitized = SanitizeLines(raw);
                ScanIndicators(sanitized, lang);
                ScanSinkWrappers(sanitized, lang);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        if (!string.IsNullOrWhiteSpace(rootDirectory))
            ScanRootManifests(rootDirectory, ct);

        if (_sinkWrappers.Count > 0)
        {
            var names = string.Join("|", _sinkWrappers.Keys.Select(Regex.Escape));
            _sinkWrapperPattern = new Regex($@"\b(?:{names})\s*\(",
                RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
        }
    }

    private void ScanRootManifests(string rootDirectory, CancellationToken ct)
    {
        string[] patterns =
        {
            "*.csproj", "*.fsproj", "*.vbproj", "Directory.Packages.props",
            "packages.config", "packages.lock.json", "project.assets.json",
            "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
            "*.deps.json", "*.lockfile"
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int count = 0;

        foreach (var pattern in patterns)
        {
            IEnumerable<string> found;
            try
            {
                found = Directory.EnumerateFiles(rootDirectory, pattern, new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    MaxRecursionDepth = 8,
                    AttributesToSkip = FileAttributes.ReparsePoint
                });
            }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }
            catch (ArgumentException) { continue; }

            foreach (var path in found)
            {
                ct.ThrowIfCancellationRequested();
                if (!seen.Add(path)) continue;
                if (IsSkippedManifestPath(path)) continue;
                if (!TryGetManifestFlavor(path, out var flavor)) continue;

                ScanManifestFile(path, flavor, ct);
                if (++count >= 200) return;
            }
        }
    }

    private void ScanManifestFile(string path, string flavor, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            var text = File.ReadAllText(path);
            if (text.Length == 0) return;
            ScanManifestText(text, flavor);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private void ScanManifestText(string text, string flavor)
    {
        var target = flavor == "dotnet" ? _dotnetGadgets : _javaGadgets;
        var markers = flavor == "dotnet" ? DotNetManifestMarkers : JavaManifestMarkers;

        foreach (var (marker, library) in markers)
        {
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                target.Add(library);
        }
    }

    private static bool TryGetManifestFlavor(string path, out string flavor)
    {
        flavor = "";
        var name = Path.GetFileName(path);

        if (name.Equals("pom.xml", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("build.gradle", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("build.gradle.kts", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("gradle.lockfile", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".lockfile", StringComparison.OrdinalIgnoreCase))
        {
            flavor = "java";
            return true;
        }

        if (name.Equals("packages.config", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("packages.lock.json", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("project.assets.json", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".fsproj", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".vbproj", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase))
        {
            flavor = "dotnet";
            return true;
        }

        return false;
    }

    private static bool IsSkippedManifestPath(string path)
    {
        foreach (var segment in new[] { "node_modules", ".git", "bin", "obj", "target", "build", ".vs" })
        {
            if (path.Contains($"{Path.DirectorySeparatorChar}{segment}{Path.DirectorySeparatorChar}",
                    StringComparison.OrdinalIgnoreCase) ||
                path.Contains($"{Path.AltDirectorySeparatorChar}{segment}{Path.AltDirectorySeparatorChar}",
                    StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public NativeAnalysisResult AnalyzeFile(string filePath, string language)
    {
        var result = new NativeAnalysisResult { FilePath = filePath };
        var flavor = FlavorOf(language);
        if (flavor is null) return result;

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

        var lines = SanitizeLines(raw);
        var formatterVars = FindInherentFormatterVars(lines);
        var localGadgets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ScanIndicators(lines, flavor, localGadgets);

        // Never mutate the project-wide sets here: AnalyzeFile runs concurrently for
        // different files. BuildProjectCache is the only writer.
        var projectGadgets = flavor == "dotnet" ? _dotnetGadgets : _javaGadgets;
        var gadgets = new HashSet<string>(projectGadgets, StringComparer.OrdinalIgnoreCase);
        gadgets.UnionWith(localGadgets);

        bool defaultTyping = flavor == "java" &&
            (_javaDefaultTyping || lines.Any(IsJavaDefaultTyping));
        bool typeHandling = flavor == "dotnet" &&
            (_dotnetTypeHandling || lines.Any(IsDotNetTypeHandling));

        var tainted = new Dictionary<string, (int Line, string Code)>(StringComparer.Ordinal);

        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0) continue;

            bool sinkLine = IsSink(line, flavor, defaultTyping, typeHandling);
            if (sinkLine)
            {
                var source = ResolveSource(line, i, tainted);
                var gadgetsForFlow = SelectGadgets(gadgets, flavor);

                bool inherent = IsInherentlyDangerousSink(line, flavor) ||
                                IsInherentFormatterUse(line, formatterVars);
                bool dangerous = inherent || gadgetsForFlow.Count > 0 || defaultTyping || typeHandling;
                var flow = new NativeFlowPath
                {
                    FilePath = filePath,
                    Function = "<deserialization>",
                    Language = language,
                    SinkLine = i + 1,
                    SinkCall = line,
                    SinkKind = NativeSinkKind.InsecureDeserialization,
                    SinkRole = "deserialize",
                    SizeExpression = defaultTyping || typeHandling
                        ? "type metadata enabled"
                        : "untrusted serialized object graph",
                    Destination = "object graph",
                    Source = source,
                    Steps = new List<NativeFlowStep>
                    {
                        new()
                        {
                            Line = i + 1,
                            CodeLine = line,
                            Kind = "call",
                            Variable = "deserialize"
                        }
                    },
                    GadgetIndicators = gadgetsForFlow,
                    Reachable = true,
                    Confidence = dangerous ? 0.85f : 0.62f,
                    Severity = dangerous ? "Critical" : "High"
                };

                flow.Exploit = PocSynthesizer.Build(flow);
                result.Flows.Add(flow);
            }
            else if (_sinkWrapperPattern is not null && _sinkWrapperPattern.IsMatch(line))
            {
                // Cross-file wrapper: a project method whose body reaches a
                // deserializer. Flag call sites that feed it untrusted data.
                foreach (var wrapperEntry in _sinkWrappers)
                {
                    var wrapper = wrapperEntry.Key;
                    if (!Regex.IsMatch(line, $@"\b{Regex.Escape(wrapper)}\s*\(",
                            RegexOptions.None, TimeSpan.FromMilliseconds(50)))
                        continue;
                    if (IsMethodDefinitionLine(line, wrapper)) continue;
                    if (!IsSourceExpression(line) && !HasTaintedReference(line, tainted)) continue;

                    var source = ResolveSource(line, i, tainted);
                    var gadgetsForFlow = SelectGadgets(gadgets, flavor);
                    bool dangerous = wrapperEntry.Value || gadgetsForFlow.Count > 0 ||
                                     defaultTyping || typeHandling;

                    var flow = new NativeFlowPath
                    {
                        FilePath = filePath,
                        Function = wrapper,
                        Language = language,
                        SinkLine = i + 1,
                        SinkCall = line,
                        SinkKind = NativeSinkKind.InsecureDeserialization,
                        SinkRole = "deserialize-wrapper",
                        SizeExpression = "deserialization wrapper method",
                        Destination = "object graph",
                        Source = source,
                        Steps = new List<NativeFlowStep>
                        {
                            new()
                            {
                                Line = i + 1,
                                CodeLine = line,
                                Kind = "call",
                                Variable = wrapper
                            }
                        },
                        GadgetIndicators = gadgetsForFlow,
                        Reachable = true,
                        Confidence = dangerous ? 0.8f : 0.58f,
                        Severity = dangerous ? "Critical" : "High"
                    };

                    flow.Exploit = PocSynthesizer.Build(flow);
                    result.Flows.Add(flow);
                    break;
                }
            }

            // Propagate source taint through assignments, transforms and fields.
            // This catches the common chain request body -> bytes/stream -> deserializer.
            var assign = Regex.Match(line,
                @"(?:this\.)?\b(?<var>[A-Za-z_]\w*)\s*=\s*(?<rhs>.+)$",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (assign.Success)
            {
                var name = assign.Groups["var"].Value;
                var rhs = assign.Groups["rhs"].Value;

                if (IsSourceExpression(rhs))
                {
                    tainted[name] = (i + 1, line);
                }
                else if (!IsScalarTransform(rhs))
                {
                    var root = tainted
                        .Where(kv => Regex.IsMatch(rhs, $@"\b{Regex.Escape(kv.Key)}\b",
                            RegexOptions.None, TimeSpan.FromMilliseconds(50)))
                        .OrderByDescending(kv => kv.Value.Line)
                        .Select(kv => new { kv.Key, kv.Value })
                        .FirstOrDefault();

                    if (root is not null)
                        tainted[name] = root.Value;
                    else
                        tainted.Remove(name);
                }
                else
                {
                    tainted.Remove(name);
                }
            }
        }

        return result;
    }

    private static bool IsScalarTransform(string expression) =>
        Regex.IsMatch(expression,
            @"\.(?:Length|Count|LongLength)\b|\b(?:int|long|short|byte|sbyte|uint|ulong|ushort|double|float|decimal|bool)\s*\.\s*(?:Parse|TryParse)\b|\bConvert\s*\.\s*To(?:Int|Byte|Boolean|Double|Single|Decimal)",
            RegexOptions.None, TimeSpan.FromMilliseconds(50));

    // ── Sink / indicator detection ──────────────────────────────────────

    private static bool IsSink(string line, string flavor, bool defaultTyping, bool typeHandling)
    {
        if (flavor == "dotnet")
        {
            // Inherently unsafe formatters: the payload controls the type graph.
            if (Regex.IsMatch(line,
                    @"\b(?:BinaryFormatter|LosFormatter|ObjectStateFormatter|SoapFormatter|NetDataContractSerializer|XamlReader)\b.*\b(?:Deserialize|UnsafeDeserialize|ReadObject|Parse|Load)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // Instance formatters: the declared type may be on another line
            // (e.g. var fmt = new BinaryFormatter(); fmt.Deserialize(stream)).
            if (Regex.IsMatch(line,
                    @"\.\s*(?:Deserialize|UnsafeDeserialize|ReadObject)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // XML object graphs that can carry type information.
            if (Regex.IsMatch(line,
                    @"\b(?:DataSet|DataTable)\b.*\bReadXml\s*\(|\.\s*ReadXml\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // ResourceSet rehydrates an object graph from a resource stream.
            if (Regex.IsMatch(line,
                    @"\bnew\s+ResourceSet\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // ASP.NET view state / forms-auth protection.
            if (Regex.IsMatch(line,
                    @"\b(?:MachineKey|ViewState)\b.*\b(?:Unprotect|Deserialize)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (Regex.IsMatch(line,
                    @"\b(?:SessionSecurityTokenHandler|SecurityTokenHandler)\b.*\bReadToken\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (Regex.IsMatch(line,
                    @"\bActivator\.CreateInstance\s*\(\s*Type\.GetType",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // Type-resolving serializers: dangerous with knownTypes/type lookup.
            if (Regex.IsMatch(line,
                    @"\b(?:DataContractSerializer|XmlSerializer|NetDataContractSerializer)\b.*\b(?:ReadObject|Deserialize)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)) &&
                Regex.IsMatch(line,
                    @"\bknownTypes\b|\bType\.GetType\b|\bAssembly\b|\bSerializationBinder\b",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // Type-metadata serializers are dangerous only when type handling is enabled.
            if (typeHandling && Regex.IsMatch(line,
                    @"\b(?:JsonConvert|JsonSerializer|JavaScriptSerializer|DataContractSerializer|XmlSerializer)\b.*\b(?:Deserialize|DeserializeObject|ReadObject|Parse|Load)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (typeHandling && Regex.IsMatch(line,
                    @"\b(?:DeserializeObject|Deserialize)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;
        }
        else
        {
            if (Regex.IsMatch(line,
                    @"\b(?:ObjectInputStream|XMLDecoder)\b.*\b(?:readObject|readUnshared)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (Regex.IsMatch(line,
                    @"\.\s*(?:readObject|readUnshared|fromXML)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (Regex.IsMatch(line,
                    @"\b(?:xstream|yaml|yml|kryo|hessian|json|jackson|mapper|parser)\s*\.\s*(?:fromXML|load|loadAll|parse|parseObject|readValue)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (defaultTyping && Regex.IsMatch(line,
                    @"\b(?:ObjectMapper|readValue|convertValue)\b",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;
        }

        return false;
    }

    private static bool IsInherentlyDangerousSink(string line, string flavor)
    {
        if (flavor != "dotnet") return false;

        return Regex.IsMatch(line,
            @"\b(?:BinaryFormatter|LosFormatter|ObjectStateFormatter|SoapFormatter|NetDataContractSerializer|XamlReader)\b.*\b(?:Deserialize|UnsafeDeserialize|ReadObject|Parse|Load)\s*\(",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
    }

    private static HashSet<string> FindInherentFormatterVars(string[] lines)
    {
        var vars = new HashSet<string>(StringComparer.Ordinal);

        foreach (var line in lines)
        {
            var m = Regex.Match(line,
                @"\b(?:var|BinaryFormatter|LosFormatter|ObjectStateFormatter|SoapFormatter|NetDataContractSerializer|XamlReader)\s+(?<var>[A-Za-z_]\w*)\s*=\s*new\s+(?:BinaryFormatter|LosFormatter|ObjectStateFormatter|SoapFormatter|NetDataContractSerializer|XamlReader)\b",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (m.Success)
                vars.Add(m.Groups["var"].Value);
        }

        return vars;
    }

    private static bool IsInherentFormatterUse(string line, HashSet<string> formatterVars)
    {
        foreach (var name in formatterVars)
        {
            if (Regex.IsMatch(line, $@"\b{Regex.Escape(name)}\s*\.\s*(?:Deserialize|UnsafeDeserialize|ReadObject|Parse|Load)\s*\(",
                    RegexOptions.None, TimeSpan.FromMilliseconds(50)))
                return true;
        }
        return false;
    }

    private static bool IsDotNetTypeHandling(string line) =>
        Regex.IsMatch(line,
            @"\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));

    private static bool IsJavaDefaultTyping(string line) =>
        Regex.IsMatch(line,
            @"\b(?:enableDefaultTyping|activateDefaultTyping|autoTypeSupport|autoType)\b",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));

    private void ScanIndicators(string[] lines, string flavor, HashSet<string>? local = null)
    {
        var indicators = flavor == "dotnet" ? DotNetGadgetIndicators : JavaGadgetIndicators;
        var libraries = flavor == "dotnet" ? DotNetGadgetLibraries : JavaGadgetLibraries;
        var target = local ?? (flavor == "dotnet" ? _dotnetGadgets : _javaGadgets);

        foreach (var line in lines)
        {
            if (line.Length == 0) continue;

            foreach (var indicator in indicators)
            {
                if (line.Contains(indicator, StringComparison.OrdinalIgnoreCase))
                    target.Add(indicator);
            }

            foreach (var lib in libraries)
            {
                if (line.Contains(lib, StringComparison.OrdinalIgnoreCase))
                    target.Add(lib);
            }

            if (local is null)
            {
                if (flavor == "dotnet" && IsDotNetTypeHandling(line))
                    _dotnetTypeHandling = true;

                if (flavor == "java" && IsJavaDefaultTyping(line))
                    _javaDefaultTyping = true;
            }
        }
    }

    private static List<string> SelectGadgets(HashSet<string> gadgets, string flavor) =>
        gadgets
            .Where(g => flavor == "dotnet"
                ? DotNetGadgetIndicators.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                  GadgetLibraries.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                  g.StartsWith("dotnet:", StringComparison.OrdinalIgnoreCase)
                : JavaGadgetIndicators.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                  GadgetLibraries.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                  g.StartsWith("java:", StringComparison.OrdinalIgnoreCase))
            .Take(12)
            .ToList();

    private void ScanSinkWrappers(string[] lines, string flavor)
    {
        var formatterVars = FindInherentFormatterVars(lines);

        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0) continue;
            if (!IsSink(line, flavor, defaultTyping: false, typeHandling: false)) continue;

            var method = FindEnclosingMethod(lines, i);
            if (method.Length == 0) continue;
            if (IsGenericMethodName(method)) continue;

            bool inherent = IsInherentlyDangerousSink(line, flavor) ||
                            IsInherentFormatterUse(line, formatterVars);
            if (!_sinkWrappers.TryGetValue(method, out var existing) || inherent)
                _sinkWrappers[method] = inherent;
        }
    }

    private static string FindEnclosingMethod(string[] lines, int sinkIndex)
    {
        int start = Math.Max(0, sinkIndex - 150);

        for (int i = sinkIndex - 1; i >= start; i--)
        {
            var line = lines[i].Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("//") || line.StartsWith("*") || line.StartsWith("/*")) continue;
            if (line.EndsWith(";")) continue;
            if (line.StartsWith("if ") || line.StartsWith("for ") || line.StartsWith("while ") ||
                line.StartsWith("switch ") || line.StartsWith("catch ") || line.StartsWith("using ") ||
                line.StartsWith("lock ") || line.StartsWith("else") || line.StartsWith("return "))
                continue;

            var sig = Regex.Match(line,
                @"(?<name>[A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[\w,.<>\[\]\s]+)?\s*\{?\s*$",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (sig.Success)
            {
                var name = sig.Groups["name"].Value;
                if (name is "new" or "typeof" or "nameof" or "base" or "this")
                    continue;
                return name;
            }
        }

        return "";
    }

    private static bool IsGenericMethodName(string name) =>
        name.Length < 3 ||
        name is "read" or "load" or "parse" or "main" or "run" or "call" or "invoke" or
                "write" or "open" or "close" or "test" or "init" or "start" or
                "get" or "set" or "add" or "put" or "apply" or
                "equals" or "toString" or "hashCode" or "dispose";

    private static bool HasTaintedReference(
        string line, Dictionary<string, (int Line, string Code)> tainted)
    {
        foreach (var name in tainted.Keys)
        {
            if (name.Length < 2) continue;
            if (Regex.IsMatch(line, $@"\b{Regex.Escape(name)}\b",
                    RegexOptions.None, TimeSpan.FromMilliseconds(50)))
                return true;
        }
        return false;
    }

    private static bool IsMethodDefinitionLine(string line, string methodName) =>
        Regex.IsMatch(line,
            $@"\b(?:void|int|long|short|byte|bool|boolean|string|String|object|Object|char|float|double|public|private|protected|internal|static|final|synchronized|async|virtual|override|sealed|abstract|native|default)\b[^;=()]*\b{Regex.Escape(methodName)}\s*\(",
            RegexOptions.None, TimeSpan.FromMilliseconds(50));

    private NativeSourceRef ResolveSource(
        string line, int lineIndex,
        Dictionary<string, (int Line, string Code)> tainted)
    {
        // Prefer the most recent tainted variable used on this line.
        foreach (var (name, info) in tainted.OrderByDescending(kv => kv.Value.Line))
        {
            if (!Regex.IsMatch(line, $@"\b{Regex.Escape(name)}\b")) continue;

            return new NativeSourceRef
            {
                Key = $"deser:{name}:{info.Line}",
                Kind = NativeSourceKind.ReadCall,
                Variable = name,
                Function = "<deserialization>",
                Line = info.Line,
                CodeLine = info.Code,
                External = true
            };
        }

        // A source call directly on the sink line.
        if (IsSourceExpression(line))
        {
            return new NativeSourceRef
            {
                Key = $"deser:inline:{lineIndex}",
                Kind = NativeSourceKind.ReadCall,
                Variable = "serialized-input",
                Function = "<deserialization>",
                Line = lineIndex + 1,
                CodeLine = line,
                External = true
            };
        }

        return new NativeSourceRef
        {
            Key = $"deser:input:{lineIndex}",
            Kind = NativeSourceKind.Unknown,
            Variable = "serialized-input",
            Function = "<deserialization>",
            Line = lineIndex + 1,
            CodeLine = line,
            External = true
        };
    }

    private static bool IsSourceExpression(string expression)
    {
        foreach (var pattern in SourcePatterns)
        {
            if (Regex.IsMatch(expression, pattern, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;
        }
        return false;
    }

    // ── Utilities ───────────────────────────────────────────────────────

    private static string? FlavorOf(string language) => language.ToLowerInvariant() switch
    {
        "csharp" or "vb" or "fsharp" => "dotnet",
        "java" or "kotlin" => "java",
        _ => null
    };

    private static string DetectLanguage(string path) =>
        Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".cs" or ".csx" or ".cshtml" or ".razor" or ".vb" or ".vbs" or
            ".fs" or ".fsi" or ".fsx" => "dotnet",
            ".java" or ".kt" or ".kts" => "java",
            _ => "unknown"
        };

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
}
