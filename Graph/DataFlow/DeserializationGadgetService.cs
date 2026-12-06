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
    private bool _dotnetTypeHandling;
    private bool _javaDefaultTyping;

    private static readonly string[] SourcePatterns =
    {
        @"\bConsole\.Read(?:Line)?\s*\(", @"\bRequest\.(?:Form|Body|Query|Headers|InputStream)\b",
        @"\brequest\.(?:getParameter|getInputStream|getReader|getHeader)\b",
        @"\bReadAllBytes\s*\(", @"\bReadAllText\s*\(", @"\bReadToEnd\s*\(",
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
        // ysoserial.net gadget chains (type names as they appear in source).
        "ObjectDataProvider", "ActivitySurrogateSelector", "ActivitySurrogateDisableTypeCheck",
        "AxHostState", "ClaimsIdentity", "ClaimsPrincipal", "DataSetOldBehaviour",
        "DataSetTypeSpoof", "GenericPrincipal", "GetterCompilerResults",
        "GetterSecurityException", "GetterSettingsPropertyValue", "PSObject",
        "ResourceSet", "RolePrincipal", "SessionSecurityToken", "SessionViewStateHistoryItem",
        "TextFormattingRunProperties", "ToolboxItemContainer", "TypeConfuseDelegate",
        "WindowsClaimsIdentity", "WindowsIdentity", "WindowsPrincipal",
        "XamlAssemblyLoadFromFile", "ExpandedWrapper", "ObjRef",

        // Primitive types commonly reached after a gadget is instantiated.
        "ProcessStartInfo", "Process.Start", "Assembly.Load", "Type.GetType",
        "Activator.CreateInstance", "MethodInfo.Invoke", "XamlReader",
        "ISerializable", "SerializationBinder", "ObjectStateFormatter", "LosFormatter"
    };

    private static readonly string[] JavaGadgetIndicators =
    {
        "InvokerTransformer", "ChainedTransformer", "ConstantTransformer", "TemplatesImpl",
        "LazyMap", "AnnotationInvocationHandler", "JdbcRowSetImpl", "InitialContext",
        "Runtime.getRuntime", "ProcessBuilder", "ScriptEngineManager",
        "BadAttributeValueExpException", "PriorityQueue", "ClassLoader", "readObject"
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

    public void BuildProjectCache(IEnumerable<string> filePaths, CancellationToken ct = default)
    {
        _dotnetGadgets.Clear();
        _javaGadgets.Clear();
        _dotnetTypeHandling = false;
        _javaDefaultTyping = false;

        foreach (var path in filePaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            var lang = DetectLanguage(path);
            if (lang is not ("dotnet" or "java")) continue;

            try
            {
                var lines = File.ReadAllLines(path);
                ScanIndicators(lines, lang);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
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

            if (IsSink(line, flavor, defaultTyping, typeHandling))
            {
                var source = ResolveSource(line, i, tainted, gadgets.Count > 0);
                var gadgetsForFlow = gadgets
                    .Where(g => flavor == "dotnet"
                        ? DotNetGadgetIndicators.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                          GadgetLibraries.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                          g.StartsWith("dotnet:", StringComparison.OrdinalIgnoreCase)
                        : JavaGadgetIndicators.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                          GadgetLibraries.Contains(g, StringComparer.OrdinalIgnoreCase) ||
                          g.StartsWith("java:", StringComparison.OrdinalIgnoreCase))
                    .Take(12)
                    .ToList();

                bool dangerous = gadgetsForFlow.Count > 0 || defaultTyping || typeHandling;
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

            // Track simple source assignments for later sink arguments.
            var assign = Regex.Match(line,
                @"\b(?<var>[A-Za-z_]\w*)\s*=\s*(?<rhs>.+)$",
                RegexOptions.None, TimeSpan.FromMilliseconds(100));
            if (assign.Success && IsSourceExpression(assign.Groups["rhs"].Value))
                tainted[assign.Groups["var"].Value] = (i + 1, line);
        }

        return result;
    }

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

            // XML object graphs that can carry type information.
            if (Regex.IsMatch(line,
                    @"\b(?:DataSet|DataTable)\b.*\bReadXml\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            // ASP.NET view state / forms-auth protection.
            if (Regex.IsMatch(line,
                    @"\b(?:MachineKey|ViewState)\b.*\b(?:Unprotect|Deserialize)\s*\(",
                    RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                return true;

            if (Regex.IsMatch(line,
                    @"\bActivator\.CreateInstance\s*\(\s*Type\.GetType",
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

    private static bool IsDotNetTypeHandling(string line) =>
        Regex.IsMatch(line,
            @"\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects)\b",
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

    private NativeSourceRef ResolveSource(
        string line, int lineIndex,
        Dictionary<string, (int Line, string Code)> tainted, bool hasGadgets)
    {
        // Prefer a previously tainted variable used on this line.
        foreach (var (name, info) in tainted)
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
