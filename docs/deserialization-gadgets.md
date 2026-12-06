# Deserialization gadget analysis (.NET / Java / Kotlin)

`DeserializationGadgetService` adds a project-wide pass for insecure
deserialization and gadget-chain potential. It follows the same flow model used by
the memory engines:

```text
untrusted source ──► deserializer / type resolver ──► object graph ──► gadget effect
        │                     │                            │
   request/body/         BinaryFormatter,              Process.Start,
   stream/Console        ObjectInputStream,            Runtime.exec,
   parameter             XStream, fastjson,            Assembly.Load,
                         Jackson default typing,       reflection, ...
                         ViewState/MachineKey
```

Two independent signals decide severity:

1. **Reachability** — a source value (request, stream, file, `Console.ReadLine`,
   `sys.stdin`, function parameter) reaches a deserializer sink in the same method,
   through a field assignment, or through a data transform (`Encoding.GetBytes`,
   `new MemoryStream`, `Convert.FromBase64String`, `IOUtils.toByteArray`, ...).
2. **Gadget potential** — the project (or the file) references a known gadget type
   or a gadget-bearing library, or enables type metadata
   (`TypeNameHandling.All/Auto/Objects/Arrays`, `enableDefaultTyping`,
   `activateDefaultTyping`, `autoTypeSupport`).

Both signals present ⇒ **Critical**; sink only ⇒ **High**.

## Dependency manifests

Source files rarely mention a gadget library by name — it is usually a direct or
transitive dependency. `BuildProjectCache` therefore also scans project manifests:

| Ecosystem | Manifests |
|---|---|
| .NET | `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`, `packages.lock.json`, `project.assets.json`, `*.deps.json`, `Directory.Packages.props` |
| Java | `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile`, `*.lockfile` |

A library found in a manifest is treated as available to the whole project, so a
sink-only finding is upgraded to **Critical** when the required gadget library is
present. Manifests that are not part of the normal file allow-list are probed
recursively from the scan root (bounded depth, skipped `node_modules`/`bin`/`obj`/
`target`/`build`/`.git`).

## Wrapper methods

A deserializer is often hidden behind a project helper:

```csharp
object Import(byte[] data) {
    var fmt = new BinaryFormatter();
    return fmt.Deserialize(new MemoryStream(data));
}
// caller
svc.Import(Encoding.UTF8.GetBytes(Request.Body));   // reported at the call site
```

`BuildProjectCache` records method names whose body contains an unconditional
deserializer sink. `AnalyzeFile` then reports call sites that pass a source or
tainted value into one of those methods (`SinkRole = "deserialize-wrapper"`), even
when the helper is in another file.

## .NET sinks and indicators

| Category | Examples |
|---|---|
| Unsafe formatters | `BinaryFormatter.Deserialize`, `LosFormatter`, `ObjectStateFormatter`, `SoapFormatter`, `NetDataContractSerializer` |
| Type-driven serializers | `JsonConvert.DeserializeObject` with `TypeNameHandling`, `JavaScriptSerializer`, `DataContractSerializer`, `XmlSerializer` |
| Instance formatters | `var fmt = new BinaryFormatter(); fmt.Deserialize(stream)` (type on an earlier line) |
| XML object graphs | `DataSet.ReadXml`, `DataTable.ReadXml`, `ResourceSet` from a stream |
| Web state | `MachineKey.Unprotect`, `ViewState`, `SessionSecurityTokenHandler.ReadToken` |
| Gadget types | `ObjectDataProvider`, `TypeConfuseDelegate`, `ActivitySurrogateSelector`, `TextFormattingRunProperties`, `WindowsIdentity`, `ClaimsIdentity`, `ToolboxItemContainer`, `DataSetOldBehaviour`, `PSObject`, `ResourceSet`, `SessionSecurityToken`, `GetterCompilerResults`, `XamlAssemblyLoadFromFile` |

The gadget-type list and serializer coverage were compiled from the public
[ysoserial.net](https://github.com/pwntester/ysoserial.net) generator catalogue
(MIT). See [third-party-notes.md](third-party-notes.md) for attribution.

## Java / Kotlin sinks and indicators

| Category | Examples |
|---|---|
| Native Java serialization | `ObjectInputStream.readObject`, `readUnshared`, `XMLDecoder.readObject` |
| XML/JSON/YAML | `XStream.fromXML`, `Yaml.load`, `JSON.parseObject`, `Kryo`, `Hessian` |
| Type metadata | Jackson `enableDefaultTyping` / `activateDefaultTyping`, fastjson `autoTypeSupport` |
| Gadget classes | `InvokerTransformer`, `ChainedTransformer`, `TemplatesImpl`, `JdbcRowSetImpl`, `BadAttributeValueExpException`, `PriorityQueue`, `LazyMap`, `AnnotationInvocationHandler` |
| Gadget libraries | commons-collections, commons-beanutils, xstream, fastjson, snakeyaml, jackson-databind, c3p0, spring-beans, rome, groovy, clojure, bsh, jython, rhino, wicket, vaadin, myfaces |

## Reporting

Findings are emitted as `Insecure Deserialization / Gadget Chain (Flow)` with:

- source line and code, sink line and call, reachability,
- the matched gadget indicators and whether type metadata is enabled,
- CWE-502, severity, confidence, and a deterministic exploit outline
  (payload shape, required gadget/library, and verification steps).

When a flow finding exists on the same line as the pattern rule
`Unsecure Deserialization`, the pattern finding is replaced by the richer flow
finding so the report is not duplicated.

## Limitations

- Indicators are textual (type/library names) and can miss obfuscated or
  reflection-only gadget usage.
- The pass does not build a full object-graph or class-hierarchy model; it cannot
  prove that a specific chain is reachable end-to-end.
- Taint is tracked per file through assignments, fields and data transforms;
  values passed through containers (`list.Add(data)` then `list[0]`) or across
  arbitrary helper return values are not modelled yet.
- Wrapper detection is name-based: a method name recorded from one file can match a
  same-named method in another file, so wrapper flows are reported with a slightly
  lower confidence (0.8) than direct sinks.
- Managed formatters such as `String.Format` are reported by the separate
  format-string flow, not here.

## Related documentation

- [memory-flow-standard.md](memory-flow-standard.md) — shared source → transform → sink model.
- [third-party-notes.md](third-party-notes.md) — ysoserial.net attribution and license.
