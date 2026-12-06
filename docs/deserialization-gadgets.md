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
   `sys.stdin`, function parameter) reaches a deserializer sink in the same method
   or through a simple assignment.
2. **Gadget potential** — the project (or the file) references a known gadget type
   or a gadget-bearing library, or enables type metadata
   (`TypeNameHandling.All/Auto/Objects`, `enableDefaultTyping`,
   `activateDefaultTyping`, `autoTypeSupport`).

Both signals present ⇒ **Critical**; sink only ⇒ **High**.

## .NET sinks and indicators

| Category | Examples |
|---|---|
| Unsafe formatters | `BinaryFormatter.Deserialize`, `LosFormatter`, `ObjectStateFormatter`, `SoapFormatter`, `NetDataContractSerializer` |
| Type-driven serializers | `JsonConvert.DeserializeObject` with `TypeNameHandling`, `JavaScriptSerializer`, `DataContractSerializer`, `XmlSerializer` |
| XML object graphs | `DataSet.ReadXml`, `DataTable.ReadXml`, `XmlDocument.Load` |
| Web state | `MachineKey.Unprotect`, `ViewState`, `SessionSecurityTokenHandler` |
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
- Simple assignment tracking only; values passed through containers, fields or
  helper methods are matched heuristically.
- Managed formatters such as `String.Format` are reported by the separate
  format-string flow, not here.

## Related documentation

- [memory-flow-standard.md](memory-flow-standard.md) — shared source → transform → sink model.
- [third-party-notes.md](third-party-notes.md) — ysoserial.net attribution and license.
