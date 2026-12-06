# Third-party notes and attribution

GrimLens is licensed under GPL-3.0 (see [LICENSE](../LICENSE)). This file records
external projects whose **ideas, catalogues or names** informed GrimLens features.
No third-party source code is vendored or compiled into GrimLens unless explicitly
stated below.

## ysoserial.net

- **Project:** [pwntester/ysoserial.net](https://github.com/pwntester/ysoserial.net)
- **Author:** Alvaro Muñoz and contributors
- **License:** MIT (Copyright © 2017-2019 Alvaro Muñoz)
- **Used for:** the `DeserializationGadgetService` gadget-type and serializer
  catalogue, and the exploitation methodology documented in
  [deserialization-gadgets.md](deserialization-gadgets.md).
- **What was used:** public gadget-chain **names** (for example
  `ObjectDataProvider`, `TypeConfuseDelegate`, `ActivitySurrogateSelector`,
  `TextFormattingRunProperties`, `WindowsIdentity`, `ToolboxItemContainer`,
  `DataSetOldBehaviour`), serializer coverage (BinaryFormatter, LosFormatter,
  ObjectStateFormatter, SoapFormatter, NetDataContractSerializer, XamlReader,
  DataSet/DataTable XML, ViewState/MachineKey) and the general
  source → deserializer → object graph model.
- **What was not used:** no generator source, payload bytes, formatter
  implementations or binary artifacts are included. Indicators are matched as
  plain strings against the scanned project's own source.

The MIT notice that applies to the referenced project is reproduced below for
convenience:

```text
Copyright (c) 2017-2019 Alvaro Muñoz

MIT License

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## Java deserialization indicators

Java/Kotlin gadget indicators (`InvokerTransformer`, `ChainedTransformer`,
`TemplatesImpl`, `JdbcRowSetImpl`, `BadAttributeValueExpException`, etc.) and
library names (`commons-collections`, `commons-beanutils`, `xstream`, `fastjson`,
`snakeyaml`, `jackson-databind`, `c3p0`, `spring-beans`, `rome`, ...) are generic
public class/library names documented in public CVE advisories and security
research. They are used only as string indicators. No ysoserial (Java) code is
copied or redistributed.

## Other credits

See the **Credits** section of the [README](../README.md) for open-code-review,
RedTeamAgents and model/provider attributions.
