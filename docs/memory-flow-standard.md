# Memory Flow Standard

This document defines the common model used by GrimLens to find memory-corruption
flows across languages. The goal is one vocabulary and one evidence format, not a
different rule set per project. Project names and CVE examples are not part of the
standard; they are only historical evidence.

## 1. Core model

Every finding is a path:

```text
Source  ->  Transform(s)  ->  Sink
                    \-> Guard(s)
```

- **Source**: where attacker-controlled data or a length enters.
- **Transform**: arithmetic, cast, copy, decode, clamp, or helper call.
- **Sink**: allocation, copy, index/offset, format string, free/lifecycle, recursion.
- **Guard**: a check that is supposed to make the sink safe.

A finding is only reported when the path reaches a sink and the guard does not
provably bound the value. A guard that can itself wrap is a **bounds-check bypass**.

## 2. Vocabulary

### Sources

| Class | Examples |
|---|---|
| Parameters | buffers, strings, spans, numeric length/offset parameters of reachable entry points |
| Read APIs | `read`, `recv`, `fread`, `Stream.Read`, `Files.readAllBytes`, `os.read`, `socket.recv` |
| Protocol/file fields | length prefixes, counts, offsets, width/height, table sizes |
| Self-describing fields | `hdr->len`, `obj.length`, `payload["size"]` read from untrusted bytes |
| Environment/CLI | `argv`, `getenv`, `sys.argv`, environment variables |

### Transforms

| Class | Examples |
|---|---|
| Arithmetic | `+`, `-`, `*`, `<<`, `%`, `&` |
| Width change | narrowing cast, `uint16_t`/`short`/`int`/`byte`, `checked`/`unchecked` |
| Copy | `memcpy`, `Array.Copy`, `System.arraycopy`, `ctypes.memmove` |
| Clamp | `MIN`, `Math.Min`, `Math.min`, `len(...)` |
| Helper call | return-value taint, callback/table dispatch, interprocedural call site |

### Sinks

| Class | Examples |
|---|---|
| Allocation | `malloc`, `calloc`, `realloc`, `alloca`, `new byte[n]`, `NativeMemory.Alloc`, `ByteBuffer.allocate`, `ctypes.create_string_buffer` |
| Copy | `memcpy`, `memmove`, `strcpy`, `Array.Copy`, `Buffer.BlockCopy`, `System.arraycopy`, `Unsafe.CopyBlock`, `Unsafe.copyMemory`, `ctypes.memmove` |
| Index/offset | `buf[i]`, `arr[offset + length]`, `Span.Slice`, pointer arithmetic |
| Format/lifecycle | `printf(user)`, double free, use-after-free, allocator mismatch |
| Recursion | recursive parser without a depth limit |

### Guards

| Class | Sound? |
|---|---|
| Early exit `if (n > CAP) return/throw/raise` | sound if `CAP` is a real upper bound and the comparison cannot wrap |
| Positive branch `if (n <= CAP) { sink }` | sound under the same condition |
| `MIN`/`Math.Min` clamp | sound if the clamp is applied to the value used by the sink |
| `assert(n <= CAP)` | **not** sound in release builds (`NDEBUG`) |
| Check helper `CheckAvailable(...)` | sound only if its return expression cannot wrap and its invariant holds |
| Runtime managed bounds check | managed arrays throw; only unmanaged/interop paths can corrupt memory |

## 3. Bug classes and CWE mapping

| Class | CWE |
|---|---|
| Integer wrap/underflow | 190, 191 |
| Signed/unsigned confusion | 194, 195 |
| Truncation/narrowing | 197 |
| OOB read | 125 |
| OOB write | 787 |
| Copy size/bounds | 119, 120, 122 |
| Bounds-check bypass | 125/787 + 190 |
| Use-after-free / double free | 415, 416 |
| Allocator mismatch | 762, 763 |
| Format string | 134 |
| Type confusion | 843 |
| Uninitialized memory | 457 |
| Unbounded recursion | 674 |
| Untrusted array index | 129 |

## 4. Language profiles

The core is language-agnostic; a profile supplies sources, sinks, capacity syntax and
guard syntax.

### C / C++

- Sources: pointer/length parameters, `read/fread/recv/argv/getenv`, struct length fields.
- Sinks: `memcpy/memmove/memset/strcpy/sprintf/snprintf/malloc/calloc/realloc/alloca`, array index.
- Capacity: local arrays, constant allocation, struct fields, symbolic allocation size.
- Guards: early exits, `sizeof`, `MIN`, `assert`-only flagged.

### C#

- Sources: `Console.ReadLine`, request/body APIs, `Stream.Read`, `File.ReadAllBytes`, parameters.
- Sinks: `Array.Copy`, `Buffer.BlockCopy`, `Marshal.Copy`, `Unsafe.CopyBlock`,
  `NativeMemory.Alloc`, `Marshal.AllocHGlobal`, `stackalloc`, array index.
- Capacity: `new byte[N]`, `stackalloc byte[N]`.
- Caveat: managed arrays throw on OOB; only `Unsafe`/`Marshal`/`NativeMemory`/P-Invoke
  can corrupt native memory. Managed copies are reported as candidates.

### Java

- Sources: `Scanner.next*`, `System.in`, request APIs, `InputStream.read`, `Files.readAllBytes`.
- Sinks: `System.arraycopy`, `Arrays.copyOf`, `ByteBuffer.allocate`,
  `Unsafe.copyMemory`, array index.
- Capacity: `new byte[N]`, `ByteBuffer.allocate(N)`.
- Caveat: managed arrays/ByteBuffer bounds-check; `Unsafe` is the corruption path.

### Python

- Sources: `input`, `sys.argv`, `sys.stdin`, `open().read`, `os.read`, `socket.recv`,
  `struct.unpack`, `base64.b64decode`, `pickle.loads`, `json.loads`.
- Sinks: `ctypes.memmove`, `ctypes.memset`, `ctypes.string_at`,
  `ctypes.create_string_buffer`, `bytearray`, C-extension buffers.
- Capacity: `bytearray(N)`, `create_string_buffer(N)`.
- Caveat: pure Python containers bounds-check; interop/C-extension paths are the target.

## 5. Flow record

```text
Flow {
  language, file, function
  source: { kind, variable, line, code, external }
  steps: [{ line, code, kind, variable }]
  sink: { line, call, kind, role }
  sizeExpression, destination, destinationCapacity
  guards: [{ line, condition, operator, bound, bypassRisk, reason }]
  reachable, confidence, severity
  exploit: { primitive, cwe, pocShape, constraints, overflowBytes, fuzzTarget }
}
```

## 6. Multi-flow and deduplication

- One flow per distinct source root: different parameters, read calls, self-describing
  fields, and caller paths are not collapsed.
- Call sites expand parameter flows; include/visibility rules prevent same-name collisions.
- Callback parameters pair the handler target with the caller data that supplied it.
- Return summaries map callee parameter taint back to caller arguments.
- Deduplication key: file + sink line + sink call + sink kind + role + source + caller.
- The same allocation/copy expression is not a bug by itself: if allocation size and
  access size are the same wrapped expression, both wrap together.

## 7. Severity and confidence

| Severity | Rule |
|---|---|
| Critical | reachable unmanaged/controlled write primitive with attacker-controlled size/index |
| High | reachable OOB read, allocation wrap with divergent later access, unsafe check bypass |
| Medium | managed runtime candidate, unknown capacity, guarded-but-unverified, DoS |
| Low | theoretical, unreachable, assert-only, same-expression wrap without a divergent access |

Confidence is a heuristic. A finding is a candidate, not a proof; PoC/ASan/UBSan or a
debugger is required before disclosure.

## 8. Evidence requirements

Every finding must include:

1. Source line and how attacker data reaches it.
2. The exact transform chain and type widths.
3. Sink line and the size/index argument.
4. Destination capacity or an explicit “unknown”.
5. Guard state: none, sound, assert-only, or bypassable with reason.
6. Reachability from an entry point.
7. A PoC shape and a fuzzing target.

## 9. Implementation map

| Component | Responsibility |
|---|---|
| `NativeMemoryFlowService` | C/C++ sources, arithmetic, allocation/copy/index, guards, call sites, struct layout, callbacks, return summaries |
| `HighLevelMemoryFlowService` | C#/Java/Python managed/interop profiles using the same models |
| `DeserializationGadgetService` | .NET/Java/Kotlin source → deserializer → object graph, gadget-type/library index, dependency manifests, wrapper call sites ([details](deserialization-gadgets.md)) |
| `PocSynthesizer` | common exploit-hint schema and language-specific impact wording |
| `VulnerabilityScanner` | runs both engines, groups flows per sink, feeds reports/LLM |

## 10. High-level implementation notes

`HighLevelMemoryFlowService` applies the standard to C#/Java/Python/Kotlin:

- `BuildProjectCache(files)` parses methods and call sites across all high-level files;
  `AnalyzeFile` then serves cached results. If the cache is not built, analysis falls
  back to same-file expansion.
- Parameter flows are expanded through call sites (depth 3); caller destination
  capacities are propagated into the callee.
- Symbolic allocation capacities are recorded for `new byte[n]`, `stackalloc`,
  `Marshal.AllocHGlobal`, `NativeMemory.Alloc`, `ByteBuffer.allocate*`,
  `ctypes.create_string_buffer` and `bytearray`; a copy using the exact same
  allocation expression is not reported.
- Unmanaged provenance is tracked through `fixed` pointers, `Marshal`, `Unsafe`,
  `NativeMemory`, `stackalloc` and `ctypes`; a managed array copied through a fixed
  pointer is classified as an unmanaged copy.
- Managed copy APIs (`Array.Copy`, `System.arraycopy`) are reported as candidates;
  unmanaged/interop paths are High severity.
- Use-after-free is tracked through `Marshal.FreeHGlobal`, `Marshal.FreeCoTaskMem`,
  `NativeMemory.Free` and `Unsafe.freeMemory`; a later copy using the freed pointer is
  reported as UAF (critical for the destination, high for a source).
- Format-string flows are reported for `String.Format`, `StringBuilder.AppendFormat`
  and Java `String.format` when the format argument is attacker-controlled.
- Deserialization gadget chains are handled by `DeserializationGadgetService` using
  the same source → sink model; see [deserialization-gadgets.md](deserialization-gadgets.md).

Limitations: method resolution is name/arity based (class and namespace collisions are
approximated), the method parser is regex-based (attributes/generics/lambdas may be
missed), and managed type confusion and allocator-mismatch classes are not yet modeled
by the engine.

## 11. Adding a language

1. Add extensions and method/statement syntax.
2. Add source API patterns.
3. Add sinks with destination/size argument positions and managed/unmanaged flag.
4. Add capacity syntax.
5. Add guard syntax and check-helper recognition.
6. Reuse `NativeFlowPath`, `ExploitHint` and `PocSynthesizer`.
7. Add tests covering source, transform, sink, guard, and a safe same-expression case.
