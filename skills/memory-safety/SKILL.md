# Memory Safety Skill

Focus: memory corruption across native and managed/interop code (C/C++/Rust unsafe/Go
cgo/Zig, plus C#/Java/Python interop) — the bug classes behind real CVEs: integer
overflow/truncation, OOB read/write, use-after-free, double free, allocator mismatch,
bounds-check bypass, type confusion, format string, uninitialized memory,
unbounded recursion, and insecure deserialization gadget chains (.NET/Java).

## Methodology
1. Triage SARIF findings from Semgrep/CodeQL (C/C++ rules) and the built-in native-flow
   findings (`Native Flow + Size Arithmetic`) with their `DataFlowTrace`.
2. Map untrusted bytes → size fields stored *inside* the data (length prefixes,
   payload headers, element counts). Each field is a separate source.
3. Trace every arithmetic step from that field to a memcpy/memmove/sprintf/realloc/index sink:
   multiplication, left shift, signed/unsigned conversion, 64→32 truncation.
4. Hunt validation bypass: threshold-gated checks, assert-only checks (gone under NDEBUG),
   precedence bugs, temporary bounds inflation. Also audit the check arithmetic itself:
   unsigned `len - offset` (offset > len), `offset + len` overflow, multiplication/shift
   in comparisons, and helper checks like `CheckAvailable()` whose return expression
   subtracts unsigned parameters.
5. Enumerate **every** distinct source→sink path for a sink — one per parameter, read call,
   self-describing field, and caller. Do not stop at the first. Report the flow count.
6. Expand parameter flows through every call site (call chain `main → wrapper → parse`).
   Static helpers called only with safe constants are suppressed. Follow function-pointer
   assignments, callback parameters (pair handler with caller data), struct callbacks
   (`ops->read`) and static/runtime tables.
7. Parse `struct`/`union`/`typedef` headers for field offsets and array sizes; use them
   as destination capacity and as the PoC byte layout (`hdr->len` at offset 0, `name[32]`
   at offset 8, etc.).
8. For each flow produce: source (file:line), call chain, size expression, destination
   capacity, guard state (none / assert-only / bounded), primitive (OOB write/read,
   int wrap, UAF), PoC byte sketch, reachability, and impact.
9. Chain findings into exploit paths: bypass + size confusion + OOB write = RCE.
   Propagate taint through helper return values (`get_len(p)`, `n + 1`); do not taint a
   result merely because a helper received tainted arguments.

## Built-in native-flow engine
`Graph/DataFlow/NativeMemoryFlowService.cs` runs on every `.c/.h/.cpp` file and emits:
- one finding per sink, each carrying **all** confirmed source→sink paths (`Flows`)
- a deterministic `ExploitHint` (primitive, CWE, PoC shape, constraints, overflow bytes)
- guard analysis that drops paths provably bounded by `if (n > sizeof(buf)) return;`
  and flags `assert`-only checks.

## Managed/interop flow
`Graph/DataFlow/HighLevelMemoryFlowService.cs` applies the same model to C#/Java/Python:
managed array copies are candidates, while `Unsafe`/`Marshal`/`NativeMemory`/`stackalloc`
(C#), `Unsafe.copyMemory` (Java) and `ctypes` (Python) are the unmanaged corruption paths.
It builds a project-wide method/call-site index, expands parameter flows through
call sites, propagates caller capacities, tracks symbolic allocation sizes and
`fixed`/pinned pointer provenance. The common model and language profiles are
documented in `docs/memory-flow-standard.md`.

## Deserialization gadgets (.NET / Java / Kotlin)
`Graph/DataFlow/DeserializationGadgetService.cs` traces untrusted source → deserializer /
type resolver → object graph. It indexes gadget types and libraries across the project,
reads dependency manifests (`pom.xml`, `packages.config`, `*.csproj`, Gradle) so
transitive gadget libraries count, and follows deserialization wrapper methods across
files. It flags type metadata (`TypeNameHandling.All/Auto/Objects/Arrays`, Jackson
default typing, fastjson autoType). .NET gadget names follow the public
[ysoserial.net](https://github.com/pwntester/ysoserial.net) catalogue; attribution and
license are in `docs/third-party-notes.md`, details in `docs/deserialization-gadgets.md`.

Severity: critical (write primitive / RCE chain) > high (controlled heap OOB read,
allocator corruption) > medium (DoS, info leak) > low (guarded/theoretical).
Zero false positives — quote the line that breaks.
