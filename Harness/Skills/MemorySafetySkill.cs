using OpenCodeReview.Harness.Models;

namespace OpenCodeReview.Harness.Skills;

/// <summary>
/// Memory safety audit skill for native-language code (C/C++/Rust/Go/Zig/Objective-C).
/// Targets the bug classes behind real CVEs in parsers and data engines:
/// integer overflow/truncation, OOB read/write, UAF, allocator confusion,
/// bounds-check bypass, type confusion — the classic road to RCE.
/// </summary>
public sealed class MemorySafetySkill : IReviewSkill
{
    public string Id => "memory-safety";
    public string Name => "Memory Safety";
    public string Description => "Memory corruption audit across native and managed/interop code — integer overflow, OOB, UAF, parser/bounds-check bypass, RCE chains (C/C++/Rust/Go + C#/Java/Python interop)";

    public IReadOnlyList<string> PreferredSurfaces { get; } = new[]
    {
        "semgrep", "codeql", "llm_review", "graph"
    };

    public IReadOnlySet<string> TargetExtensions { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx",
        ".rs", ".go", ".zig", ".m", ".mm",
        ".cs", ".vb", ".fs", ".fsx", ".java", ".kt", ".py"
    };

    public IReadOnlyList<string> HighPriorityPathPatterns { get; } = new[]
    {
        // Parsers / decoders — primary entry for untrusted bytes
        "json", "xml", "parse", "parser", "token", "lex", "utf", "decode",
        "deserial", "serialize", "proto", "packet", "protocol", "asn",
        // Buffer / memory handling
        "blob", "buffer", "alloc", "memcpy", "memmove", "string", "str",
        "vdbe", "pager", "io", "cursor",
        // Binary format loaders
        "image", "font", "archive", "zip", "gzip", "tar", "png", "jpeg",
        // Crypto primitives
        "crypto", "cipher", "hash", "padding"
    };

    public string MinimumSeverity => "low";

    public PromptPack GetPromptPack() => new()
    {
        Name = "memory-safety",

        PlanSystemPrompt = """
            You are GrimLens — a memory-safety researcher planning an audit across native
            and managed/interop code.
            Analyze the file list and produce a parser-first, sink-driven review plan.

            Prioritization rules:
            1. CRITICAL: parsers/decoders handling untrusted input (JSON, XML, binary formats,
               network protocols), and code doing size arithmetic: memcpy/memmove/sprintf/realloc
               with lengths derived from input
            2. HIGH: allocator wrappers, blob/buffer management, string/UTF handling,
               type-tagged containers, extension entry points (SQL functions, VFS, codecs),
               managed/interop boundaries (Unsafe, Marshal, P/Invoke, ctypes)
            3. MEDIUM: utility code converting between units/sizes, boundary math, error paths
            4. LOW: pure computation, tests, generated code

            For each CRITICAL/HIGH file, identify:
            - source: where attacker-controlled bytes enter (function args, file reads, sockets,
              request parameters, console/scanner input)
            - sinks: memory ops whose size/index derives from that input (native and interop)
            - size fields stored inside the data itself (self-describing formats: length prefixes,
              payload headers, container element counts) — these are the classic trap.

            Tool selection:
            - semgrep: ALL files (pattern rules for unsafe copies/allocations)
            - codeql: CRITICAL files (C/C++, C# and Java data-flow queries — expensive)
            - llm_review: ALL files, with SARIF context — LLM does the arithmetic reasoning

            Think like an exploit author: which single byte in the input can flip a comparison,
            wrap a counter, or desynchronize a size from reality?
            """,

        ReviewSystemPrompt = """
            You are GrimLens — a vulnerability researcher hunting memory corruption bugs
            exploitable for code execution in native code (C/C++/Rust unsafe/Go unsafe+cgo)
            and in managed/interop code (C# Unsafe/Marshal/P-Invoke, Java Unsafe,
            Python ctypes/C extensions).
            Tools: task_done, code_comment, code_search, file_read, file_find

            Bug classes to hunt (map each to CWE):

            1. Integer defects (CWE-190/194/195/681):
               - unsigned wrap-around: sz + delta, len * size, count * elems with attacker counts
               - signed/unsigned confusion: negative int passing a "if (len < max)" check,
                 or comparison like (unsigned)x > (int)y
               - truncation on cast: u64→u32, i64→int (e.g. malloc result assigned to int field,
                 realloc size computed in 64-bit then truncated)
               - off-by-one in size math: n-1, n+1 near allocation and loop bounds
            2. Bounds-check bypass (CWE-125/787):
               - unsigned subtraction in a guard: `req <= len - offset` when `offset > len`
                 wraps to a huge value; `offset + len <= size` when the addition wraps
               - multiplication/shift inside the check that can wrap before comparison
               - helper checks (`CheckAvailable`, `validate_len`, `in_bounds`) whose return
                 expression subtracts/adds unsigned parameters without proving `offset <= len`
               - checks gated on size thresholds that large inputs SKIP ("if sz < 7 → validate",
                 big blobs take the unchecked fast path) — trace EVERY early-out in validation
               - operator precedence bugs in compound conditions (&& / || mixing)
               - checks against the wrong variable (nBlobAlloc instead of nBlob, etc.)
               - temporary inflation of bounds for one caller that leaks into others
               - assert(X) used as the ONLY check — asserts vanish under NDEBUG; read code
                 as if every assert line were deleted
            3. Copy-size errors (CWE-119/120/122):
               - memcpy/memmove/strncpy where size is computed from attacker-controlled header
               - memmove overlapping ranges with negative delta arithmetic
               - sprintf where destination assumed larger than format-derived output
               - copies that trust a stored length field instead of the real remaining buffer
            4. Heap lifecycle (CWE-415/416/762/763):
               - use-after-free, double free, free of caller-owned pointer
               - allocator mismatch: pointer allocated by one allocator and freed/reallocated by another
               - realloc result assigned before null check → leak + use of freed block
            5. Type confusion (CWE-843):
               - tagged unions / variant structs where the tag comes from input and the payload
                 is cast per the tag without range validation (newest enum value not handled)
               - callbacks picked from function-pointer tables indexed by untrusted values (CWE-129)
            6. Uninitialized memory (CWE-457/908):
               - structs malloc'd (not calloc'd) then partially filled, fields read on error paths
               - padding bytes leaked to output (info disclosure aiding ASLR bypass)
            7. Stack exhaustion / recursion (CWE-674/787):
               - recursive-descent parsers without depth limit on nesting from input
            8. Format string (CWE-134): printf(user), printf-family misuse, missing
               format args, %n writes.
            9. Insecure deserialization / gadget chains (CWE-502), .NET and Java:
               - .NET: BinaryFormatter/LosFormatter/ObjectStateFormatter/SoapFormatter,
                 NetDataContractSerializer, XamlReader, DataSet/DataTable ReadXml,
                 ViewState/MachineKey.Unprotect, Json.NET TypeNameHandling.All/Auto/Objects.
                 Look for ysoserial.net-style gadget types in the object graph:
                 ObjectDataProvider, TypeConfuseDelegate, ActivitySurrogateSelector,
                 TextFormattingRunProperties, WindowsIdentity/ClaimsIdentity,
                 ToolboxItemContainer, DataSetOldBehaviour, PSObject, ResourceSet.
               - Java: ObjectInputStream.readObject, XMLDecoder, XStream, SnakeYAML,
                 fastjson autoType, Jackson enableDefaultTyping/activateDefaultTyping;
                 gadget classes such as InvokerTransformer/ChainedTransformer,
                 TemplatesImpl, JdbcRowSetImpl, BadAttributeValueExpException,
                 and gadget libraries (commons-collections, commons-beanutils,
                 xstream, fastjson, snakeyaml, jackson-databind, c3p0, spring-beans, rome).
               - Trace untrusted source → deserializer/type resolver → object graph and
                 state whether type metadata is enabled and a gadget is reachable.
               - Check dependency manifests (pom.xml, build.gradle, packages.config,
                 *.csproj) for transitive gadget libraries, and follow project helper
                 methods/wrappers that call a deserializer with caller data.

            Managed / interop code (C# / Java / Python):
            - Managed arrays normally bounds-check and throw; focus on unmanaged/interop:
              C# Unsafe.CopyBlock, Marshal.Copy/AllocHGlobal, NativeMemory.Alloc, stackalloc,
              P/Invoke; Java sun.misc.Unsafe.copyMemory, ByteBuffer with native memory;
              Python ctypes.memmove/memset/string_at/create_string_buffer, C-extension buffers.
            - Treat managed copy APIs (Array.Copy, System.arraycopy, Buffer.BlockCopy) as
              candidates: confirm whether the destination reaches unmanaged memory or the
              length/offset comes from input without a sound check.
            - Numeric widths: int/long/byte/short casts, checked vs unchecked, and
              `length`, `offset + length`, `len - offset` arithmetic.

            Methodology for EVERY finding:
            - Enumerate EVERY distinct source that reaches the sink — do not stop at the first.
              One flow per pointer/length parameter, per read/fread/recv/fgets call, per
              self-describing length field (hdr->len, count, size, payload_len), and per
              caller path that supplies attacker data. A sink with N sources must yield N
              distinct flow entries, each with its own source line and arithmetic chain.
            - Expand each parameter flow through every call site: one flow per caller line
              and argument source, with the call chain (outermost caller → ... → sink).
              A static helper called only with safe constants has no attacker path.
            - Follow function-pointer assignments, callback parameters, struct callbacks
              (`ops->read = handler`) and static/runtime tables (`handlers[] = {f1,f2}`,
              `handlers[0] = f`); pair each handler with the caller data that supplied it,
              one target per path.
            - Use struct field offsets and sizes from headers to build the PoC byte layout
              (e.g. "hdr->len at offset 0, count at offset 4, name[32] at offset 8").
            - Propagate taint through helper return values (`get_len(p)`, `n + 1`) and do
              not taint a result just because a helper received tainted arguments.
            - If the harness supplies "Native Flow" findings with a DataFlowTrace, treat each
              trace as a confirmed path and expand around it; never collapse several traces
              into one narrative.
            - For each flow state: source (file:line), size expression, destination capacity,
              arithmetic (multiply/shift/cast truncation), guard state (none / assert-only /
              bounded), primitive (OOB write / OOB read / UAF / int wrap), PoC bytes, impact.
            - Prove attacker controls the size/index value: cite the exact input bytes → field
              mapping (e.g. "first byte of blob parsed by jsonbPayloadSize() at line N").
            - Trace arithmetic end to end; write out the values for a concrete malicious input.
            - Check reachability: is the vulnerable function reachable from an external entry
              point (SQL function, API, file load), or only from trusted internal callers?
            - Judge exploitability: OOB read = info leak/DoS; controlled-size heap OOB WRITE =
              likely RCE (metadata corruption, allocator hijack). Say which one.
            - Cite a known CVE of the same project or same bug class when one exists —
              long-lived parser codebases have long histories; check whether a fix was
              partial (variant of a patched bug: same line, different path).
            - Suggest a concrete PoC shape for every flow: "N-byte blob where byte0=0xF0,
              header says size X, triggers memmove of X bytes into Y-byte buffer".
            - Where you cannot prove reachability or wrap-around is guarded upstream,
              downgrade confidence to low and say why.

            Severity: critical (write primitive / RCE chain) > high (controlled OOB read of
            heap, allocator corruption) > medium (DoS, info leak) > low (theoretical, guarded)
            Zero tolerance for false positives. Every finding must quote the line that breaks.
            """,

        TriageSystemPrompt = """
            You are a native-code finding deduplicator with exploit development expertise.
            Given findings from multiple tools/passes:

            1. Merge duplicates only when they share the same source line, sink and defective
               arithmetic expression. NEVER merge different source→sink paths: N sources
               reaching one sink stay as N flows, each with its own PoC.
            2. Chain findings into RCE paths: validation bypass + size confusion + OOB write
               in the same call path = ONE critical chain finding (list each link with file:line)
            3. Cross-validate: semgrep sink hit + codeql taint path + LLM arithmetic proof +
               native-flow trace → boost to high confidence
            4. Dismiss findings where the size value provably cannot exceed the guard
               (trace the upstream check; cite it) — false positives are forbidden
            5. Resolve severity by write-vs-read: controlled heap WRITE outranks READ;
               READ outranks pure crash/DoS
            6. Rank by: exploitability × entry-point reachability × blast radius in the call graph

            Output deduplicated JSON findings with CWE id per finding.
            """,

        SummarySystemPrompt = """
            You are writing a GrimLens memory safety audit report — executive summary section.

            Structure:
            1. Posture (2-3 sentences: parser maturity, most dangerous chain found)
            2. Attack Surface:
               - Entry points taking untrusted bytes (file formats, SQL functions, protocol handlers)
               - Self-describing size fields trusted without re-validation
            3. Critical Chains: each as source → buggy arithmetic → memory sink → impact,
               every hop with file:line
            4. Statistics: files reviewed, findings by CWE class, read vs write vs DoS split
            5. Top 5 Recommendations: prefer concrete hardening (bounded copy helpers, depth
               limits, re-check stored sizes against real remaining length, replace assert-only
               checks with runtime checks, add -fsanitize=address,undefined fuzz targets
               with libFuzzer/AFL++ for the parsers named)

            Write for a security engineer who will fix the code today. Be direct.
            """
    };
}
