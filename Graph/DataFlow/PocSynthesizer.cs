using System.Text;
using System.Text.RegularExpressions;

namespace OpenCodeReview.Graph.DataFlow;

/// <summary>
/// Deterministic exploit-hint synthesis for confirmed native memory flows.
/// The hint is derived from the traced source, size expression, destination
/// capacity and guard state — the LLM can enrich it, but it is not required
/// to invent the exploit shape from scratch.
/// </summary>
public static class PocSynthesizer
{
    public static ExploitHint Build(NativeFlowPath flow)
    {
        var hint = new ExploitHint
        {
            Confidence = flow.Confidence,
            OverflowBytes = flow.OverflowBytes
        };

        switch (flow.SinkKind)
        {
            case NativeSinkKind.Allocation:
                hint.Title = "Integer overflow leading to undersized allocation";
                hint.Primitive = "Integer wrap / truncation";
                hint.Cwe = "CWE-190";
                hint.Impact = flow.Reachable
                    ? "A wrapped size produces an undersized heap buffer; the subsequent copy/write overflows it, giving a controllable heap corruption primitive that can lead to RCE."
                    : "Potential heap corruption if the allocating function is reachable from an exported entry point.";
                break;

            case NativeSinkKind.ArrayIndex:
                hint.Title = "Out-of-bounds array access with attacker-controlled index";
                hint.Primitive = flow.Reachable ? "Out-of-bounds read/write" : "Potential out-of-bounds access";
                hint.Cwe = "CWE-787";
                hint.Impact = flow.Reachable
                    ? "Attacker-controlled index reaches a fixed-size array; adjacent stack/heap memory can be read or overwritten, leading to info leak, crash, or control-flow hijack."
                    : "Out-of-bounds access if the function is reachable from an exported entry point.";
                break;

            case NativeSinkKind.BoundsCheckBypass:
                hint.Title = "Bounds-check bypass via integer wrap/underflow";
                hint.Primitive = "Bounds-check bypass";
                hint.Cwe = "CWE-190";
                hint.Impact = flow.Reachable
                    ? "The guard expression can wrap on unsigned arithmetic, making the check pass for an out-of-range offset/length; the following access becomes an OOB read/write primitive."
                    : "Potential bounds-check bypass if the function is reachable.";
                break;

            case NativeSinkKind.FormatString:
                hint.Title = "Attacker-controlled format string / unbounded write";
                hint.Primitive = "Unbounded write";
                hint.Cwe = "CWE-134";
                hint.Impact = flow.Reachable
                    ? "Format specifiers (%n/%s) and unbounded output can corrupt memory and leak stack data; exploitation can yield arbitrary write and RCE."
                    : "Potential memory corruption if the sink is reachable.";
                break;

            case NativeSinkKind.UnboundedCopy:
                hint.Title = "Unbounded copy into fixed-size buffer";
                hint.Primitive = "Unbounded write";
                hint.Cwe = "CWE-787";
                hint.Impact = flow.Reachable
                    ? "No length limit is applied; a long input overwrites adjacent stack/heap memory and can hijack control flow (saved return address, function pointers)."
                    : "Potential memory corruption if the sink is reachable.";
                break;

            default:
                hint.Title = "Out-of-bounds memory copy with attacker-controlled size";
                hint.Primitive = "Out-of-bounds write";
                hint.Cwe = "CWE-787";
                hint.Impact = flow.Reachable
                    ? "The copy length is derived from attacker data and exceeds the destination buffer; this is a controllable write primitive suitable for RCE (return address / allocator metadata corruption)."
                    : "Potential out-of-bounds write if the sink is reachable from an exported entry point.";
                break;
        }

        if (flow.SinkKind == NativeSinkKind.MemoryCopy && flow.SinkRole == "src")
        {
            hint.Primitive = "Out-of-bounds read";
            hint.Cwe = "CWE-125";
            hint.Impact = "Out-of-bounds read; leaks heap/stack contents (ASLR or pointer disclosure) or crashes the process.";
        }

        if (IsManagedLanguage(flow.Language))
            ApplyManagedHint(flow, hint);

        hint.PocShape = BuildPocShape(flow);
        hint.Constraints = BuildConstraints(flow);
        hint.FuzzTarget = flow.Reachable
            ? $"libFuzzer/AFL++: drive {flow.Function}() with the input shape above and run under ASan/UBSan."
            : $"Add a fuzz target for {flow.Function}() once reachability is confirmed.";
        return hint;
    }

    private static bool IsManagedLanguage(string language) =>
        language.Equals("csharp", StringComparison.OrdinalIgnoreCase) ||
        language.Equals("java", StringComparison.OrdinalIgnoreCase) ||
        language.Equals("kotlin", StringComparison.OrdinalIgnoreCase) ||
        language.Equals("python", StringComparison.OrdinalIgnoreCase);

    private static bool IsUnmanagedSink(NativeFlowPath flow) =>
        Regex.IsMatch(flow.SinkCall,
            @"\b(Marshal|Unsafe|NativeMemory|stackalloc|ctypes|memmove|memset|string_at|AllocHGlobal|copyMemory|CopyBlock)\b",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));

    private static void ApplyManagedHint(NativeFlowPath flow, ExploitHint hint)
    {
        bool unmanaged = IsUnmanagedSink(flow);

        if (flow.SinkKind is NativeSinkKind.MemoryCopy or NativeSinkKind.UnboundedCopy)
        {
            hint.Title = unmanaged
                ? "Unmanaged/interop copy with attacker-controlled size"
                : "Managed copy with attacker-controlled length";
            hint.Primitive = unmanaged ? "Unmanaged out-of-bounds write/read" : "Length/offset taint";
            hint.Cwe = flow.SinkRole == "src" ? "CWE-125" : "CWE-787";
            hint.Impact = unmanaged
                ? "The copy reaches unmanaged memory (P/Invoke, Unsafe, Marshal or ctypes); a wrapped length/offset can corrupt native memory or read out of bounds."
                : "Managed runtimes normally bounds-check arrays and throw instead of corrupting memory. Verify whether this copy reaches unmanaged memory or bypasses checks through Unsafe/Marshal/P/Invoke.";
        }
        else if (flow.SinkKind == NativeSinkKind.Allocation)
        {
            hint.Title = unmanaged
                ? "Unmanaged allocation with wrapped size"
                : "Managed allocation with attacker-controlled size";
            hint.Primitive = "Size arithmetic / integer wrap";
            hint.Cwe = "CWE-190";
            hint.Impact = unmanaged
                ? "An unmanaged allocation receives a wrapped size; later writes can corrupt the native heap."
                : "Managed allocation may throw OutOfMemory/Overflow instead of corrupting memory; confirm the buffer is later wrapped by Unsafe/Marshal/P-Invoke.";
        }
        else if (flow.SinkKind == NativeSinkKind.BoundsCheckBypass)
        {
            hint.Title = "Managed bounds-check bypass via integer wrap";
            hint.Primitive = "Bounds-check bypass";
            hint.Cwe = "CWE-190";
            hint.Impact = "Signed/width overflow in the check can let an out-of-range offset/length reach a managed or interop access; confirm whether the sink is an unmanaged copy.";
        }
    }

    private static string BuildPocShape(NativeFlowPath flow)
    {
        var cap = flow.DestinationCapacity;
        var overflow = flow.OverflowBytes;
        long deltaValue = overflow is long d0 ? d0 : 0;

        if (flow.SinkKind == NativeSinkKind.BoundsCheckBypass)
        {
            return $"Craft offset/length values so the check '{flow.SizeExpression}' wraps on unsigned arithmetic " +
                   "(e.g. offset > len in 'len - offset', or offset + len overflows); the check returns true " +
                   "while the real access is out of bounds. Confirm the type widths and the earlier invariant " +
                   "that offset <= len.";
        }

        string target;
        if (deltaValue > 0 && cap is long c)
            target = $"make the size {c + deltaValue} bytes (0x{c + deltaValue:X}), overflowing the {c}-byte destination by {deltaValue}";
        else if (cap is long c2)
            target = BuildTargetPhrase(flow, c2);
        else
            target = "make the size larger than the real buffer";

        var dst = string.IsNullOrEmpty(flow.Destination) ? "the destination" : flow.Destination;
        var sinkAt = $"L{flow.SinkLine} ({flow.SinkCall.Trim()})";

        // Expanded struct-field flow: keep the field origin (offset/size) and
        // show which caller source populated it.
        if (flow.FieldOrigin is { } origin)
        {
            var provider = flow.Source.Kind switch
            {
                NativeSourceKind.ReadCall => $"{flow.Source.Variable}() at L{flow.Source.Line}",
                NativeSourceKind.Stdin => $"stdin at L{flow.Source.Line}",
                NativeSourceKind.Argv => $"argv at L{flow.Source.Line}",
                NativeSourceKind.Environment => $"getenv() at L{flow.Source.Line}",
                NativeSourceKind.Parameter => $"parameter '{flow.Source.Variable}'",
                _ => $"input at L{flow.Source.Line}"
            };
            var chain = flow.CallChain.Count > 0
                ? $" The field is supplied by {provider} in the call chain {string.Join(" → ", flow.CallChain)}."
                : $" The field is supplied by {provider}.";

            return $"Craft an input record where you {target} via field '{origin.Variable}'" +
                   (origin.FieldOffset is long off
                       ? $" (offset {off}, {origin.FieldSize ?? 0} bytes)"
                       : "") +
                   $".{chain} The size expression " +
                   $"'{flow.SizeExpression}' reaches {sinkAt} copying into {dst}" +
                   (cap is not null ? $" (capacity {cap})." : ". ");
        }

        return flow.Source.Kind switch
        {
            NativeSourceKind.StructField =>
                $"Craft an input record where you {target} via field '{flow.Source.Variable}' (read at L{flow.Source.Line}). " +
                $"The size expression '{flow.SizeExpression}' reaches {sinkAt} copying into {dst}" +
                (cap is not null ? $" (capacity {cap})." : ". "),

            NativeSourceKind.ReadCall =>
                $"Send a record whose length prefix / count is chosen to {target}; it is read by {flow.Source.Variable}() at L{flow.Source.Line} " +
                $"and used as '{flow.SizeExpression}' at {sinkAt}" +
                (cap is not null ? $" into {dst} (capacity {cap})." : ". "),

            NativeSourceKind.Stdin =>
                $"Feed standard input longer than the {dst} capacity into gets() at {sinkAt}; the copy is unbounded and overwrites adjacent memory.",

            NativeSourceKind.Argv =>
                $"Invoke the program with an argv element chosen to {target}; it flows to '{flow.SizeExpression}' at {sinkAt}. ",

            NativeSourceKind.Environment =>
                $"Set an environment variable chosen to {target}; getenv() returns it and it reaches {sinkAt}. ",

            NativeSourceKind.Parameter =>
                $"Call {flow.Function}() with attacker-controlled data chosen to {target} through parameter '{flow.Source.Variable}'. " +
                $"It reaches {sinkAt}" +
                (cap is not null ? $" into {dst} (capacity {cap})." : ". "),

            _ =>
                $"Provide input that will {target} at {sinkAt}. "
        } + (flow.IntegerWrapRisk
            ? " Choose the value to wrap the size arithmetic first (e.g. a 64-bit length multiplied/shifted then truncated to 32 bits)."
            : "");
    }

    /// <summary>
    /// Turn a size expression into an actionable field value where possible:
    /// "count * 4" with a 64-byte destination => set count to 17 (0x11).
    /// </summary>
    private static string BuildTargetPhrase(NativeFlowPath flow, long cap)
    {
        var expr = flow.SizeExpression.Trim();

        var mul = Regex.Match(expr,
            @"^(?<var>[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*\*\s*(?<n>\d+)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (mul.Success && long.TryParse(mul.Groups["n"].Value, out var factor) && factor > 0)
        {
            var need = (cap / factor) + 1;
            return $"set '{mul.Groups["var"].Value}' to {need} (0x{need:X}), so '{expr}' becomes {need * factor} bytes (destination {cap})";
        }

        var shift = Regex.Match(expr,
            @"^(?<var>[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*<<\s*(?<k>\d+)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (shift.Success && long.TryParse(shift.Groups["k"].Value, out var k) && k < 63)
        {
            var need = (cap >> (int)k) + 1;
            return $"set '{shift.Groups["var"].Value}' to {need} (0x{need:X}), so '{expr}' becomes {need << (int)k} bytes (destination {cap})";
        }

        var add = Regex.Match(expr,
            @"^(?<var>[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*\+\s*(?<n>\d+)$",
            RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (add.Success && long.TryParse(add.Groups["n"].Value, out var addend))
        {
            var need = Math.Max(0, cap - addend + 1);
            return $"set '{add.Groups["var"].Value}' to {need} (0x{need:X}), so '{expr}' becomes {need + addend} bytes (destination {cap})";
        }

        return $"make the size exceed {cap} bytes (e.g. {cap + 1})";
    }

    private static string BuildConstraints(NativeFlowPath flow)
    {
        var parts = new List<string>();

        if (flow.AssertOnly)
            parts.Add("The only check is an assert(); it is compiled out under NDEBUG, so release builds are exposed.");

        if (flow.Guards.Count > 0)
        {
            var checks = flow.Guards
                .Where(g => !string.IsNullOrEmpty(g.Condition))
                .Take(4)
                .Select(g => $"L{g.Line}: {g.Condition.Trim()}");
            var joined = string.Join("; ", checks);
            if (joined.Length > 0)
                parts.Add($"Existing checks do not bound this expression on the traced path ({joined}).");
        }

        if (!flow.Reachable)
            parts.Add("Reachability from an exported entry point is not proven — verify the callers before treating this as exploitable.");

        if (flow.CallChain.Count > 0)
            parts.Add($"Call chain: {string.Join(" → ", flow.CallChain)}.");

        if (flow.SinkKind == NativeSinkKind.Allocation)
            parts.Add("Confirm that a later access uses a different size/index expression; if every access uses the same wrapped expression, the allocation is undersized but not overflowed (same-expression wrap alone is not exploitable).");

        if (flow.SinkKind == NativeSinkKind.BoundsCheckBypass)
            parts.Add("Verify the arithmetic type/width in the check and the invariant before it (e.g. offset <= len). A check is only sound if the subtraction/addition cannot wrap.");

        if (IsManagedLanguage(flow.Language))
            parts.Add("Managed code normally throws instead of corrupting memory; confirm the path uses Unmanaged/Unsafe/Marshal/P-Invoke or otherwise bypasses runtime bounds checks.");

        if (flow.FieldOrigin is { } origin && origin.FieldOffset is long off)
            parts.Add($"Field '{origin.Variable}' starts at struct offset {off} ({origin.FieldSize ?? 0} bytes); account for packing/endianness when building the input.");

        if (flow.DestinationCapacity is null)
            parts.Add("Destination capacity is not statically known; confirm the real allocation size.");

        parts.Add("Build with ASan/UBSan and run the input under a debugger to confirm the faulting write/read.");

        return string.Join(" ", parts);
    }

    public static string Summarize(IReadOnlyList<NativeFlowPath> flows)
    {
        if (flows.Count == 0) return "No native memory flow confirmed.";

        var best = flows[0];
        var sb = new StringBuilder();
        sb.Append($"{best.Exploit?.Title ?? best.SinkKind.ToString()} — ");
        var sourceText = best.FieldOrigin is { } origin
            ? $"{origin.Describe()} populated by {best.Source.Describe()}"
            : best.Source.Describe();
        sb.Append($"{sourceText} reaches {best.SinkCall.Trim()} at L{best.SinkLine}");
        sb.Append(best.DestinationCapacity is long cap
            ? $" (destination {best.Destination} capacity {cap})"
            : "");
        sb.Append(". ");
        sb.Append(flows.Count > 1
            ? $"{flows.Count} distinct source-to-sink paths were confirmed. "
            : "One source-to-sink path was confirmed. ");
        sb.Append(best.Exploit?.Impact ?? "");
        if (!string.IsNullOrEmpty(best.Exploit?.PocShape))
            sb.Append($" PoC: {best.Exploit.PocShape}");
        if (best.Exploit?.OverflowBytes is long delta && delta > 0)
            sb.Append($" Estimated overflow: {delta} bytes.");
        return sb.ToString();
    }
}
