# Native memory-flow engine (C/C++ buffer overflow + exploit hints)

> This page covers the native (C/C++) profile. The common model and the C#/Java/Python
> profiles are defined in [memory-flow-standard.md](memory-flow-standard.md).

GrimLens now runs a dedicated native memory-corruption pass on every `.c`, `.h`,
`.cpp`, `.cc`, `.cxx`, `.hpp` file. It replaces the old "flag every `memcpy`" behaviour
with a real source → size-arithmetic → sink trace, and attaches a deterministic
exploit hint to each confirmed path.

## What it detects

| Stage | Examples |
|---|---|
| Sources | function pointer/length parameters, `read/pread/recv/recvfrom/fread/fgets/gets`, `argv`, `getenv`, self-describing fields (`hdr->len`, `pkt->count`, `payload.size`) |
| Arithmetic | `len + 1`, `count * elem_size`, `n << 2`, `(uint32_t)u64_len` truncation, `realloc` growth |
| Sinks | `memcpy/memmove/memset/bcopy/strncpy`, `strcpy/strcat/gets/sprintf/vsprintf`, `snprintf`, `malloc/calloc/realloc/alloca`, `buf[attacker_index]` |
| Guards | early exits (`if (n > sizeof(buf)) return;`), positive blocks, `MIN/CLAMP`, `assert` treated as **not** a guard (NDEBUG) |
| Flow enumeration | every distinct source that reaches a sink becomes its own path — N sources → N paths, never collapsed |
| Return summaries | taint returned by helper functions is propagated into the caller (`get_len(p)`, `add_one(n)`, chained helpers) with parameter-to-argument mapping |
| Bounds-check bypass | flags guards whose arithmetic can wrap: `offset + len <= size`, `req <= len - offset`, and check helpers like `CheckAvailable()` whose return expression subtracts unsigned parameters |
| Call-site expansion | parameter flows are expanded through every caller; N call sites with attacker data → N paths with a call chain (e.g. `main → wrapper → parse_packet`) |
| Include-aware resolution | static functions resolve only within their own file; non-static calls resolve through `#include`/prototype declarations, filtering same-name collisions |
| Function pointers | local/global assignments (`cb = handler;`), callback parameters (`process(handler)` → `cb(...)`) with context-sensitive handler/data pairing, struct callbacks (`ops->read = handler; ops->read(...)`), static tables (`handlers[] = {f1,f2}`), and constant-index runtime table writes (`handlers[0] = f;`) |
| Struct layout | `struct`/`union`/`typedef` headers are parsed per file/include closure for field offsets, sizes, arrays, packing; `s->buf[64]` is used as the destination capacity |

## Project index

Before the parallel file pass, GrimLens builds a project-wide index from every native
file: functions, `struct`/`union` layouts (field offsets/sizes), and call sites. That
index is what enables caller expansion and cross-header destination capacities. The
scanner builds it once via `NativeMemoryFlowService.BuildProjectCache(files, ct)`; per-file
analysis then reads cached results. The build is cancellation-aware and falls back to
per-file analysis if the scan time budget is reached.

## Output

Each native finding carries:

- `Flows` — all confirmed `NativeFlowPath` objects (source, steps, size expression,
  destination capacity, guards, reachability, confidence, severity, call chain).
- `Exploit` — `ExploitHint` with:
  - `Title`, `Primitive` (OOB write/read, integer wrap), `Cwe`
  - `PocShape` — concrete input shape (field, offset, value, sink, overflow bytes)
  - `Constraints` — missing/bypassed checks, assert-only, reachability caveat,
    call chain, struct packing note
  - `OverflowBytes` when the size is statically known
  - `FuzzTarget` — libFuzzer/AFL++ suggestion
- `DataFlowTrace` — short `L<source> KIND via <caller>:<line> → L<sink>` list used by
  the LLM and CLI.

The HTML/JSON reports and the CLI print the exploit hint, and the HTML report has an
expandable list of all distinct paths, including caller chains and field offsets.

### Call-site expansion

A sink inside `parse_msg(data)` is first traced to the parameter. The project index
then finds every call site of `parse_msg` and evaluates the corresponding argument:

```c
read(0, buf, sizeof(buf));
parse_msg(buf);                 // flow: read() -> parse_msg memcpy
parse_msg((unsigned char *)argv[1]); // flow: argv -> parse_msg memcpy
```

Both flows are reported separately with `CallChain = ["main", "parse_msg"]`.
Call-site resolution is include-aware: a static helper only accepts call sites in
its own file; a non-static function accepts callers in the same file, files in the
include closure, or files that see its prototype in a header. Same-name collisions
across unrelated files are filtered, and simple overloads are disambiguated by
argument count. If a non-API function is only ever called with a safe constant, its
parameter flow is suppressed. Functions declared in a header keep one
lower-confidence "external caller" flow because callers outside the project may exist.

Simple function pointers are resolved too:

```c
void (*cb)(const unsigned char *, size_t) = sink_fn;
cb(buf, n);                 // treated as sink_fn(buf, n)
```

The same applies to callback parameters, struct callbacks and static tables:

```c
void process(void (*cb)(const unsigned char *, size_t), const unsigned char *p, size_t n) {
    cb(p, n);               // each caller binding becomes a call site
}
typedef struct { void (*read)(const unsigned char *, size_t); } ops_t;
ops_t ops = { .read = sink_fn };
ops.read(buf, n);           // resolved to sink_fn
static void (*handlers[2])(const unsigned char *, size_t) = { f1, f2 };
handlers[0](buf, n);        // resolved to f1 (constant index)
```

Parameter/field bindings are context-insensitive: if one callback slot is invoked
with different targets in different callers, each target becomes a separate path.

Callback **parameter** flows are context-sensitive where the callback argument can be
mapped back to an owner parameter (`cb(p, n)`, `cb(p, n+1)`, `cb(p, (size_t)n)`): the
handler target is paired with the specific outer call that supplied it. So this code:

```c
process(sink1, buf, n);                    // tainted data, handler sink1
process(sink2, (const unsigned char *)"abcd", 4); // safe data, handler sink2
```

produces only the `read() → process → sink1` path; `sink2` is not paired with the
tainted data. If the callback argument expression uses several owner parameters or
cannot be mapped, the engine falls back to context-insensitive union.

Struct-field and table callbacks are still context-insensitive (targets are unioned by
field/table name); runtime table writes with a constant index are tracked, but writes
at a data-dependent index (`handlers[i] = f;`) are not.

### Return-value summaries

Helper functions are summarized before the main analysis: if a function returns a taint
derived from one of its parameters, callers map that taint back to the corresponding
argument:

```c
static size_t get_len(const unsigned char *p) { return p[0]; }
static size_t wrap_len(const unsigned char *p) { return get_len(p); }
static size_t add_one(size_t n) { return n + 1; }

memcpy(buf, p + 1, wrap_len(p));   // flow from p
memcpy(buf, p + 2, add_one(n));    // flow from n
```

The summary fixed-point handles chains (`wrap_len → get_len`) and prevents an
untainted helper from making its caller tainted merely because it received tainted
arguments.

### Bounds-check bypass

Guards are not automatically trusted. The engine flags unsigned arithmetic inside a
check because it can wrap and make the check pass for an out-of-range value:

```c
// offset + len wraps below size
if (offset + len <= size) {
    memcpy(dst, buf + offset, len);
}

// if offset > len, len - offset wraps to a huge value
static int CheckAvailable(buf_t *b, idx_t req) {
    return req <= b->len - b->offset;   // unsigned subtraction
}
if (CheckAvailable(b, n)) {
    unsafe_read(b, dst, n);
}
```

These become `Bounds Check Bypass (Native Flow)` findings with a PoC such as
"make offset > len so `len - offset` wraps; the check returns true while the access is
out of bounds". The check helpers are recognized by name (`check`, `available`,
`valid`, `ensure`, `bound`, `verify`) and by unsigned parameters in their return
comparison.

### Struct layout

Structs are resolved per file through its include closure, so two headers may define
the same struct name with different sizes and each implementation gets the right one.
For `typedef struct { uint32_t len; uint32_t count; char name[32]; } msg_t;`, the
engine records `len` at offset 0 (4 bytes), `count` at offset 4 (4 bytes) and
`name` at offset 8 (32 bytes). A sink on `m->name` therefore knows the destination
capacity is 32, and the PoC can say:

> set `m->count` (offset 4, 4 bytes) to 33; it is supplied by `read()` at L6 in the
> call chain `main → parse_msg` and reaches `memcpy(m->name, ...)` (capacity 32).

## Usage

```powershell
grimlens scan .\target --skill memory-safety
```

The pass is always on for native extensions; `--skill memory-safety` additionally
restricts the LLM review to native files and loads the deeper memory-corruption prompt.

## Example

```c
typedef struct { uint32_t len; uint32_t count; } hdr_t;

void parse_packet(const uint8_t *data, size_t size) {
    const hdr_t *hdr = (const hdr_t *)data;
    char buf[64];
    memcpy(buf, data + 8, hdr->len);         // flow 1: self-describing field
    memcpy(buf, data + 12, hdr->count * 4);  // flow 2: multiplication
}

void copy_name(const char *name) {
    char out[32];
    strcpy(out, name);                       // flow 3: unbounded copy
}

void guarded(const uint8_t *p, size_t n) {
    char b[32];
    if (n > sizeof(b)) return;
    memcpy(b, p, n);                         // dropped: path is bounded
}
```

Result: three Critical findings (one per sink, two flows on the first sink if both
`len` and `count` reach it), each with a PoC such as:

> Craft an input record where field `hdr->len` is set to more than 64 bytes.
> That value becomes `hdr->len` and reaches `memcpy(buf, data + 8, hdr->len)`
> copying into `buf` (capacity 64).

The `guarded` copy is not reported.

## Limitations

- Parser-free: templates, macros, complex C++ and unresolved indirect calls are not
  resolved.
- Function pointers: direct assignments, callback parameters, struct-field callbacks
  and tables are resolved; function pointers stored in dynamically allocated
  structures and indirect chains through unresolved pointers are not traced.
  Callback-parameter pairing is context-sensitive for single-parameter forwarding
  expressions; other callback slots are context-insensitive (union of targets).
- Struct callbacks are matched by field name; if unrelated structs reuse a callback
  field name, targets are unioned (conservative over-approximation).
- Function-pointer tables: static brace initializers and constant-index runtime writes
  (`handlers[0] = f;`) are tracked; writes at a data-dependent index
  (`handlers[i] = f;`) are not. A constant call index selects one target, an unknown
  index unions all. Non-function entries may shift constant-index mapping.
- Index bounds `% N` and `& (N-1)` are recognised when the array capacity is known, so
  `table[argc % 2]` on a 2-entry table is not reported as OOB.
- Call-site expansion is name-based and bounded to depth 3; overloads are approximated
  by file/include visibility plus argument count.
- Return summaries use a 3-round fixed point. Returns through complex one-line bodies
  with assignments before `return`, function pointers without a summary, or taint stored
  in globals/structs then returned may be approximated.
- Bounds-check bypass is heuristic: it flags comparisons involving unsigned
  `+`, `-`, `*`, `<<` and known check helpers, but the user must verify the invariant
  `offset <= len` (or prior bounds) before treating it as exploitable. Check helpers
  outside the naming/unsigned-parameter heuristic may be missed.
- `#include` resolution uses the local directory first, then a unique project filename;
  system headers are ignored. Files with no usable include info fall back to global
  name matching only when the name has a single definition.
- Struct layout assumes natural alignment unless the declaration is marked `packed`
  (or `#pragma pack(1)`); bitfields are approximated as full fields.
- Destination capacity is known for local arrays, constant `malloc/calloc`, and
  struct fields; caller-owned pointers still report capacity unknown.
- `assert` is deliberately not a guard; the finding notes the assert-only check.

The engine lives in `Graph/DataFlow/NativeMemoryFlowService.cs`, with models in
`Graph/DataFlow/NativeMemoryModels.cs` and PoC synthesis in
`Graph/DataFlow/PocSynthesizer.cs`.
