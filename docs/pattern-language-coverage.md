# Pattern language coverage

`Scanner/patterns.json` contains 93 rule groups covering 48 languages. This audit
verifies that every `SupportedLanguages` value resolves through
`LanguageHelper` to at least one allowed extension, so the pattern scanner and the
harness actually enumerate and scan those files.

Verified: **48/48 languages mapped; 0 missing**.

| Language | Extensions (allowed) |
|---|---|
| asp | `.asp`, `.aspx` |
| c | `.c`, `.h` |
| clojure | `.clj`, `.cljs`, `.cljc` |
| config | `.cfg`, `.conf`, `.config`, `.env` |
| cpp | `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx` |
| crystal | `.cr` |
| csharp | `.cs`, `.cshtml`, `.razor`, `.csx` |
| css | `.css`, `.scss`, `.sass`, `.less`, `.styl` |
| d | `.d` |
| dart | `.dart` |
| elixir | `.ex`, `.exs` |
| elm | `.elm` |
| erlang | `.erl`, `.hrl` |
| fsharp | `.fs`, `.fsi`, `.fsx` |
| go | `.go` |
| groovy | `.groovy`, `.gvy`, `.gradle` |
| haskell | `.hs`, `.lhs` |
| html | `.html`, `.htm`, `.xhtml` |
| ini | `.ini` |
| java | `.java` |
| javascript | `.js`, `.jsx`, `.mjs`, `.cjs`, `.vue`, `.svelte` |
| json | `.json` |
| kotlin | `.kt`, `.kts` |
| lua | `.lua` |
| move | `.move` |
| nim | `.nim` |
| objectivec | `.m`, `.mm` |
| ocaml | `.ml`, `.mli` |
| perl | `.pl`, `.pm`, `.t`, `.pod` |
| php | `.php`, `.phtml`, `.php3`, `.php4`, `.php5`, `.phps` |
| powershell | `.ps1`, `.psm1`, `.psd1` |
| properties | `.properties` |
| python | `.py`, `.pyw`, `.pyx`, `.pyi` |
| r | `.r`, `.R` |
| ruby | `.rb`, `.erb` |
| rust | `.rs` |
| scala | `.scala`, `.sc` |
| shell | `.sh`, `.bash`, `.zsh`, `.fish` |
| solidity | `.sol` |
| sql | `.sql` |
| swift | `.swift` |
| toml | `.toml` |
| typescript | `.ts`, `.tsx`, `.mts`, `.cts` |
| vb | `.vb`, `.vbs` |
| vlang | `.v` |
| xml | `.xml` |
| yaml | `.yaml`, `.yml` |
| zig | `.zig` |

## Aliases

Pattern matching uses `LanguageHelper.GetLanguageVariants`, which includes both the
canonical language and its extensions plus common aliases:

- `csharp` ← `c#`, `cs`, `dotnet`
- `cpp` ← `c++`, `cxx`
- `fsharp` ← `f#`
- `javascript` ← `js`, `node`, `ecmascript`
- `typescript` ← `ts`
- `python` ← `py`
- `ruby` ← `rb`
- `rust` ← `rs`
- `objectivec` ← `objc`, `objective-c`
- `vb` ← `visualbasic`, `vbnet`
- `shell` ← `bash`
- `go` ← `golang`
- `kotlin` ← `kt`
- `vlang` ← `v`
- `solidity` ← `sol`

## Coverage test

The audit program compares each `SupportedLanguages` entry with
`LanguageHelper.GetExtensionsForLanguage` and `AllowedExtensions.IsAllowed`:

```text
patterns=93 languages=48
OK asp -> asp: .asp,.aspx
OK c -> c: .c,.h
...
OK zig -> zig: .zig
```

If a new rule uses a language without an extension mapping, add the extension to both
`Scanner/Core/LanguageHelper.cs` and `Config/AllowedExtensions.cs`, then rerun the
audit.
