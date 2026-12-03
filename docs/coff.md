# COFF / PE support (prototype)

Notes on behavior specific to the `dtk coff` subcommand family (x86 PE
executables split into MSVC-style COFF objects).

## Object file layout

By default (`function_sections: true` in `config.yml`), each function in a
unit is emitted as its own `.text` section, mirroring MSVC `/Gy`
(function-level linking). This gives tooling (objdiff, `dumpbin`,
`llvm-readobj`) exact per-function section sizes instead of sizes inferred
from symbol gaps, which would include inter-function padding.

Details:

- COFF permits multiple sections with the same name in one object; lld-link
  concatenates them in section-table order, so relinked output is unchanged.
- Inter-function padding bytes (`int3`/`nop`) and trailing jump tables stay
  attached to the preceding function's section. Non-first sections have
  alignment 1, so the linker inserts no padding between them and the byte
  stream is preserved.
- Sections are not COMDAT: dtk deduplicates symbol names globally at split
  time, so COMDAT selection semantics are unnecessary.

Set `function_sections: false` to emit one section per split range instead.

## Symbol visibility

- `scope:local` in `symbols.txt` is honored even with `export_all: true`
  (the default): the symbol is emitted as `IMAGE_SYM_CLASS_STATIC`.
- If a `scope:local` symbol is referenced from another unit and
  `globalize_symbols` is enabled (the default), it is renamed to
  `<name>_<addr>` and promoted to external automatically.
- With `globalize_symbols: false`, a `scope:local` symbol referenced
  cross-unit will fail to link (undefined symbol) — same contract as the
  ELF pipeline.
- `noexport` still forces a symbol static regardless of scope.

## symbols.txt / splits.txt changes

Symbol names, scopes, and splits are baked into the emitted objects at
`dtk coff split` time. After editing `symbols.txt` or `splits.txt`, re-run
`dtk coff split` to regenerate the objects.

## Recovering relocations in fixed-address images

When a PE has no base relocation table, dtk recovers absolute data references
by scanning aligned words for addresses of existing symbols. This heuristic
excludes symbols marked as strings (including UTF-16 and Shift-JIS strings
and string tables), and the character payload of recognized MSVC RTTI
TypeDescriptors. The descriptor's type_info vtable pointer is still recovered.
Words overlapping a string's bytes or terminator are excluded as well.

Known pointer storage takes precedence over old string classifications:
`.CRT$*` initializer tables, MSVC vtables, and mangled function-pointer globals
remain pointer-bearing data. String detection also leaves relocated data alone,
preventing address words that happen to look like ASCII from being reclassified.
When a verbatim COFF library object is available, its absolute data relocations
also identify pointer fields and correct stale string hints in the PE symbols.

These exclusions apply only to inferred references. Existing relocations,
`add_relocations` overrides, and genuine PE base relocations are preserved.
Use `block_relocations` for ambiguous integers or untyped embedded character
arrays. A linked address cannot uniquely identify aliases merged by the
original linker; `add_relocations` can select the intended symbol in those cases.

## Folding recompiled COMDATs

`dtk coff fold input.obj config.yml --unit unit.cpp -o output.obj` resolves
recompiled COMDATs to the locations recorded in `symbols.txt` and `splits.txt`.
External definitions owned by another unit become undefined references. An
explicit in-unit `alias` redirects its definition to the primary symbol and
removes the duplicate section, including its associative debug sections.

This also supports local function COMDATs emitted by MSVC `/Gy`. Folded static
functions remain local labels on the retained function; they are not exported.
Local names in other units do not authorize folding a private definition, and
missing private aliases are not synthesized. Section auxiliary records are
distinguished from static function auxiliary records.

With `/OPT:ICF`, the original link may also fold a static function of several
units onto one copy that keeps the static's own name, for example a `static`
helper defined in a shared header. Name that copy as a global function in
`symbols.txt`, so the split objects reference it, and pass its mangled name with
`--fold-static` (repeatable). The unit whose range holds the copy makes its
static external; every other unit folds its static out onto it, together with
the associative sections. A static that merely shares the name of another
unit's global function is left alone unless listed.

## Non-contiguous units

A unit may be listed in `splits.txt` with multiple, non-adjacent ranges of
the same section (e.g. two `.text` ranges). This is supported for diffing:
the unit's object receives one section per range.

Limitations:

- Link order is resolved from address adjacency; interleaved units create
  cycles that are broken heuristically. A warning names any unit with
  non-contiguous ranges.
- A relinked image cannot be byte-identical to the original in this case,
  since the linker emits one object's sections adjacently. Multi-section
  ranges (`.text` + `.data` + `.bss` for one unit) are unaffected — that is
  the normal case and fully supported.

## Header-slack comment strings (`comment_regions`)

MSVC's `#pragma comment(exestr, …)` / Intel `-?comment:"…"` directives cause the
original linker to embed comment strings into the PE header slack (between the
section table and the first raw section). These strings survive in the linked
image but the `.drectve` directives that produced them are gone.

Declare the byte ranges holding them per image (base exe or a DLL module):

```yaml
comment_regions:
- offset: 912      # file offset in the source PE
  size: 882        # byte length
```

At split time dtk lifts those bytes, splits them on NUL, and re-emits each run
as a `-?comment:"…"` directive in a `.drectve` section of a generated
`auto_comments` object (appended to the link order / `objs.rsp`). Bytes are
emitted verbatim — a run truncated in the source image stays truncated.

Notes:

- Default is empty (feature off): no comment object is emitted and output is
  byte-identical to a build without the field.
- Requires a linker that accepts `-?comment` in `.drectve`. Stock `lld-link`
  rejects it (`is not allowed in .drectve`); reproducing the strings needs a
  linker with comment-embedding support.

## Known limitations

- objdiff may display function signatures as `void(void)`: COFF symbols
  carry no parameter or return type information (only the DTYPE_FUNCTION
  bit). Real signatures live in CodeView debug data, which dtk does not
  emit. This is cosmetic and does not affect diffing.
