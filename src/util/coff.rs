use std::num::NonZeroU64;

use anyhow::{Context, Result, bail, ensure};
use cwdemangle::demangle;
use flagset::Flags;
use object::{
    Architecture, BinaryFormat, ComdatKind, Endianness, Object, ObjectKind, ObjectSection,
    ObjectSymbol, RelocationEncoding, RelocationKind, RelocationTarget, SectionKind, SymbolFlags,
    SymbolKind, SymbolScope,
    write::{
        Comdat, Mangling, Object as WriteObject, Relocation, RelocationFlags, SectionId, Symbol,
        SymbolId, SymbolSection as WriteSymbolSection,
    },
};

use crate::{
    analysis::{cfa::SectionAddress, objects::is_msvc_pointer_data, rtti::type_descriptor_name},
    obj::{
        ObjArchitecture, ObjDataKind, ObjInfo, ObjKind, ObjReloc, ObjRelocKind, ObjSection,
        ObjSectionKind, ObjSplit, ObjSymbol, ObjSymbolFlagSet, ObjSymbolFlags, ObjSymbolKind,
        PeMetadata, SectionIndex as ObjSectionIndex,
    },
};

/// Extract exestr comment strings from the given `(file_offset, size, unit)`
/// ranges of the PE header padding onto `ObjInfo::pe_comment_directives`. Each
/// range may hold several NUL-separated runs; each non-empty run is kept
/// verbatim (a run truncated in the source is emitted as-is) and tagged with the
/// range's owning unit. Ranges come from `type:comment` entries in the splits
/// file (see `read_comment_regions`).
pub fn extract_comment_directives(
    data: &[u8],
    regions: &[(u32, u32, Option<String>)],
    obj: &mut ObjInfo,
    name: &str,
) -> Result<()> {
    for (offset, size, unit) in regions {
        let (start, end) = (*offset as usize, *offset as usize + *size as usize);
        let Some(region) = data.get(start..end) else {
            bail!("Comment region {offset:#x}..+{size:#x} is out of bounds for '{name}'");
        };
        for run in region.split(|&b| b == 0) {
            if !run.is_empty() {
                obj.pe_comment_directives.push((unit.clone(), run.to_vec()));
            }
        }
    }
    Ok(())
}

/// Encode exestr comment payloads as whitespace-separated `-?comment:"..."`
/// linker directives for a `.drectve` section.
fn encode_drectve<'a>(payloads: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut data = Vec::new();
    for (i, payload) in payloads.enumerate() {
        if i > 0 {
            data.push(b' ');
        }
        data.extend_from_slice(b"-?comment:\"");
        data.extend_from_slice(payload);
        data.push(b'"');
    }
    data
}

/// Returns the parsed `ObjInfo` and, for PE executables, the ImageBase.
pub fn process_coff(data: &[u8], name: &str) -> Result<(ObjInfo, Option<u32>)> {
    let obj_file = object::File::parse(data).context("Failed to parse COFF/PE file")?;

    let architecture = match obj_file.architecture() {
        Architecture::I386 => ObjArchitecture::X86,
        Architecture::PowerPc => ObjArchitecture::PowerPc,
        arch => bail!("Unsupported architecture: {arch:?}"),
    };

    let kind = match obj_file.kind() {
        // A DLL is a fully-linked PE image (with an ImageBase and base
        // relocation table), so treat it the same as an executable.
        ObjectKind::Executable | ObjectKind::Dynamic => ObjKind::Executable,
        ObjectKind::Relocatable => ObjKind::Relocatable,
        kind => bail!("Unexpected COFF type: {kind:?}"),
    };

    let mut sections: Vec<ObjSection> = vec![];
    let mut section_indexes: Vec<Option<usize>> = vec![None]; // index 0 = null section

    for section in obj_file.sections() {
        if section.size() == 0 {
            section_indexes.push(None);
            continue;
        }
        let section_name = section.name().context("Section name")?;
        let section_kind = match section.kind() {
            SectionKind::Text => ObjSectionKind::Code,
            SectionKind::Data | SectionKind::OtherString => ObjSectionKind::Data,
            SectionKind::ReadOnlyData => ObjSectionKind::ReadOnlyData,
            SectionKind::UninitializedData => ObjSectionKind::Bss,
            _ => {
                section_indexes.push(None);
                continue;
            }
        };
        section_indexes.push(Some(sections.len()));
        let data = if section_kind == ObjSectionKind::Bss {
            vec![]
        } else {
            // Only read physical (on-disk) bytes. The gap between SizeOfRawData and
            // VirtualSize is implicitly zero-initialized BSS; split_obj handles it.
            section.uncompressed_data().context("Section data")?.to_vec()
        };
        sections.push(ObjSection {
            name: section_name.to_string(),
            kind: section_kind,
            address: section.address(),
            size: section.size(), // VirtualSize — covers full address range
            data,
            align: section.align().max(1),
            elf_index: section.index().0 as ObjSectionIndex,
            relocations: Default::default(),
            virtual_address: None,
            file_offset: section.file_range().map(|(v, _)| v).unwrap_or_default(),
            section_known: true,
            splits: Default::default(),
            sub_regions: Vec::new(),
        });
    }

    let mut symbols: Vec<ObjSymbol> = vec![];
    // Maps COFF symbol index → our ObjSymbol vector index.
    // Needed to resolve COFF relocation targets for .obj files.
    let mut coff_sym_map: std::collections::BTreeMap<usize, usize> = Default::default();
    let mut stack_address: Option<u32> = None;
    let mut stack_end: Option<u32> = None;
    let mut db_stack_addr: Option<u32> = None;
    let mut arena_lo: Option<u32> = None;
    let mut arena_hi: Option<u32> = None;
    let mut sda_base: Option<u32> = None;
    let mut sda2_base: Option<u32> = None;

    for symbol in obj_file.symbols() {
        let coff_idx = symbol.index().0;
        let symbol_name = match symbol.name() {
            Ok(n) if !n.is_empty() => n,
            _ => continue,
        };

        match symbol_name {
            "_stack_addr" => stack_address = Some(symbol.address() as u32),
            "_stack_end" => stack_end = Some(symbol.address() as u32),
            "_db_stack_addr" => db_stack_addr = Some(symbol.address() as u32),
            "__ArenaLo" => arena_lo = Some(symbol.address() as u32),
            "__ArenaHi" => arena_hi = Some(symbol.address() as u32),
            "_SDA_BASE_" => sda_base = Some(symbol.address() as u32),
            "_SDA2_BASE_" => sda2_base = Some(symbol.address() as u32),
            _ => {}
        }

        if matches!(symbol.kind(), SymbolKind::Section | SymbolKind::File) {
            continue;
        }

        let symbol_kind = match symbol.kind() {
            SymbolKind::Text => ObjSymbolKind::Function,
            SymbolKind::Data => ObjSymbolKind::Object,
            SymbolKind::Label | SymbolKind::Unknown => ObjSymbolKind::Unknown,
            _ => continue,
        };

        let section_index =
            symbol.section_index().and_then(|idx| section_indexes.get(idx.0).copied()).flatten();

        let mut flags = ObjSymbolFlagSet(ObjSymbolFlags::none());
        if symbol.is_global() {
            flags = ObjSymbolFlagSet(flags.0 | ObjSymbolFlags::Global);
        }
        if symbol.is_local() {
            flags = ObjSymbolFlagSet(flags.0 | ObjSymbolFlags::Local);
        }

        coff_sym_map.insert(coff_idx, symbols.len());
        symbols.push(ObjSymbol {
            name: symbol_name.to_string(),
            demangled_name: demangle(symbol_name, &Default::default()),
            address: symbol.address(),
            section: section_index.map(|s| s as ObjSectionIndex),
            size: symbol.size(),
            size_known: symbol.size() > 0,
            flags,
            kind: symbol_kind,
            ..Default::default()
        });
    }

    // For relocatable (.obj) files, read COFF section relocations so that
    // analyze_x86_functions can distinguish resolved vs unresolved operands.
    if kind == ObjKind::Relocatable {
        for section in obj_file.sections() {
            let sec_idx = match section_indexes.get(section.index().0).copied().flatten() {
                Some(idx) => idx,
                None => continue,
            };
            let sec_addr = sections[sec_idx].address;
            for (offset, reloc) in section.relocations() {
                let target_sym = match reloc.target() {
                    RelocationTarget::Symbol(idx) => match coff_sym_map.get(&idx.0) {
                        Some(&our_idx) => our_idx as u32,
                        None => continue,
                    },
                    _ => continue,
                };
                let reloc_kind = match reloc.kind() {
                    RelocationKind::Relative => ObjRelocKind::X86Rel32,
                    RelocationKind::Absolute => ObjRelocKind::X86Abs32,
                    _ => continue,
                };
                let addr = sec_addr + offset;
                sections[sec_idx].relocations.replace(
                    addr as u32,
                    ObjReloc {
                        kind: reloc_kind,
                        target_symbol: target_sym,
                        addend: reloc.addend(),
                        module: None,
                    },
                );
            }
        }
    }

    // Extract ImageBase from the PE optional header (x86 PE32 only)
    let image_base: Option<u32> = if kind == ObjKind::Executable {
        use object::{
            LittleEndian as LE,
            read::pe::{ImageNtHeaders, PeFile32},
        };
        PeFile32::parse(data).ok().map(|pe| pe.nt_headers().optional_header().image_base.get(LE))
    } else {
        None
    };

    let mut obj = ObjInfo::new(kind, architecture, name.to_string(), symbols, sections);
    obj.entry = NonZeroU64::new(obj_file.entry()).map(|n| n.get());
    obj.sda2_base = sda2_base;
    obj.sda_base = sda_base;
    obj.stack_address = stack_address;
    obj.stack_end = stack_end;
    obj.db_stack_addr = db_stack_addr;
    obj.arena_lo = arena_lo;
    obj.arena_hi = arena_hi;

    // Retain the base relocation table for reconstructing absolute relocations.
    // It is not kept as a section (the linker regenerates .reloc on output).
    if let Some(reloc_section) = obj_file.section_by_name(".reloc") {
        if let Ok(reloc_data) = reloc_section.uncompressed_data() {
            obj.pe_reloc_data = reloc_data.into_owned();
        }
    }

    // Capture original PE header metadata for the post-link patch. Only DLLs
    // need it (the base image has its own dedicated patch), and capturing the
    // base's large trailing data would bloat config.json.
    if kind == ObjKind::Executable {
        use object::{
            LittleEndian as LE,
            read::pe::{ImageNtHeaders, PeFile32},
        };
        if let Ok(pe) = PeFile32::parse(data) {
            let nt = pe.nt_headers();
            let opt = nt.optional_header();
            let is_dll = nt.file_header().characteristics.get(LE) & object::pe::IMAGE_FILE_DLL != 0;
            let data_directories = pe
                .data_directories()
                .iter()
                .map(|d| (d.virtual_address.get(LE), d.size.get(LE)))
                .collect();
            let reloc_virtual_size = pe
                .section_table()
                .iter()
                .find(|s| &s.name == b".reloc\0\0")
                .map(|s| s.virtual_size.get(LE))
                .unwrap_or(0);
            let trailing_off = pe
                .section_table()
                .iter()
                .map(|s| {
                    s.pointer_to_raw_data.get(LE) as usize + s.size_of_raw_data.get(LE) as usize
                })
                .max()
                .unwrap_or(0);
            if is_dll {
                obj.pe_metadata = Some(PeMetadata {
                    timestamp: nt.file_header().time_date_stamp.get(LE),
                    characteristics: nt.file_header().characteristics.get(LE),
                    dll_characteristics: opt.dll_characteristics.get(LE),
                    base_of_data: opt.base_of_data.get(LE),
                    size_of_code: opt.size_of_code.get(LE),
                    size_of_initialized_data: opt.size_of_initialized_data.get(LE),
                    size_of_image: opt.size_of_image.get(LE),
                    data_directories,
                    reloc_virtual_size,
                    trailing_data: data.get(trailing_off..).unwrap_or(&[]).to_vec(),
                });
            }
        }
    }

    Ok((obj, image_base))
}

/// A contiguous byte range of an input section emitted as its own COFF
/// section (MSVC /Gy-style function-level sections). `start`/`end` are
/// section-relative offsets.
struct SectionChunk {
    start: u64,
    end: u64,
    id: SectionId,
    /// Chunk-relative offset of the symbol that leads the chunk's COMDAT: 0,
    /// or 4 for a vftable whose chunk starts at its locator pointer.
    leader_offset: u64,
}

/// Find the chunk containing `offset`. An offset at or past the end of the
/// last chunk clamps to the last chunk (defensive; split_obj filters symbols
/// at the section end address).
fn chunk_for(chunks: &[SectionChunk], offset: u64) -> Option<&SectionChunk> {
    let idx = chunks.partition_point(|c| c.start <= offset);
    if idx == 0 { None } else { Some(&chunks[idx - 1]) }
}

/// Give every still-leaderless COMDAT chunk that precedes `(section, offset)` a
/// synthetic local leader symbol, so the chunk keeps its place: lld orders
/// COMDAT chunks by the position of their leader in the symbol table, so the
/// leader has to be written before the symbols of the chunks that follow it.
/// Covers chunks of every section before `section_idx`, and chunks of
/// `section_idx` that start before `offset`. Called with
/// `section_idx == sections.len()` to flush everything at the end.
#[allow(clippy::too_many_arguments)]
fn flush_synthetic_leaders(
    out: &mut WriteObject,
    obj: &ObjInfo,
    section_chunks: &[Vec<SectionChunk>],
    section_all_comdat: &[bool],
    comdat_sections: &mut std::collections::HashSet<SectionId>,
    comdat_groups: &mut Vec<(SymbolId, SectionId, ComdatKind)>,
    cursor: &mut [usize],
    section_idx: usize,
    offset: u64,
) {
    for (idx, chunks) in section_chunks.iter().enumerate().take(section_idx + 1) {
        if !section_all_comdat[idx] {
            continue;
        }
        let Some(section) = obj.sections.get(idx as ObjSectionIndex) else { continue };
        // `cursor[idx]` is the first chunk not yet settled: everything before it
        // either has a leader or got a synthetic one, and chunks are settled in
        // address order, so the scan never has to revisit them.
        while let Some(chunk) = chunks.get(cursor[idx]) {
            if idx == section_idx && chunk.start + chunk.leader_offset >= offset {
                break;
            }
            cursor[idx] += 1;
            if comdat_sections.contains(&chunk.id) {
                continue;
            }
            out.section_symbol(chunk.id);
            let sid = out.add_symbol(Symbol {
                name: format!("comdat_{}_{:08X}", section.name, section.address + chunk.start)
                    .into_bytes(),
                value: 0,
                size: 0,
                kind: SymbolKind::Data,
                scope: SymbolScope::Compilation,
                weak: false,
                section: WriteSymbolSection::Section(chunk.id),
                flags: SymbolFlags::None,
            });
            comdat_sections.insert(chunk.id);
            comdat_groups.push((sid, chunk.id, ComdatKind::NoDuplicates));
        }
    }
}

/// Section-relative offsets where a function's exception data begins in an
/// `.xdata$x` section. cl.exe emits each function's EH tables as a COMDAT of
/// their own, led by the FuncInfo record its `.text$x` handler loads, so the
/// FuncInfo symbols (the relocation targets from `.text$x`) start the groups.
/// A unit with a single EH function gets no cuts, matching the compiler's one
/// section.
fn xdata_function_starts(obj: &ObjInfo, idx: ObjSectionIndex, section: &ObjSection) -> Vec<u64> {
    let mut starts = std::collections::BTreeSet::new();
    for (_, src) in obj.sections.iter().filter(|(_, s)| s.name == ".text$x") {
        for (_, reloc) in src.relocations.iter() {
            if reloc.target_symbol >= obj.symbols.count() {
                continue;
            }
            let target = &obj.symbols[reloc.target_symbol];
            if target.section == Some(idx) && target.address >= section.address {
                starts.insert(target.address - section.address);
            }
        }
    }
    if starts.len() < 2 {
        return vec![];
    }
    starts.into_iter().collect()
}

/// Section-relative start of zero padding that follows a `comdat` data symbol
/// at the end of the split (under 4 bytes, ending 4-aligned), if any.
fn comdat_tail_padding(obj: &ObjInfo, idx: ObjSectionIndex, section: &ObjSection) -> Option<u64> {
    if section.kind == ObjSectionKind::Code || (section.address + section.size) % 4 != 0 {
        return None;
    }
    let symbols = obj
        .symbols
        .for_section(idx)
        .filter(|(_, s)| !s.flags.is_stripped() && s.kind != ObjSymbolKind::Section)
        .map(|(_, s)| s)
        .collect::<Vec<_>>();
    let last_end = symbols
        .iter()
        .filter(|s| s.size_known && s.size > 0)
        .map(|s| s.address + s.size)
        .max()?;
    let section_end = section.address + section.size;
    if last_end >= section_end || section_end - last_end >= 4 {
        return None;
    }
    if !symbols.iter().any(|s| s.flags.is_comdat() && s.address + s.size == last_end)
        || symbols.iter().any(|s| s.address >= last_end)
    {
        return None;
    }
    let pad_start = last_end - section.address;
    let padding = section.data.get(pad_start as usize..section.size as usize)?;
    padding.iter().all(|&b| b == 0).then_some(pad_start)
}

/// Whether `sym` is a vftable with cl.exe /GR's pointer to its `??_R4` complete
/// object locator in the 4 bytes in front of it.
pub(crate) fn has_vftable_locator(obj: &ObjInfo, section: &ObjSection, sym: &ObjSymbol) -> bool {
    if !sym.name.starts_with("??_7") || sym.address < section.address + 4 {
        return false;
    }
    section.relocations.at((sym.address - 4) as u32).is_some_and(|reloc| {
        reloc.kind == ObjRelocKind::X86Abs32
            && reloc.target_symbol < obj.symbols.count()
            && obj.symbols[reloc.target_symbol].name.starts_with("??_R4")
    })
}

/// Alignment of the COMDAT a `comdat` data symbol leads, where the linker put
/// it at `image_address`, or None if that address has no alignment cl.exe would
/// give it. An explicit `align:` is the only candidate. Otherwise cl.exe 6
/// aligns string literals, vftables and vbtables to 4, and other data (RTTI
/// descriptors, EH throw info, `__real@8` constants, statics) to 8 once it is 8
/// bytes or more; 4 is the fallback for an address that is not 8-aligned.
fn cl_comdat_align(sym: &ObjSymbol, image_address: u64) -> Option<u64> {
    let four = ["??_C@", "??_7", "??_8"].iter().any(|p| sym.name.starts_with(p));
    let candidates = match sym.align {
        Some(align) => vec![align as u64],
        None if !four && sym.size >= 8 => vec![8, 4],
        None => vec![4],
    };
    candidates.into_iter().find(|&a| image_address % a == 0)
}

/// Section-relative `(padding_start, symbol_start, align)` for every symbol with
/// an explicit `align:` (or a `comdat` data symbol, aligned as cl.exe aligns it)
/// that is separated from the end of the preceding symbol only by alignment
/// padding: zeros in data, int3/nop in code. The padding must be exactly what
/// aligning the symbol's address to `align` produces, and no symbol may start
/// inside it, so the linker regenerates the same bytes.
fn padding_aligned_starts(
    obj: &ObjInfo,
    idx: ObjSectionIndex,
    section: &ObjSection,
) -> Vec<(u64, u64, u64)> {
    let mut result = Vec::new();
    let symbols = obj
        .symbols
        .for_section(idx)
        .filter(|(_, s)| !s.flags.is_stripped() && s.kind != ObjSymbolKind::Section)
        .map(|(_, s)| s)
        .collect::<Vec<_>>();
    for (i, sym) in symbols.iter().enumerate() {
        if sym.address <= section.address {
            continue;
        }
        let start = sym.address - section.address;
        // The linker aligns the image address, which a split's own section
        // address (0) does not carry; `write_coff` measures chunks the same way.
        let image_address = section.virtual_address.unwrap_or(section.address) + start;
        let cl_align = (section.kind != ObjSectionKind::Code && sym.flags.is_comdat())
            .then(|| cl_comdat_align(sym, image_address))
            .flatten();
        let Some(align) = sym.align.map(u64::from).or(cl_align) else { continue };
        if align < 2 || image_address % align != 0 {
            continue;
        }
        // End of the furthest-reaching symbol before this one (dtk's own `gap_`/`pad_`
        // fillers name the padding, they are not data).
        let filler = |s: &&&ObjSymbol| s.name.starts_with("gap_") || s.name.starts_with("pad_");
        let Some(prev_end) = symbols[..i]
            .iter()
            .filter(|s| !filler(s) && s.address < sym.address && s.size_known && s.size > 0)
            .map(|s| s.address + s.size)
            .max()
        else {
            continue;
        };
        if prev_end >= sym.address || sym.address - prev_end >= align {
            continue;
        }
        if symbols.iter().any(|s| !filler(&s) && s.address >= prev_end && s.address < sym.address) {
            continue;
        }
        let pad_start = prev_end - section.address;
        let Some(padding) = section.data.get(pad_start as usize..start as usize) else { continue };
        // cl.exe pads plain data within its section; only a COMDAT (one section
        // per symbol, e.g. a string literal) leaves padding to the linker.
        if section.kind != ObjSectionKind::Code
            && !sym.flags.is_comdat()
            && !symbols[..i].iter().any(|s| s.flags.is_comdat() && s.address + s.size == prev_end)
        {
            continue;
        }
        let is_padding = if section.kind == ObjSectionKind::Code {
            padding.iter().all(|&b| b == 0xCC || b == 0x90)
        } else {
            padding.iter().all(|&b| b == 0)
        };
        if is_padding
            && !section.relocations.iter().any(|(a, _)| {
                let off = (a as u64).saturating_sub(section.address);
                off + 4 > pad_start && off < start
            })
        {
            result.push((pad_start, start, align));
        }
    }
    result
}

/// An import library member for the thunk object of `import` (`__imp_X`): the thunk, under
/// the names the split gives it, jumping through `__imp_X$iat` (the slot
/// in the split's import address table), and `__imp_X` as a weak external aliasing that slot.
/// A reference to the thunk or to `__imp_X` then pulls the member from its archive, as one
/// did from the import library, and the thunk lands where the linker placed it.
fn write_coff_import_member(obj: &ObjInfo, import: &str) -> Result<Vec<u8>> {
    let (_, section) = obj.sections.iter().next().context("import thunk without a section")?;
    let mut text = section.data.clone();
    text[2..6].fill(0);
    let mut names: Vec<String> = obj
        .symbols
        .iter()
        .filter(|(_, s)| s.section.is_some() && s.kind == ObjSymbolKind::Function)
        .map(|(_, s)| s.name.clone())
        .collect();
    names.sort();
    names.dedup();

    let mut strings: Vec<u8> = vec![0; 4];
    let mut name_field = |name: &str| -> [u8; 8] {
        let mut field = [0u8; 8];
        if name.len() <= 8 {
            field[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            field[4..].copy_from_slice(&(strings.len() as u32).to_le_bytes());
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        field
    };
    let mut symbols: Vec<u8> = Vec::new();
    let symbol =
        |symbols: &mut Vec<u8>, name: [u8; 8], section: i16, typ: u16, class: u8, aux: &[u8]| {
            symbols.extend_from_slice(&name);
            symbols.extend_from_slice(&0u32.to_le_bytes());
            symbols.extend_from_slice(&section.to_le_bytes());
            symbols.extend_from_slice(&typ.to_le_bytes());
            symbols.push(class);
            symbols.push((aux.len() / 18) as u8);
            symbols.extend_from_slice(aux);
        };
    // .text section symbol and its definition record.
    let mut aux = [0u8; 18];
    aux[..4].copy_from_slice(&(text.len() as u32).to_le_bytes());
    aux[4..6].copy_from_slice(&1u16.to_le_bytes());
    let n = name_field(".text");
    symbol(&mut symbols, n, 1, 0, 3, &aux);
    for name in &names {
        let n = name_field(name);
        symbol(&mut symbols, n, 1, 0x20, 2, &[]);
    }
    let slot_index = 2 + names.len() as u32;
    let n = name_field(&format!("{import}$iat"));
    symbol(&mut symbols, n, 0, 0, 2, &[]);
    // IMAGE_SYM_CLASS_WEAK_EXTERNAL, IMAGE_WEAK_EXTERN_SEARCH_ALIAS.
    let mut aux = [0u8; 18];
    aux[..4].copy_from_slice(&slot_index.to_le_bytes());
    aux[4..8].copy_from_slice(&3u32.to_le_bytes());
    let n = name_field(import);
    symbol(&mut symbols, n, 0, 0, 105, &aux);
    let symbol_count = slot_index + 3;
    let strings_len = strings.len() as u32;
    strings[..4].copy_from_slice(&strings_len.to_le_bytes());

    let data_pointer = 20 + 40;
    let reloc_pointer = data_pointer + text.len() as u32;
    let symbol_pointer = reloc_pointer + 10;
    let mut out = Vec::new();
    out.extend_from_slice(&0x14Cu16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&symbol_pointer.to_le_bytes());
    out.extend_from_slice(&symbol_count.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(b".text\0\0\0");
    for value in [0u32, 0, text.len() as u32, data_pointer, reloc_pointer, 0] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    // Code, execute, read, aligned as the section says (a power of two up to 8192).
    let align_bits = (section.align.max(1).trailing_zeros() + 1).min(14);
    out.extend_from_slice(&(0x6000_0020u32 | (align_bits << 20)).to_le_bytes());
    out.extend_from_slice(&text);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&slot_index.to_le_bytes());
    out.extend_from_slice(&6u16.to_le_bytes());
    out.extend_from_slice(&symbols);
    out.extend_from_slice(&strings);
    Ok(out)
}

/// The order cl.exe lists an object's undefined externals in. It compiles the functions in order
/// and lists each one's new references in reverse order of their first use; data a function is
/// the first to need (a vftable, its RTTI, the functions in its slots) comes out just before that
/// function, with its own references. The linker pulls library members in the order an object
/// lists what it needs, so a split object lists them the way the compiler's did. `undefined`
/// holds the symbols the object leaves undefined; the result is a permutation of it.
fn cl_undefined_order(obj: &ObjInfo, undefined: &[u32]) -> Vec<u32> {
    use std::collections::{HashMap, HashSet};
    let wanted: HashSet<u32> = undefined.iter().copied().collect();
    // Items: defined functions and objects, with their extents, in address order per section.
    struct Item {
        code: bool,
        refs: Vec<u32>,
    }
    let mut items: Vec<Item> = Vec::new();
    let mut item_of: HashMap<u32, usize> = HashMap::new();
    for (idx, section) in obj.sections.iter() {
        let code = section.kind == ObjSectionKind::Code;
        let mut syms: Vec<(u32, u32)> = obj
            .symbols
            .for_section(idx)
            .filter(|(_, s)| {
                matches!(s.kind, ObjSymbolKind::Function | ObjSymbolKind::Object)
                    && !s.name.starts_with("gap_")
                    && !s.name.starts_with("pad_")
                    && (code == (s.kind == ObjSymbolKind::Function) || !code)
            })
            .map(|(i, s)| (s.address as u32, i))
            .collect();
        syms.sort_unstable();
        syms.dedup_by_key(|(a, _)| *a);
        let base = items.len();
        for &(_, i) in &syms {
            item_of.insert(i, items.len());
            items.push(Item { code, refs: Vec::new() });
        }
        let starts: Vec<u32> = syms.iter().map(|(a, _)| *a).collect();
        for (addr, reloc) in section.relocations.iter() {
            // A vftable's chunk starts at its complete object locator, 4 bytes ahead of it.
            let owner = starts.partition_point(|&s| s <= addr).checked_sub(1);
            let owner = match owner {
                Some(k)
                    if !code
                        && k + 1 < starts.len()
                        && starts[k + 1] == addr + 4
                        && obj.symbols[syms[k + 1].1].name.starts_with("??_7") =>
                {
                    Some(k + 1)
                }
                o => o,
            };
            if let Some(k) = owner {
                items[base + k].refs.push(reloc.target_symbol);
            }
        }
    }
    let mut order: Vec<u32> = Vec::with_capacity(undefined.len());
    let mut seen: HashSet<u32> = HashSet::new();
    let mut done: HashSet<usize> = HashSet::new();
    fn visit(
        k: usize,
        items: &[Item],
        item_of: &HashMap<u32, usize>,
        wanted: &HashSet<u32>,
        done: &mut HashSet<usize>,
        seen: &mut HashSet<u32>,
        order: &mut Vec<u32>,
    ) {
        if !done.insert(k) {
            return;
        }
        // Data this item is the first to need comes out ahead of it.
        for &t in &items[k].refs {
            if let Some(&j) = item_of.get(&t) {
                if !items[j].code || !items[k].code {
                    visit(j, items, item_of, wanted, done, seen, order);
                }
            }
        }
        let mut firsts: Vec<u32> = Vec::new();
        for &t in &items[k].refs {
            if wanted.contains(&t) && !firsts.contains(&t) {
                firsts.push(t);
            }
        }
        if items[k].code {
            firsts.reverse();
        }
        for t in firsts {
            if seen.insert(t) {
                order.push(t);
            }
        }
    }
    for k in (0..items.len()).filter(|&k| items[k].code) {
        visit(k, &items, &item_of, &wanted, &mut done, &mut seen, &mut order);
    }
    for k in 0..items.len() {
        visit(k, &items, &item_of, &wanted, &mut done, &mut seen, &mut order);
    }
    for &s in undefined {
        if seen.insert(s) {
            order.push(s);
        }
    }
    order
}

pub fn write_coff(
    obj: &ObjInfo,
    export_all: bool,
    function_sections: bool,
    function_comdat: bool,
) -> Result<Vec<u8>> {
    if let Some(import) = &obj.pe_import_thunk {
        return write_coff_import_member(obj, import);
    }
    let mut out = WriteObject::new(BinaryFormat::Coff, Architecture::I386, Endianness::Little);
    // Disable object crate's auto leading-underscore mangling: it blindly
    // prepends '_' to every Text/Data symbol, which corrupts MSVC C++
    // mangled names ('?...') and fastcall names ('@...').  dtk's stored
    // symbol names already follow the MSVC convention literally (cdecl C
    // names include their leading '_' in symbols.txt; mangled names do not),
    // so we write them verbatim.
    out.set_mangling(Mangling::None);

    // Add sections and build chunk table (indexed by ObjSectionIndex).
    // With function_sections enabled, each code section is cut at function
    // symbol boundaries so every function gets its own `.text` section (MSVC
    // /Gy style). COFF allows multiple sections with the same name, and
    // lld-link concatenates them in section-table order, so the emitted byte
    // stream is unchanged: inter-function padding and trailing jump tables
    // stay attached to the preceding function's chunk, and non-first chunks
    // use alignment 1 so the linker inserts nothing between them.
    let mut section_chunks: Vec<Vec<SectionChunk>> = Vec::new();
    section_chunks.resize_with(obj.sections.len() as usize, Vec::new);
    // Data sections that hold a `comdat` symbol: every chunk of such a section
    // is emitted as a COMDAT (see below), indexed by ObjSectionIndex.
    let mut section_all_comdat = vec![false; obj.sections.len() as usize];
    for (idx, section) in obj.sections.iter() {
        let kind = match section.kind {
            ObjSectionKind::Code => SectionKind::Text,
            ObjSectionKind::Data => SectionKind::Data,
            ObjSectionKind::ReadOnlyData => SectionKind::ReadOnlyData,
            ObjSectionKind::Bss => SectionKind::UninitializedData,
        };
        let is_bss = section.kind == ObjSectionKind::Bss;
        // Section-relative offsets where a new chunk begins. Labels (Unknown)
        // and Object symbols (e.g. jump tables) do not cut. Neither do the
        // `gap_*` symbols invented for inter-function padding: cl.exe pads a
        // function's own section out to its alignment, so cutting there would
        // hand the padding a section of its own and leave the function's
        // COMDAT 15 bytes shorter than the compiler's copy of it.
        let mut cuts: Vec<u64> = Vec::new();
        if function_sections && section.kind == ObjSectionKind::Code {
            cuts.extend(
                obj.symbols
                    .for_section(idx)
                    .filter(|(_, s)| {
                        s.kind == ObjSymbolKind::Function && !s.name.starts_with("gap_")
                    })
                    .map(|(_, s)| s.address.saturating_sub(section.address)),
            );
        }
        // A `comdat` data symbol can only fold with another object's copy if it
        // leads a section of its own, so cut the section at its start and end.
        // When functions are COMDATs too (`function_comdat`), a data section
        // that gets one COMDAT chunk gets all of its chunks as COMDATs
        // (NODUPLICATES, led by whatever symbol starts the chunk): lld lays plain
        // chunks out in section order but COMDAT chunks in symbol-table order, so
        // a lone COMDAT chunk would otherwise drift to the end of the object's
        // contribution. Without `function_comdat` (a link that dead-strips with
        // /OPT:REF, where an unreferenced COMDAT chunk would vanish) the other
        // chunks stay plain and the linker must keep input section order.
        // `.bss` is cut the same way, so each `comdat` static (a template's
        // static member, a function-local static of an inline function) is a
        // COMDAT of its own rather than the leader of the rest of the section.
        // Section-relative starts of `comdat` vftables whose chunk begins at
        // the complete-object-locator pointer in front of them (see below).
        let mut vftable_starts: Vec<u64> = Vec::new();
        if section.kind != ObjSectionKind::Code {
            for (_, s) in obj
                .symbols
                .for_section(idx)
                .filter(|(_, s)| s.flags.is_comdat() && !s.flags.is_stripped())
            {
                let start = s.address.saturating_sub(section.address);
                if start >= section.size {
                    continue;
                }
                ensure!(
                    s.size_known && s.size > 0,
                    "Comdat symbol {} at {:#010X} has unknown size",
                    s.name,
                    s.address
                );
                section_all_comdat[idx as usize] = function_comdat;
                // cl.exe /GR emits a vftable as a LARGEST COMDAT that starts at
                // its pointer to the `??_R4` complete object locator, with
                // `??_7X` at +4. Cut there too, or a recompiled copy is 4 bytes
                // larger and the linker keeps it instead of this one.
                if has_vftable_locator(obj, section, s) {
                    vftable_starts.push(start);
                    cuts.push(start - 4);
                } else {
                    cuts.push(start);
                }
                cuts.push(start + s.size);
            }
        }
        // MSVC emits each function's exception data as its own `.xdata$x`
        // COMDAT; cut ours per symbol too so the object has the same shape as
        // the compiler's (chunks after the first keep alignment 1, so the
        // linked bytes are unchanged).
        if section.name == ".xdata$x" {
            cuts.extend(xdata_function_starts(obj, idx, section));
        }
        // Alignment padding the linker inserted between two of the original
        // object's sections: a symbol with an explicit `align:` that only
        // padding bytes separate from the end of the previous symbol starts a
        // section of its own with that alignment, and the padding is left for
        // the linker to regenerate (int3 for code, zeros for data) instead of
        // being emitted as part of the preceding section. This keeps the
        // preceding symbol's section exactly as long as the compiler's copy.
        let mut aligned_starts = padding_aligned_starts(obj, idx, section);
        // Trailing padding after a COMDAT at the end of the split: the next
        // object's own alignment regenerates it at link time.
        if let Some(tail) = comdat_tail_padding(obj, idx, section) {
            aligned_starts.push((tail, section.size, 1));
        }
        for &(pad_start, start, _) in &aligned_starts {
            cuts.push(pad_start);
            cuts.push(start);
        }
        let mut starts = vec![0u64];
        // The previous symbol's end no longer starts a chunk where a vftable's
        // chunk has moved back to its locator.
        cuts.retain(|&a| a > 0 && a < section.size && !vftable_starts.contains(&a));
        cuts.sort_unstable();
        cuts.dedup();
        starts.extend(cuts);
        for (i, &start) in starts.iter().enumerate() {
            let end = starts.get(i + 1).copied().unwrap_or(section.size);
            if aligned_starts.iter().any(|&(pad_start, next, _)| start == pad_start && end == next) {
                continue;
            }
            let leader_offset = if vftable_starts.contains(&(start + 4)) { 4 } else { 0 };
            let split_align = if start == 0 {
                section.align.max(1)
            } else if let Some(&(_, _, align)) =
                aligned_starts.iter().find(|&&(_, next, _)| next == start)
            {
                align
            } else {
                1
            };
            // cl.exe aligns a data COMDAT by its leader (see `cl_comdat_align`),
            // so a chunk led by a `comdat` data symbol carries that alignment
            // where the image address has it. In `.bss`, where nothing checks
            // that splits cover the gaps between them, it never goes below the
            // split's own: a chunk that starts the split stays where it was put.
            let image_address = section.virtual_address.unwrap_or(section.address) + start;
            let comdat_align = (section.kind != ObjSectionKind::Code)
                .then(|| {
                    obj.symbols
                        .at_section_address(idx, (section.address + start + leader_offset) as u32)
                        .find(|(_, s)| s.flags.is_comdat() && !s.flags.is_stripped())
                        .and_then(|(_, s)| cl_comdat_align(s, image_address))
                })
                .flatten();
            let align = match comdat_align {
                Some(align) if is_bss => align.max(split_align),
                Some(align) => align,
                None => split_align,
            };
            let sid = out.add_section(vec![], section.name.as_bytes().to_vec(), kind);
            section_chunks[idx as usize].push(SectionChunk { start, end, id: sid, leader_offset });
            if is_bss {
                out.append_section_bss(sid, end - start, align);
                continue;
            }
            let data_end = (end as usize).min(section.data.len());
            let mut data = section.data[(start as usize).min(data_end)..data_end].to_vec();
            // Zero out bytes at relocation sites; addend is carried by the relocation record
            for (addr, _) in section.relocations.iter() {
                let off = (addr as u64).saturating_sub(section.address);
                if off >= start && off < end {
                    let rel = (off - start) as usize;
                    if rel + 4 <= data.len() {
                        data[rel..rel + 4].fill(0);
                    }
                }
            }
            out.set_section_data(sid, data, align);
        }
    }

    // Add symbols and build symbol id map (indexed by SymbolIndex). Undefined
    // externals are held back and written after the rest in cl.exe's order
    // (see `cl_undefined_order`).
    let mut symbol_ids: Vec<Option<SymbolId>> = Vec::with_capacity(obj.symbols.count() as usize);
    let mut undefined: Vec<(u32, Symbol)> = Vec::new();
    let mut slot_labels: Vec<(u32, Symbol)> = Vec::new();
    let mut alias_labels: Vec<(u32, Symbol)> = Vec::new();
    let mut weak_aliases: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut commons: Vec<(u32, Symbol)> = Vec::new();
    // (leader SymbolId, SectionId, selection) for each symbol that leads a
    // COMDAT, emitted as COMDAT groups after all symbols are added.
    let mut comdat_groups: Vec<(SymbolId, SectionId, ComdatKind)> = Vec::new();
    let mut comdat_sections: std::collections::HashSet<SectionId> = Default::default();
    // Per-section scan position for `flush_synthetic_leaders`.
    let mut leader_cursor = vec![0usize; section_chunks.len()];
    // Dedup defined symbols that share an exact name within this object (e.g. a
    // `label` and a `function` emitted at the same vtable-slot address). Two
    // external definitions of one name in one object collide at link time;
    // emit the first and point later duplicates at the same SymbolId so any
    // relocations against them still resolve.
    let mut defined_by_name: std::collections::HashMap<Vec<u8>, SymbolId> =
        std::collections::HashMap::new();
    for (sym_index, sym) in obj.symbols.iter() {
        // Resolve the symbol's chunk and chunk-relative value. Function
        // symbols that start a chunk land at value 0 in their own section;
        // mid-function labels get chunk-relative values.
        // A common symbol is uninitialized storage the linker allocates and
        // merges across objects, which COFF spells as section 0 with the size
        // in the value field. cl.exe emits guard bytes and other tentative
        // definitions this way, so a `scope:common` symbol has to be written
        // as one rather than pinned into whichever split covers its address.
        let (sym_section, sym_value, leader_offset) = if sym.flags.is_common() {
            (WriteSymbolSection::Common, sym.size, 0)
        } else {
            match sym.section {
                Some(sec_idx) => {
                    let sec_addr = obj.sections.get(sec_idx).map_or(0, |s| s.address);
                    let offset = sym.address.saturating_sub(sec_addr);
                    match section_chunks
                        .get(sec_idx as usize)
                        .and_then(|chunks| chunk_for(chunks, offset))
                    {
                        Some(chunk) => (
                            WriteSymbolSection::Section(chunk.id),
                            offset - chunk.start,
                            chunk.leader_offset,
                        ),
                        None => (WriteSymbolSection::Undefined, sym.address, 0),
                    }
                }
                None => (WriteSymbolSection::Undefined, sym.address, 0),
            }
        };
        // Leaderless COMDAT chunks before this symbol get their synthetic
        // leaders now, so they stay ahead of this symbol's chunk.
        if let (Some(sec_idx), WriteSymbolSection::Section(_)) = (sym.section, sym_section) {
            let sec_addr = obj.sections.get(sec_idx).map_or(0, |s| s.address);
            flush_synthetic_leaders(
                &mut out,
                obj,
                &section_chunks,
                &section_all_comdat,
                &mut comdat_sections,
                &mut comdat_groups,
                &mut leader_cursor,
                sec_idx as usize,
                sym.address.saturating_sub(sec_addr),
            );
        }
        // scope:local in symbols.txt is honored even with export_all: the
        // globalize pass in split_obj has already cleared the Local flag on
        // any local symbol referenced cross-unit, so remaining locals are
        // genuinely unit-private and emit as IMAGE_SYM_CLASS_STATIC.
        let is_local = sym.flags.0.contains(ObjSymbolFlags::Local);
        let is_exported = sym.flags.0.contains(ObjSymbolFlags::Exported)
            || sym.flags.0.contains(ObjSymbolFlags::Global)
            || (export_all
                && !sym.flags.0.contains(ObjSymbolFlags::NoExport)
                && !is_local
                && matches!(sym.kind, ObjSymbolKind::Function | ObjSymbolKind::Object));
        // Label (Unknown) symbols with a defined section are code labels that
        // may be referenced cross-object by DISP32 relocations.  Promote them
        // to Linkage scope so lld can resolve the cross-object reference.
        let is_defined_label =
            sym.kind == ObjSymbolKind::Unknown && sym.section.is_some() && !is_local;
        let scope = if sym.flags.0.contains(ObjSymbolFlags::Weak) || is_exported || is_defined_label
        {
            SymbolScope::Linkage
        } else {
            SymbolScope::Compilation
        };
        let kind = match sym.kind {
            ObjSymbolKind::Function => SymbolKind::Text,
            ObjSymbolKind::Object => SymbolKind::Data,
            ObjSymbolKind::Section => SymbolKind::Section,
            // COFF does not support Label-class defined symbols; lld rejects
            // them with "should not refer to special section 0".  Emit as Text
            // (function) so they are accepted as code labels.
            ObjSymbolKind::Unknown => SymbolKind::Text,
        };
        // MSVC compiles every function into its own COMDAT, so an object that
        // mixes COMDAT and plain sections is a shape cl.exe never emits. lld
        // lays plain sections out in section order but COMDATs in symbol-table
        // order, so a lone COMDAT among plain sections drifts to the end of the
        // object; matching cl.exe and making each function section a COMDAT
        // keeps one order for the whole object. `nocomdat` opts a symbol out.
        // The selection differs: an explicit `comdat` is selectany, so a
        // duplicate definition folds into this copy, whereas a function is
        // NODUPLICATES like /Gy output.
        let comdat_kind = if sym.flags.is_no_comdat() {
            None
        } else if sym.flags.is_comdat() && leader_offset != 0 && sym_value == leader_offset {
            // A vftable whose chunk starts at its locator, as cl.exe emits it.
            Some(ComdatKind::Largest)
        } else if sym.flags.is_comdat()
            || (sym.flags.is_weak()
                && sym.kind == ObjSymbolKind::Function
                && sym_value == 0
                && matches!(sym_section, WriteSymbolSection::Section(_)))
        {
            // `scope:weak` is an inline function: a select-any COMDAT in COFF, which
            // has no weak definitions (the weak external class is an alias record).
            Some(ComdatKind::Any)
        } else if function_comdat
            && function_sections
            && sym_value == 0
            && sym.kind == ObjSymbolKind::Function
            && sym.section.and_then(|i| obj.sections.get(i)).map(|s| s.kind)
                == Some(ObjSectionKind::Code)
        {
            Some(ComdatKind::NoDuplicates)
        } else if sym_value == leader_offset
            && matches!(sym_section, WriteSymbolSection::Section(_))
            && sym.kind != ObjSymbolKind::Section
            && sym.section.is_some_and(|i| section_all_comdat[i as usize])
            // A `comdat` symbol at the same address must be the leader, so a
            // label or other alias sharing its address does not claim the chunk.
            && !sym.section.is_some_and(|i| {
                obj.symbols
                    .at_section_address(i, sym.address as u32)
                    .any(|(_, s)| s.flags.is_comdat())
            })
        {
            // Plain chunk of a data section that also holds a `comdat` symbol:
            // a COMDAT like the rest of the section, but one nothing folds into.
            Some(ComdatKind::NoDuplicates)
        } else {
            None
        };

        // Skip a duplicate *defined* symbol with an identical name already
        // emitted in this object; reuse the existing SymbolId for its index.
        // An explicit `comdat` is meant to fold with a duplicate, so it keeps
        // its own definition; anything else reuses the first one, or the second
        // section would be left as a COMDAT whose leader was never emitted.
        if matches!(sym_section, WriteSymbolSection::Section(_))
            && !sym.flags.is_comdat()
            && !sym.name.is_empty()
        {
            if let Some(&existing) = defined_by_name.get(sym.name.as_bytes()) {
                symbol_ids.push(Some(existing));
                continue;
            }
        }

        // The COMDAT section symbol (which carries the selection aux) must
        // precede the leader symbol in the symbol table, or lld defers the
        // leader, never resolves the pending comdat, and silently discards
        // the section ("comdat section without leader and unassociated").
        if comdat_kind.is_some() {
            if let WriteSymbolSection::Section(section_id) = sym_section {
                if !comdat_sections.contains(&section_id) {
                    out.section_symbol(section_id);
                }
            }
        }
        let symbol = Symbol {
            name: sym.name.as_bytes().to_vec(),
            value: sym_value,
            size: sym.size,
            kind,
            scope,
            weak: sym.flags.0.contains(ObjSymbolFlags::Weak)
                && !matches!(sym_section, WriteSymbolSection::Section(_)),
            section: sym_section,
            flags: SymbolFlags::None,
        };
        if matches!(sym_section, WriteSymbolSection::Undefined) {
            undefined.push((sym_index, symbol));
            symbol_ids.push(None);
            continue;
        }
        if matches!(sym_section, WriteSymbolSection::Common) {
            commons.push((sym_index, symbol));
            symbol_ids.push(None);
            continue;
        }
        // A vftable's chunk starts at its locator slot, which can carry a label of its
        // own. The first symbol of a COMDAT section is its leader, so the label waits
        // until the vftable's symbol is written: ahead of it, lib.exe rejects the
        // object, lld can crash on it, and the vftable would not fold.
        if leader_offset != 0 && sym_value < leader_offset {
            slot_labels.push((sym_index, symbol));
            symbol_ids.push(None);
            continue;
        }
        // cl.exe writes the `??_E` of a class without a vector deleting destructor as a weak
        // external that defaults to its `??_G`: so does the split, which leaves the function
        // one name for a comparison to size, whatever order the two come out in.
        let code_label = sym.kind == ObjSymbolKind::Unknown
            && matches!(sym_section, WriteSymbolSection::Section(_))
            && sym.section.and_then(|i| obj.sections.get(i)).map(|s| s.kind)
                == Some(ObjSectionKind::Code);
        if code_label && sym.name.starts_with("??_E") {
            let target = sym.section.and_then(|i| {
                obj.symbols
                    .at_section_address(i, sym.address as u32)
                    .find(|(_, s)| {
                        s.kind == ObjSymbolKind::Function
                            && s.name.strip_prefix("??_G") == sym.name.strip_prefix("??_E")
                    })
                    .map(|(_, s)| s.name.clone())
            });
            if let Some(target) = target {
                weak_aliases.push((sym.name.as_bytes().to_vec(), target.into_bytes()));
                alias_labels.push((sym_index, Symbol {
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Text,
                    scope: SymbolScope::Linkage,
                    weak: true,
                    section: WriteSymbolSection::Undefined,
                    ..symbol
                }));
                symbol_ids.push(None);
                continue;
            }
        }
        // Likewise a label at the start of a function's COMDAT waits for the function, which
        // leads the section.
        if comdat_kind.is_none()
            && function_comdat
            && function_sections
            && sym_value == 0
            && code_label
        {
            slot_labels.push((sym_index, symbol));
            symbol_ids.push(None);
            continue;
        }
        let sid = out.add_symbol(symbol);
        if let Some(kind) = comdat_kind {
            if let WriteSymbolSection::Section(section_id) = sym_section {
                // One leader per section: two symbols sharing a chunk's start
                // would otherwise claim the same section twice, and lld drops a
                // COMDAT it cannot pin to a single leader.
                if comdat_sections.insert(section_id) {
                    comdat_groups.push((sid, section_id, kind));
                }
            }
        }
        if matches!(sym_section, WriteSymbolSection::Section(_)) && !sym.name.is_empty() {
            defined_by_name.entry(sym.name.as_bytes().to_vec()).or_insert(sid);
        }
        symbol_ids.push(Some(sid));
    }
    for (index, symbol) in slot_labels {
        // The same name can head the chunk as its leader too (a label recorded beside a
        // function): one symbol serves both, as when it is written in place.
        let id = match defined_by_name.get(&symbol.name) {
            Some(&existing) if !symbol.name.is_empty() => existing,
            _ => {
                let name = symbol.name.clone();
                let id = out.add_symbol(symbol);
                defined_by_name.entry(name).or_insert(id);
                id
            }
        };
        symbol_ids[index as usize] = Some(id);
    }
    for (index, symbol) in alias_labels {
        symbol_ids[index as usize] = Some(out.add_symbol(symbol));
    }
    // link.exe lays an object's COMMON symbols out from the last in its symbol table to the
    // first: list them from the highest address in the image down.
    commons.sort_by_key(|(i, _)| {
        std::cmp::Reverse(obj.pe_common_address.get(&obj.symbols[*i].name).copied().unwrap_or(0))
    });
    for (index, symbol) in commons {
        symbol_ids[index as usize] = Some(out.add_symbol(symbol));
    }
    // cl.exe refers to another object's `??_E` the same way: a weak external that defaults to the
    // `??_G`. link.exe does not resolve a plain undefined `??_E`, which nothing defines.
    for (index, symbol) in &undefined {
        let sym = &obj.symbols[*index];
        let Some(rest) = sym.name.strip_prefix("??_E") else { continue };
        if !sym.flags.is_alias() {
            continue;
        }
        let target = format!("??_G{rest}");
        if obj.symbols.for_name(&target).next().is_none() {
            out.add_symbol(Symbol {
                name: target.as_bytes().to_vec(),
                value: 0,
                size: 0,
                kind: SymbolKind::Text,
                scope: SymbolScope::Linkage,
                weak: false,
                section: WriteSymbolSection::Undefined,
                flags: SymbolFlags::None,
            });
        }
        weak_aliases.push((symbol.name.clone(), target.into_bytes()));
    }
    let indices: Vec<u32> = undefined.iter().map(|(i, _)| *i).collect();
    let mut pending: std::collections::HashMap<u32, Symbol> = undefined.into_iter().collect();
    // Where the split knows the place of a symbol's definer in the image, that order wins
    // over the compiler's: it is what makes a library search pull the members as it did.
    let mut order = cl_undefined_order(obj, &indices);
    order.sort_by_key(|&i| {
        obj.pe_undefined_rank.get(&obj.symbols[i].name).copied().unwrap_or(u64::MAX)
    });
    for index in order {
        if let Some(symbol) = pending.remove(&index) {
            symbol_ids[index as usize] = Some(out.add_symbol(symbol));
        }
    }
    let symbol_ids: Vec<SymbolId> =
        symbol_ids.into_iter().map(|id| id.expect("every symbol written")).collect();

    // Any COMDAT chunk still without a leader (nothing starts it, or its only
    // symbol was a deduplicated name) gets a synthetic one.
    flush_synthetic_leaders(
        &mut out,
        obj,
        &section_chunks,
        &section_all_comdat,
        &mut comdat_sections,
        &mut comdat_groups,
        &mut leader_cursor,
        section_chunks.len(),
        0,
    );

    // Emit the COMDAT groups now that every leader has a SymbolId.
    for (symbol, section_id, kind) in comdat_groups {
        out.add_comdat(Comdat { kind, symbol, sections: vec![section_id] });
    }

    // Add relocations
    for (sec_idx, section) in obj.sections.iter() {
        let chunks = &section_chunks[sec_idx as usize];
        if chunks.is_empty() {
            continue;
        }
        for (addr, reloc) in section.relocations.iter() {
            let (kind, encoding, size) = match reloc.kind {
                ObjRelocKind::X86Abs32 => {
                    (RelocationKind::Absolute, RelocationEncoding::Generic, 32)
                }
                ObjRelocKind::X86Rel32 => {
                    (RelocationKind::Relative, RelocationEncoding::Generic, 32)
                }
                _ => continue,
            };
            let offset = (addr as u64).saturating_sub(section.address);
            let Some(chunk) = chunk_for(chunks, offset) else { continue };
            let chunk_off = (offset - chunk.start) as usize;
            let chunk_len = ((chunk.end.min(section.data.len() as u64)) - chunk.start) as usize;
            // Skip relocations whose 4-byte field extends past the end of the
            // chunk data.  This can happen when a false-positive function split
            // cuts a boundary mid-instruction; the relocation belongs to the
            // correctly-sized split of the enclosing function.
            if chunk_off + 4 > chunk_len {
                log::warn!(
                    "Skipping relocation at {:#010X} in section {} (offset {} + 4 > {} bytes): \
                     split boundary may be mid-instruction",
                    addr,
                    section.name,
                    chunk_off,
                    chunk_len
                );
                continue;
            }
            let sym_id = symbol_ids[reloc.target_symbol as usize];
            // The object crate's coff_adjust_addend adds 4 to the addend for
            // IMAGE_REL_I386_REL32, storing it as the implicit addend in the
            // section data.  lld-link then computes sym_rva - P - 4 + A_implicit,
            // so the net effect with our addend A is: sym_rva - P - 4 + (A + 4) =
            // sym_rva - P + A.  For the CALL/JMP displacement to be correct
            // (sym_rva - P - 4 + A) we must subtract 4 here so the crate writes
            // A - 4 + 4 = A, and lld gets sym_rva - P - 4 + A. ✓
            let coff_addend =
                if reloc.kind == ObjRelocKind::X86Rel32 { reloc.addend - 4 } else { reloc.addend };
            out.add_relocation(
                chunk.id,
                Relocation {
                    offset: chunk_off as u64,
                    symbol: sym_id,
                    addend: coff_addend,
                    flags: RelocationFlags::Generic { kind, encoding, size },
                },
            )
            .with_context(|| {
                format!("Adding relocation at {:#010X} in section {}", addr, section.name)
            })?;
        }
    }

    // Emit this unit's exestr comments as a `.drectve` section
    // (IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE), which a comment-aware linker
    // re-embeds and others ignore.
    if !obj.pe_comment_directives.is_empty() || !obj.pe_directives.is_empty() {
        let mut data = encode_drectve(obj.pe_comment_directives.iter().map(|(_, p)| p.as_slice()));
        for directive in &obj.pe_directives {
            data.push(b' ');
            data.extend_from_slice(directive.as_bytes());
        }
        let sid = out.add_section(vec![], b".drectve".to_vec(), SectionKind::Linker);
        out.set_section_data(sid, data, 1);
    }

    out.write()
        .map(|data| weak_external_aliases(data, &weak_aliases))
        .map(comdat_section_symbols_first)
        .map_err(|e| anyhow::anyhow!("{e:?}"))
}

/// Give each weak external named in `aliases` the auxiliary record that names its default, the
/// way cl.exe writes an alias (`IMAGE_WEAK_EXTERN_SEARCH_LIBRARY`). The object crate writes the
/// weak external class without one. Every index into the symbol table moves with the records
/// added: relocations, line numbers and the auxiliary records that hold one.
pub fn weak_external_aliases(mut data: Vec<u8>, aliases: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    const STATIC: u8 = 3;
    const EXTERNAL: u8 = 2;
    const FUNCTION: u8 = 101;
    const WEAK_EXTERNAL: u8 = 105;
    const SEARCH_LIBRARY: u32 = 2;
    if aliases.is_empty() || data.len() < 20 {
        return data;
    }
    let nsec = u16::from_le_bytes([data[2], data[3]]) as usize;
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    if symoff == 0 || nsym == 0 {
        return data;
    }
    let strings = symoff + nsym * 18;
    let name_of = |data: &[u8], o: usize| -> Vec<u8> {
        if data[o..o + 4] == [0, 0, 0, 0] {
            let at = strings + u32::from_le_bytes(data[o + 4..o + 8].try_into().unwrap()) as usize;
            let end = data[at..].iter().position(|&b| b == 0).map_or(data.len(), |n| at + n);
            data[at..end].to_vec()
        } else {
            data[o..o + 8].iter().copied().take_while(|&b| b != 0).collect()
        }
    };
    let default_of: std::collections::HashMap<&[u8], &[u8]> =
        aliases.iter().map(|(a, t)| (a.as_slice(), t.as_slice())).collect();
    // Old index of each primary record, and of the symbols a default may name.
    let mut defined: std::collections::HashMap<Vec<u8>, usize> = Default::default();
    let mut wanted: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        let section = i16::from_le_bytes([data[o + 12], data[o + 13]]);
        let class = data[o + 16];
        let naux = data[o + 17] as usize;
        let name = name_of(&data, o);
        if class == EXTERNAL && section > 0 {
            defined.insert(name, i);
        } else if class == EXTERNAL && name.starts_with(b"??_G") {
            defined.entry(name).or_insert(i);
        } else if (class == WEAK_EXTERNAL || class == EXTERNAL) && naux == 0 && section == 0 {
            if let Some(target) = default_of.get(name.as_slice()) {
                wanted.push((i, target.to_vec()));
            }
        }
        i += 1 + naux;
    }
    let wanted: std::collections::HashMap<usize, usize> = wanted
        .into_iter()
        .filter_map(|(i, target)| defined.get(&target).map(|&t| (i, t)))
        .collect();
    if wanted.is_empty() {
        return data;
    }
    let mut moved: Vec<u32> = Vec::with_capacity(nsym);
    let mut table: Vec<u8> = Vec::with_capacity((nsym + wanted.len()) * 18);
    let mut added: Vec<(usize, usize)> = Vec::new();
    for i in 0..nsym {
        moved.push((table.len() / 18) as u32);
        let o = symoff + i * 18;
        table.extend_from_slice(&data[o..o + 18]);
        if let Some(&target) = wanted.get(&i) {
            let at = table.len();
            // The object crate writes an undefined symbol with the external class.
            table[at - 2] = WEAK_EXTERNAL;
            table[at - 1] = 1;
            table.extend_from_slice(&[0u8; 18]);
            added.push((at, target));
        }
    }
    for (at, target) in added {
        table[at..at + 4].copy_from_slice(&moved[target].to_le_bytes());
        table[at + 4..at + 8].copy_from_slice(&SEARCH_LIBRARY.to_le_bytes());
    }
    let remap = |data: &mut [u8], at: usize| {
        let index = u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        if let Some(&to) = moved.get(index) {
            data[at..at + 4].copy_from_slice(&to.to_le_bytes());
        }
    };
    // The auxiliary records already there, by the old table.
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        let section = i16::from_le_bytes([data[o + 12], data[o + 13]]);
        let ty = u16::from_le_bytes([data[o + 14], data[o + 15]]);
        let class = data[o + 16];
        let naux = data[o + 17] as usize;
        if naux >= 1 {
            let aux = moved[i] as usize * 18 + 18;
            if class == WEAK_EXTERNAL {
                remap(&mut table, aux);
            } else if (class == EXTERNAL || class == STATIC) && ty >> 4 == 2 && section > 0 {
                remap(&mut table, aux);
                if table[aux + 12..aux + 16] != [0, 0, 0, 0] {
                    remap(&mut table, aux + 12);
                }
            } else if class == FUNCTION
                && &data[o..o + 4] == b".bf\0"
                && table[aux + 12..aux + 16] != [0, 0, 0, 0]
            {
                remap(&mut table, aux + 12);
            }
        }
        i += 1 + naux;
    }
    for sec in 0..nsec {
        let h = 20 + sec * 40;
        let relocs = u32::from_le_bytes(data[h + 24..h + 28].try_into().unwrap()) as usize;
        let lines = u32::from_le_bytes(data[h + 28..h + 32].try_into().unwrap()) as usize;
        let nrelocs = u16::from_le_bytes([data[h + 32], data[h + 33]]) as usize;
        let nlines = u16::from_le_bytes([data[h + 34], data[h + 35]]) as usize;
        for r in 0..nrelocs {
            remap(&mut data, relocs + r * 10 + 4);
        }
        for l in 0..nlines {
            let at = lines + l * 6;
            if data[at + 4..at + 6] == [0, 0] {
                remap(&mut data, at);
            }
        }
    }
    let count = (table.len() / 18) as u32;
    data[12..16].copy_from_slice(&count.to_le_bytes());
    data.splice(symoff..symoff + nsym * 18, table);
    data
}

/// Put each COMDAT section's own symbol, then the symbol it is known by, ahead of the other
/// symbols defined in the section.
///
/// link.exe and lib.exe take the first two symbols that name a COMDAT section for those and
/// reject an object where they are not (LNK1143). A name that the image places on a function
/// of another name, written ahead of that function or as a label ahead of its symbol,
/// breaks this. The symbol table
/// is rewritten in the new order, with every index into it: relocations, line numbers, and
/// the auxiliary records of weak externals, functions and `.bf`.
pub fn comdat_section_symbols_first(mut data: Vec<u8>) -> Vec<u8> {
    const IMAGE_SCN_LNK_COMDAT: u32 = 0x1000;
    const STATIC: u8 = 3;
    const EXTERNAL: u8 = 2;
    const FUNCTION: u8 = 101;
    const WEAK_EXTERNAL: u8 = 105;
    if data.len() < 20 {
        return data;
    }
    let nsec = u16::from_le_bytes([data[2], data[3]]) as usize;
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    if symoff == 0 || nsym == 0 {
        return data;
    }
    let comdat = |data: &[u8], section: i16| -> bool {
        section > 0 && (section as usize) <= nsec && {
            let h = 20 + (section as usize - 1) * 40;
            u32::from_le_bytes(data[h + 36..h + 40].try_into().unwrap()) & IMAGE_SCN_LNK_COMDAT
                != 0
        }
    };
    // Primary records: (index, section, class, type, value, auxiliary count).
    let mut primaries: Vec<(usize, i16, u8, u16, u32, usize)> = Vec::new();
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        let value = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap());
        let section = i16::from_le_bytes([data[o + 12], data[o + 13]]);
        let ty = u16::from_le_bytes([data[o + 14], data[o + 15]]);
        let naux = data[o + 17] as usize;
        primaries.push((i, section, data[o + 16], ty, value, naux));
        i += 1 + naux;
    }
    let mut section_symbol: std::collections::HashMap<i16, usize> = Default::default();
    for &(index, section, class, ty, value, naux) in &primaries {
        if class == STATIC && ty == 0 && value == 0 && naux >= 1 && comdat(&data, section) {
            section_symbol.entry(section).or_insert(index);
        }
    }
    // The symbol the COMDAT is known by follows: the first external or static one after it.
    let mut leader: std::collections::HashMap<i16, usize> = Default::default();
    for &(index, section, class, _, _, _) in &primaries {
        if (class == EXTERNAL || class == STATIC)
            && section_symbol.get(&section).is_some_and(|&symbol| symbol < index)
        {
            leader.entry(section).or_insert(index);
        }
    }
    let mut order: Vec<usize> = Vec::with_capacity(primaries.len());
    let mut placed: std::collections::HashSet<usize> = Default::default();
    let mut changed = false;
    for &(index, section, _, _, _, _) in &primaries {
        if placed.contains(&index) {
            continue;
        }
        if let Some(&symbol) = section_symbol.get(&section) {
            for head in [Some(symbol), leader.get(&section).copied()].into_iter().flatten() {
                if placed.insert(head) {
                    order.push(head);
                    changed |= head != index;
                }
            }
        }
        if placed.insert(index) {
            order.push(index);
        }
    }
    if !changed {
        return data;
    }
    let naux_of: std::collections::HashMap<usize, usize> =
        primaries.iter().map(|p| (p.0, p.5)).collect();
    let mut moved: std::collections::HashMap<u32, u32> = Default::default();
    let mut table: Vec<u8> = Vec::with_capacity(nsym * 18);
    for &index in &order {
        let count = 1 + naux_of[&index];
        for k in 0..count {
            moved.insert((index + k) as u32, (table.len() / 18) as u32);
            let o = symoff + (index + k) * 18;
            table.extend_from_slice(&data[o..o + 18]);
        }
    }
    data[symoff..symoff + nsym * 18].copy_from_slice(&table);
    let remap = |data: &mut [u8], at: usize| {
        let index = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        if let Some(&to) = moved.get(&index) {
            data[at..at + 4].copy_from_slice(&to.to_le_bytes());
        }
    };
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        let section = i16::from_le_bytes([data[o + 12], data[o + 13]]);
        let ty = u16::from_le_bytes([data[o + 14], data[o + 15]]);
        let class = data[o + 16];
        let naux = data[o + 17] as usize;
        if naux >= 1 {
            let aux = o + 18;
            if class == WEAK_EXTERNAL {
                remap(&mut data, aux);
            } else if (class == EXTERNAL || class == STATIC) && ty >> 4 == 2 && section > 0 {
                // Function definition: its `.bf` and the next function.
                remap(&mut data, aux);
                if data[aux + 12..aux + 16] != [0, 0, 0, 0] {
                    remap(&mut data, aux + 12);
                }
            } else if class == FUNCTION
                && &data[o..o + 4] == b".bf\0"
                && data[aux + 12..aux + 16] != [0, 0, 0, 0]
            {
                remap(&mut data, aux + 12);
            }
        }
        i += 1 + naux;
    }
    for sec in 0..nsec {
        let h = 20 + sec * 40;
        let relocs = u32::from_le_bytes(data[h + 24..h + 28].try_into().unwrap()) as usize;
        let lines = u32::from_le_bytes(data[h + 28..h + 32].try_into().unwrap()) as usize;
        let nrelocs = u16::from_le_bytes([data[h + 32], data[h + 33]]) as usize;
        let nlines = u16::from_le_bytes([data[h + 34], data[h + 35]]) as usize;
        for r in 0..nrelocs {
            remap(&mut data, relocs + r * 10 + 4);
        }
        for l in 0..nlines {
            let at = lines + l * 6;
            // A line number of 0 holds the index of the function's symbol.
            if data[at + 4..at + 6] == [0, 0] {
                remap(&mut data, at);
            }
        }
    }
    data
}

/// Build a COFF object whose sole content is a `.drectve` section carrying one
/// `-?comment:"..."` directive per payload (used for comments not attributed to
/// any unit). Returns `None` if there are no directives.
pub fn write_coff_comments(directives: &[&[u8]]) -> Result<Option<Vec<u8>>> {
    if directives.is_empty() {
        return Ok(None);
    }
    let mut out = WriteObject::new(BinaryFormat::Coff, Architecture::I386, Endianness::Little);
    out.set_mangling(Mangling::None);
    let sid = out.add_section(vec![], b".drectve".to_vec(), SectionKind::Linker);
    out.set_section_data(sid, encode_drectve(directives.iter().copied()), 1);
    out.write().map(Some).map_err(|e| anyhow::anyhow!("{e:?}"))
}

const IMAGE_REL_BASED_HIGHLOW: u16 = 3;

/// Byte ranges known to contain characters rather than pointers. This is used
/// only for heuristic recovery: explicit relocations and the PE base relocation
/// table remain authoritative, even when a symbol has been classified as text.
fn non_pointer_data_ranges(
    obj: &ObjInfo,
    section_index: ObjSectionIndex,
    section: &ObjSection,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for (_, symbol) in obj.symbols.for_section(section_index) {
        if is_msvc_pointer_data(section, symbol)
            || !matches!(
                symbol.data_kind,
                ObjDataKind::String
                    | ObjDataKind::String16
                    | ObjDataKind::ShiftJIS
                    | ObjDataKind::StringTable
                    | ObjDataKind::String16Table
                    | ObjDataKind::ShiftJISTable
            )
        {
            continue;
        }
        let Some(start) = symbol.address.checked_sub(section.address) else { continue };
        let start = start as usize;
        let end = start.saturating_add(symbol.size as usize).min(section.data.len());
        if start < end {
            ranges.push((start, end));
        }
    }

    // A TypeDescriptor begins with two pointer-sized fields, followed by a
    // mangled C string. Recognize it even before RTTI symbol discovery runs,
    // and even when the descriptor already has a user-defined symbol.
    let mut off = (section.address.wrapping_neg() & 3) as usize;
    while off + 12 <= section.data.len() {
        if let Some((vtable, name)) = type_descriptor_name(&section.data, off) {
            if obj.sections.at_address(vtable).is_ok_and(|(_, target)| {
                !matches!(target.kind, ObjSectionKind::Code | ObjSectionKind::Bss)
            }) {
                ranges.push((off + 8, off + 8 + name.len() + 1));
            }
        }
        off += 4;
    }
    ranges.sort_unstable();
    ranges
}

/// Parse the PE `.reloc` section and add [`ObjRelocKind::X86Abs32`] relocations.
pub fn apply_base_relocations(obj: &mut ObjInfo, image_base: u32) -> Result<()> {
    let reloc_data = {
        if obj.pe_reloc_data.is_empty() {
            // A /FIXED image strips the .reloc table, so there are no base
            // relocations to import. Recover abs32 relocations by scanning data
            // for pointer words instead — otherwise verbatim data carries no
            // cross-references and /OPT:REF dead-strips sections the original
            // link kept (e.g. RTTI descriptors and the type_info they point at).
            log::debug!("No .reloc data; reconstructing abs32 relocations by data scan");
            return reconstruct_abs32_relocations_by_scan(obj);
        }
        obj.pe_reloc_data.clone()
    };

    let mut block_off = 0usize;
    let mut count = 0u32;
    while block_off + 8 <= reloc_data.len() {
        let page_rva = u32::from_le_bytes(reloc_data[block_off..block_off + 4].try_into().unwrap());
        let block_size =
            u32::from_le_bytes(reloc_data[block_off + 4..block_off + 8].try_into().unwrap());
        if block_size < 8 {
            break;
        }
        let num_entries = (block_size - 8) / 2;
        for i in 0..num_entries as usize {
            let e = block_off + 8 + i * 2;
            if e + 2 > reloc_data.len() {
                break;
            }
            let type_offset = u16::from_le_bytes(reloc_data[e..e + 2].try_into().unwrap());
            if type_offset >> 12 != IMAGE_REL_BASED_HIGHLOW {
                continue;
            }
            let reloc_va = image_base.wrapping_add(page_rva + (type_offset & 0x0FFF) as u32);

            let Ok((src_idx, _)) = obj.sections.at_address(reloc_va) else { continue };
            let src_sec = &obj.sections[src_idx];
            if src_sec.kind == ObjSectionKind::Bss || src_sec.relocations.at(reloc_va).is_some() {
                continue;
            }
            // Skip IAT slots: the linker regenerates the import address table and
            // its base relocations from the import directory. Delay-load slots
            // (named `__imp__Foo` too, but outside the import directory) are data
            // pointing at their `__imp_load_` thunks and keep their relocations.
            if obj.pe_iat_slots.contains(&reloc_va) {
                continue;
            }
            let off = (reloc_va as u64 - src_sec.address) as usize;
            if off + 4 > src_sec.data.len() {
                continue;
            }
            let target_va = u32::from_le_bytes(src_sec.data[off..off + 4].try_into().unwrap());
            if target_va == 0 {
                continue;
            }
            let Ok((tgt_idx, _)) = obj.sections.at_address(target_va) else { continue };
            let tgt_addr = SectionAddress::new(tgt_idx, target_va);
            let (target_symbol, addend) =
                match obj.symbols.for_relocation(tgt_addr, ObjRelocKind::X86Abs32)? {
                    Some((sym_idx, sym)) => (sym_idx, target_va as i64 - sym.address as i64),
                    None => {
                        let sym_idx = obj.symbols.add_direct(ObjSymbol {
                            name: format!("lbl_{:08X}", target_va),
                            address: target_va as u64,
                            section: Some(tgt_idx),
                            ..Default::default()
                        })?;
                        (sym_idx, 0)
                    }
                };
            let src_sec = &mut obj.sections[src_idx];
            src_sec
                .relocations
                .insert(
                    reloc_va,
                    ObjReloc { kind: ObjRelocKind::X86Abs32, target_symbol, addend, module: None },
                )
                .ok();
            count += 1;
        }
        block_off += block_size as usize;
    }
    log::info!("Applied {count} abs32 relocations from .reloc section");
    Ok(())
}

/// Reconstruct abs32 relocations for a `/FIXED` image (whose `.reloc` table has
/// been stripped) by scanning data sections for 4-byte-aligned pointer words.
///
/// This is the COFF analogue of the DOL/PPC `Tracker::process_data` pass: every
/// data word outside known string/RTTI-name ranges that points into a section
/// is treated as a pointer and recovered as an abs32 relocation, scope-agnostically.
/// The linked bytes are unchanged (an
/// abs32 reloc resolves to the same absolute value the raw word already holds),
/// but the recovered references let `/OPT:REF` keep the same sections the
/// original link kept. Linkage validity — cross-unit references to file-local
/// (static) symbols, which can't be named across units — is handled afterwards
/// by the reconciliation pass in `cmd/coff.rs`, exactly as for rel32; dropped
/// relocs simply revert to the raw fixed-address word.
fn reconstruct_abs32_relocations_by_scan(obj: &mut ObjInfo) -> Result<()> {
    // First pass: collect candidate pointer words (immutable borrow of sections).
    let mut candidates: Vec<(ObjSectionIndex, u32, u32)> = Vec::new();
    for (src_idx, sec) in obj.sections.iter() {
        if matches!(sec.kind, ObjSectionKind::Bss | ObjSectionKind::Code) {
            continue;
        }
        // Resources are opaque blobs, not pointer-bearing data. Dense binary
        // runs in them read as plausible addresses (0x7E7E7E, 0x666666 and
        // friends), and the invented references keep sections alive that
        // nothing really points at.
        if sec.name == ".rsrc" || sec.name.starts_with(".rsrc$") {
            continue;
        }
        let non_pointer_ranges = non_pointer_data_ranges(obj, src_idx, sec);
        let mut range_index = 0usize;
        let base = sec.address as u32;
        let mut off = (base.wrapping_neg() & 3) as usize; // align first word to 4
        while off + 4 <= sec.data.len() {
            while range_index < non_pointer_ranges.len() && non_pointer_ranges[range_index].1 <= off
            {
                range_index += 1;
            }
            if range_index < non_pointer_ranges.len() && non_pointer_ranges[range_index].0 < off + 4
            {
                // Any character byte overlapping the word rules it out, including
                // strings that start at an unaligned address and their terminators.
                off += 4;
                continue;
            }
            let target_va = u32::from_le_bytes(sec.data[off..off + 4].try_into().unwrap());
            if target_va != 0 {
                if let Ok((tsec_idx, tsec)) = obj.sections.at_address(target_va) {
                    // References to code are normally aligned, so an unaligned in-range
                    // hit is usually an integer that merely looks like a pointer — unless
                    // a real symbol is defined at exactly that address. x86 CRT routines
                    // (e.g. __purecall) can sit at an unaligned code address and are
                    // referenced only by vtable data words; keep those.
                    let unaligned_code = tsec.kind == ObjSectionKind::Code && target_va & 3 != 0;
                    if !unaligned_code
                        || obj.symbols.at_section_address(tsec_idx, target_va).next().is_some()
                    {
                        candidates.push((src_idx, base + off as u32, target_va));
                    }
                }
            }
            off += 4;
        }
    }

    // Second pass: resolve each word to an *existing* symbol and insert the
    // relocation. No scope filter. Unlike the .reloc path we do NOT synthesize
    // labels for unknown targets: a data scan produces far more false positives
    // (integers that merely look in-range), and a spurious label gets auto-sized
    // to the next symbol, bisecting a split. Words with no existing symbol are
    // left as the raw fixed-address value — correct bytes, just not symbolic.
    let mut count = 0u32;
    for (src_idx, reloc_va, target_va) in candidates {
        if obj.sections[src_idx].relocations.at(reloc_va).is_some() {
            continue;
        }
        // Respect `noreloc` symbols (and config block_relocations): data whose
        // contents merely look like in-image pointers must stay raw bytes.
        if obj.blocked_relocation_sources.contains(SectionAddress::new(src_idx, reloc_va)) {
            continue;
        }
        // Skip IAT slots: the linker regenerates the import address table.
        if obj
            .symbols
            .at_section_address(src_idx, reloc_va)
            .any(|(_, s)| s.name.starts_with("__imp_"))
        {
            continue;
        }
        let Ok((tgt_idx, _)) = obj.sections.at_address(target_va) else { continue };
        let tgt_addr = SectionAddress::new(tgt_idx, target_va);
        let (target_symbol, addend) =
            match obj.symbols.for_relocation(tgt_addr, ObjRelocKind::X86Abs32)? {
                Some((sym_idx, sym)) => (sym_idx, target_va as i64 - sym.address as i64),
                None => continue,
            };
        obj.sections[src_idx]
            .relocations
            .insert(
                reloc_va,
                ObjReloc { kind: ObjRelocKind::X86Abs32, target_symbol, addend, module: None },
            )
            .ok();
        count += 1;
    }
    log::info!("Reconstructed {count} abs32 relocations by data scan (FIXED image)");
    Ok(())
}

/// Create one `ObjSplit` per `Function`-kind symbol in code sections so that
/// each function becomes its own compilation unit, mirroring what the DOL
/// pipeline does via Tracker + CFA.
///
/// Only creates splits that don't already exist (user-defined splits in
/// `splits.txt` take precedence).
pub fn create_function_splits(obj: &mut ObjInfo) -> Result<()> {
    let code_sections: Vec<ObjSectionIndex> = obj
        .sections
        .iter()
        .filter(|(_, s)| s.kind == ObjSectionKind::Code)
        .map(|(idx, _)| idx)
        .collect();

    // Track which unit names are already in use (across all sections) to
    // ensure each split gets a unique unit name.  A duplicate name (e.g. two
    // LOCAL static functions with the same name) would cause split_obj to put
    // both ranges into the same object file, producing two .text sections.
    let mut unit_name_to_addr: std::collections::HashMap<String, u32> =
        std::collections::HashMap::new();
    // Pre-populate with splits already present (from splits.txt / user config).
    for (_sec_idx, section) in obj.sections.iter() {
        for (addr, split) in section.splits.iter() {
            unit_name_to_addr.insert(split.unit.clone(), addr);
        }
    }

    let mut total = 0u32;
    for sec_idx in code_sections {
        let section_end = {
            let s = &obj.sections[sec_idx];
            (s.address + s.size) as u32
        };

        // Collect (address, name) for every Function symbol in this section,
        // sorted by address.
        let fn_symbols: Vec<(u32, String)> = {
            let mut v: Vec<(u32, String)> = obj
                .symbols
                .for_section(sec_idx)
                .filter(|(_, sym)| sym.kind == ObjSymbolKind::Function)
                .map(|(_, sym)| (sym.address as u32, sym.name.clone()))
                .collect();
            v.sort_by_key(|(addr, _)| *addr);
            v
        };

        for (i, (addr, name)) in fn_symbols.iter().enumerate() {
            // Skip if a split already exists at this address.
            if obj.sections[sec_idx].splits.for_address(*addr).is_some() {
                continue;
            }
            let end = fn_symbols.get(i + 1).map(|(next_addr, _)| *next_addr).unwrap_or(section_end);

            // Ensure unit name is unique.  Duplicate function names (e.g. a
            // LOCAL static that appears twice due to COMDAT folding) would
            // otherwise merge two disjoint address ranges into one object.
            let unit = if name.is_empty() {
                // Unnamed function symbol (common in stripped DLLs): derive a
                // unique unit name from the address so the split object gets a
                // valid file name.
                let generated = format!("fn_{:#010x}", addr);
                unit_name_to_addr.insert(generated.clone(), *addr);
                generated
            } else {
                match unit_name_to_addr.entry(name.clone()) {
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(*addr);
                        name.clone()
                    }
                    std::collections::hash_map::Entry::Occupied(e) if *e.get() == *addr => {
                        // Same address — already handled (split exists check above
                        // should have caught this, but be safe).
                        name.clone()
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        // Duplicate: generate an address-unique unit name.
                        let generated = format!("fn_{:#010x}", addr);
                        log::warn!(
                            "Duplicate split unit name '{}' at {:#010X}; using '{}'",
                            name,
                            addr,
                            generated
                        );
                        unit_name_to_addr.insert(generated.clone(), *addr);
                        generated
                    }
                }
            };

            obj.sections[sec_idx].splits.push(
                *addr,
                ObjSplit {
                    unit,
                    end,
                    align: Some(1), // x86 functions have no guaranteed alignment
                    common: false,
                    autogenerated: true,
                    skip: false,
                    rename: None,
                },
            );
            total += 1;
        }
    }

    log::info!("Created {total} function splits");
    Ok(())
}

#[cfg(test)]
mod tests {
    use object::{ObjectComdat, ObjectSymbol};

    use super::*;
    use crate::obj::{ObjRelocations, ObjSplits};

    fn section(
        name: &str,
        kind: ObjSectionKind,
        elf_index: ObjSectionIndex,
        data: Vec<u8>,
        relocations: Vec<(u32, ObjReloc)>,
    ) -> ObjSection {
        ObjSection {
            name: name.to_string(),
            kind,
            address: 0,
            size: data.len() as u64,
            data,
            align: 16,
            elf_index,
            relocations: ObjRelocations::new(relocations).unwrap(),
            virtual_address: None,
            file_offset: 0,
            section_known: true,
            splits: ObjSplits::default(),
            sub_regions: vec![],
        }
    }

    fn symbol(
        name: &str,
        address: u64,
        section: Option<ObjSectionIndex>,
        size: u64,
        kind: ObjSymbolKind,
        flags: ObjSymbolFlagSet,
    ) -> ObjSymbol {
        ObjSymbol {
            name: name.to_string(),
            address,
            section,
            size,
            size_known: true,
            flags,
            kind,
            ..Default::default()
        }
    }

    /// .text: fnA = 8 bytes (Rel32 at +2), 2 bytes 0xCC padding, fnB = 6 bytes
    /// (Abs32 at +1, i.e. section offset 11); label mid-fnB at +12. Plus .data
    /// with one Local object symbol.
    fn test_obj() -> ObjInfo {
        let mut text: Vec<u8> = (1..=16u8).collect();
        text[8] = 0xCC;
        text[9] = 0xCC;
        let text_sec = section(
            ".text",
            ObjSectionKind::Code,
            0,
            text,
            vec![
                (
                    2,
                    ObjReloc {
                        kind: ObjRelocKind::X86Rel32,
                        target_symbol: 1,
                        addend: 0,
                        module: None,
                    },
                ),
                (
                    11,
                    ObjReloc {
                        kind: ObjRelocKind::X86Abs32,
                        target_symbol: 3,
                        addend: 0,
                        module: None,
                    },
                ),
            ],
        );
        let data_sec = section(".data", ObjSectionKind::Data, 1, vec![1, 2, 3, 4], vec![]);
        let symbols = vec![
            symbol(
                "fnA",
                0,
                Some(0),
                8,
                ObjSymbolKind::Function,
                ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ),
            symbol(
                "fnB",
                10,
                Some(0),
                6,
                ObjSymbolKind::Function,
                ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ),
            symbol("lbl_12", 12, Some(0), 0, ObjSymbolKind::Unknown, Default::default()),
            symbol(
                "dat",
                0,
                Some(1),
                4,
                ObjSymbolKind::Object,
                ObjSymbolFlagSet(ObjSymbolFlags::Local.into()),
            ),
        ];
        ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![text_sec, data_sec],
        )
    }

    fn pointer_scan_obj(data: Vec<u8>, mut symbols: Vec<ObjSymbol>) -> ObjInfo {
        let mut code = section(".text", ObjSectionKind::Code, 0, vec![0xCC; 0x5000], vec![]);
        code.address = 0x00400000;
        let mut vtable = section(".rdata", ObjSectionKind::ReadOnlyData, 1, vec![0; 4], vec![]);
        vtable.address = 0x00500000;
        let mut data = section(".data", ObjSectionKind::Data, 2, data, vec![]);
        data.address = 0x00600000;
        symbols.extend([
            symbol(
                "ascii_target",
                0x00404064,
                Some(0),
                4,
                ObjSymbolKind::Function,
                Default::default(),
            ),
            symbol(
                "wide_target",
                0x0040006C,
                Some(0),
                4,
                ObjSymbolKind::Function,
                Default::default(),
            ),
            symbol(
                "type_info_vtable",
                0x00500000,
                Some(1),
                4,
                ObjSymbolKind::Object,
                Default::default(),
            ),
        ]);
        ObjInfo::new(
            ObjKind::Executable,
            ObjArchitecture::X86,
            "scan".into(),
            symbols,
            vec![code, vtable, data],
        )
    }

    #[test]
    fn test_abs32_scan_excludes_rtti_names() {
        let mut data = 0x00500000u32.to_le_bytes().to_vec();
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(b".?AVFixed@@\0");
        data.resize(20, 0);
        data.extend_from_slice(&0x00404064u32.to_le_bytes());
        // A code pointer cannot be a TypeDescriptor's type_info vtable.
        data.extend_from_slice(&0x00404064u32.to_le_bytes());
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(b".?AVFixed@@\0");
        // A truncated name must not hide any trailing candidate.
        data.resize(44, 0);
        data.extend_from_slice(&0x00500000u32.to_le_bytes());
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(b".?AVFixed@@");
        let mut obj = pointer_scan_obj(data, vec![]);
        apply_base_relocations(&mut obj, 0x00400000).unwrap();
        let relocs = &obj.sections[2].relocations;
        assert!(relocs.at(0x00600000).is_some(), "keep the descriptor's actual pointer");
        assert!(relocs.at(0x00600010).is_none(), "d@@\\0 is part of the RTTI name");
        assert!(relocs.at(0x00600014).is_some(), "keep a pointer immediately after the name");
        assert!(relocs.at(0x00600028).is_some(), "do not treat a code pointer as an RTTI header");
        assert!(relocs.at(0x0060002C).is_some(), "a truncated descriptor still has a pointer");
    }

    #[test]
    fn test_abs32_scan_excludes_known_strings() {
        let kinds = [
            crate::obj::ObjDataKind::String,
            crate::obj::ObjDataKind::String16,
            crate::obj::ObjDataKind::ShiftJIS,
            crate::obj::ObjDataKind::StringTable,
            crate::obj::ObjDataKind::String16Table,
            crate::obj::ObjDataKind::ShiftJISTable,
        ];
        for kind in kinds {
            let mut string =
                symbol("text", 0x00600000, Some(2), 4, ObjSymbolKind::Object, Default::default());
            string.data_kind = kind;
            let mut data = if matches!(
                kind,
                crate::obj::ObjDataKind::String16 | crate::obj::ObjDataKind::String16Table
            ) {
                b"l\0@\0".to_vec()
            } else {
                b"d@@\0".to_vec()
            };
            data.extend_from_slice(&0x00404064u32.to_le_bytes());
            let mut obj = pointer_scan_obj(data, vec![string]);
            apply_base_relocations(&mut obj, 0x00400000).unwrap();
            assert!(obj.sections[2].relocations.at(0x00600000).is_none(), "{kind:?}");
            assert!(obj.sections[2].relocations.at(0x00600004).is_some(), "{kind:?}");
        }
    }

    #[test]
    fn test_abs32_scan_excludes_words_overlapping_strings() {
        let mut outer =
            symbol("outer", 0x00600001, Some(2), 7, ObjSymbolKind::Object, Default::default());
        outer.data_kind = crate::obj::ObjDataKind::String;
        let mut inner =
            symbol("inner", 0x00600002, Some(2), 1, ObjSymbolKind::Object, Default::default());
        inner.data_kind = crate::obj::ObjDataKind::String;
        let mut data = b"d@@\0d@@\0".to_vec();
        data.extend_from_slice(&0x00404064u32.to_le_bytes());
        let mut obj = pointer_scan_obj(data, vec![outer, inner]);
        apply_base_relocations(&mut obj, 0x00400000).unwrap();
        assert!(obj.sections[2].relocations.at(0x00600000).is_none());
        assert!(obj.sections[2].relocations.at(0x00600004).is_none());
        assert!(obj.sections[2].relocations.at(0x00600008).is_some());
    }

    #[test]
    fn test_abs32_string_exclusions_preserve_explicit_and_base_relocations() {
        let mut string =
            symbol("text", 0x00600000, Some(2), 4, ObjSymbolKind::Object, Default::default());
        string.data_kind = crate::obj::ObjDataKind::String;
        let mut obj = pointer_scan_obj(b"d@@\0".to_vec(), vec![string]);
        let target_symbol = obj.symbols.by_name("ascii_target").unwrap().unwrap().0;
        obj.sections[2]
            .relocations
            .insert(
                0x00600000,
                ObjReloc { kind: ObjRelocKind::X86Abs32, target_symbol, addend: 0, module: None },
            )
            .unwrap();
        apply_base_relocations(&mut obj, 0x00400000).unwrap();
        assert_eq!(
            obj.sections[2].relocations.at(0x00600000).unwrap().target_symbol,
            target_symbol
        );

        obj.sections[2].relocations.remove(0x00600000);
        obj.pe_reloc_data.extend_from_slice(&0x00200000u32.to_le_bytes());
        obj.pe_reloc_data.extend_from_slice(&12u32.to_le_bytes());
        obj.pe_reloc_data.extend_from_slice(&0x3000u16.to_le_bytes());
        obj.pe_reloc_data.extend_from_slice(&0u16.to_le_bytes());
        apply_base_relocations(&mut obj, 0x00400000).unwrap();
        assert_eq!(
            obj.sections[2].relocations.at(0x00600000).unwrap().target_symbol,
            target_symbol
        );
    }

    #[test]
    fn test_abs32_scan_keeps_misclassified_crt_pointers() {
        for physical_section in [false, true] {
            let mut pointer = symbol(
                "initializer",
                0x00600000,
                Some(2),
                4,
                ObjSymbolKind::Object,
                Default::default(),
            );
            pointer.data_kind = ObjDataKind::String;
            let mut obj = pointer_scan_obj(b"d@@\0".to_vec(), vec![pointer]);
            if physical_section {
                obj.sections[2].name = ".CRT$XCU".into();
            } else {
                obj.sections[2].sub_regions.push(crate::obj::ObjSubRegion {
                    start: 0x00600000,
                    end: 0x00600004,
                    name: ".CRT$XCU".into(),
                    kind: None,
                });
            }
            apply_base_relocations(&mut obj, 0x00400000).unwrap();
            assert!(obj.sections[2].relocations.at(0x00600000).is_some());
            crate::analysis::objects::detect_strings(&mut obj).unwrap();
            assert_eq!(
                obj.symbols.by_name("initializer").unwrap().unwrap().1.data_kind,
                ObjDataKind::Unknown
            );
            obj.sections[2].relocations.remove(0x00600000);
            apply_base_relocations(&mut obj, 0x00400000).unwrap();
            assert!(
                obj.sections[2].relocations.at(0x00600000).is_some(),
                "classification stays stable on the next split"
            );
        }
    }

    #[test]
    fn test_abs32_scan_keeps_misclassified_msvc_pointer_symbols() {
        for name in ["?callback@@3P6AXXZA", "??_7Example@@6B@"] {
            let mut pointer =
                symbol(name, 0x00600000, Some(2), 4, ObjSymbolKind::Object, Default::default());
            pointer.data_kind = ObjDataKind::String;
            let mut obj = pointer_scan_obj(b"d@@\0".to_vec(), vec![pointer]);
            apply_base_relocations(&mut obj, 0x00400000).unwrap();
            assert!(obj.sections[2].relocations.at(0x00600000).is_some(), "{name}");
            crate::analysis::objects::detect_strings(&mut obj).unwrap();
            assert_eq!(
                obj.symbols.by_name(name).unwrap().unwrap().1.data_kind,
                ObjDataKind::Unknown
            );
        }
    }

    #[test]
    fn test_string_detection_keeps_relocated_data_and_literal_names_distinct() {
        let pointer =
            symbol("callback", 0x00600000, Some(2), 4, ObjSymbolKind::Object, Default::default());
        let literal = symbol(
            "??_C@_03EXAMPLE@d?$AA@",
            0x00600004,
            Some(2),
            4,
            ObjSymbolKind::Object,
            Default::default(),
        );
        let mut literal = literal;
        literal.data_kind = ObjDataKind::String;
        let mut obj = pointer_scan_obj(b"d@@\0d@@\0".to_vec(), vec![pointer, literal]);
        apply_base_relocations(&mut obj, 0x00400000).unwrap();
        assert!(obj.sections[2].relocations.at(0x00600000).is_some());
        assert!(obj.sections[2].relocations.at(0x00600004).is_none());
        crate::analysis::objects::detect_strings(&mut obj).unwrap();
        assert_eq!(
            obj.symbols.by_name("callback").unwrap().unwrap().1.data_kind,
            ObjDataKind::Unknown
        );
        assert_eq!(
            obj.symbols.by_name("??_C@_03EXAMPLE@d?$AA@").unwrap().unwrap().1.data_kind,
            ObjDataKind::String
        );
    }

    #[test]
    fn test_function_sections_are_comdat() {
        // Every function section is a COMDAT, the way cl.exe emits them, so an
        // object never mixes COMDAT and plain sections. `nocomdat` opts out.
        // Read IMAGE_SCN_LNK_COMDAT straight out of the section headers: the
        // object crate is in the dependency graph twice here, so its comdat
        // trait is awkward to name, and the raw flag is what lld reads anyway.
        const LNK_COMDAT: u32 = 0x0000_1000;
        fn comdat_flags(out: &[u8]) -> Vec<(String, bool)> {
            let count = u16::from_le_bytes([out[2], out[3]]) as usize;
            (0..count)
                .map(|i| {
                    let o = 20 + i * 40;
                    let name =
                        String::from_utf8_lossy(&out[o..o + 8]).trim_end_matches('\0').to_string();
                    let chars = u32::from_le_bytes(out[o + 36..o + 40].try_into().unwrap());
                    (name, chars & LNK_COMDAT != 0)
                })
                .collect()
        }

        let mut obj = test_obj();
        let out = write_coff(&obj, true, true, true).unwrap();
        let secs = comdat_flags(&out);
        assert_eq!(
            secs,
            vec![
                (".text".to_string(), true),
                (".text".to_string(), true),
                (".data".to_string(), false),
            ],
            "function sections are COMDATs, data stays plain"
        );

        // nocomdat leaves that one function's section out of a COMDAT.
        let idx = obj.symbols.iter().find(|(_, s)| s.name == "fnB").unwrap().0;
        obj.symbols.flags(idx).0 |= ObjSymbolFlags::NoComdat;
        let out = write_coff(&obj, true, true, true).unwrap();
        assert_eq!(
            comdat_flags(&out).iter().filter(|(_, c)| *c).count(),
            1,
            "nocomdat keeps fnB out"
        );
    }

    #[test]
    fn test_function_sections() {
        let obj = test_obj();
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();

        // fnA chunk [0,10) with padding attached, fnB chunk [10,16), .data
        let sections: Vec<_> = file.sections().collect();
        assert_eq!(sections.len(), 3);
        assert_eq!(sections[0].name().unwrap(), ".text");
        assert_eq!(sections[1].name().unwrap(), ".text");
        assert_eq!(sections[2].name().unwrap(), ".data");
        assert_eq!(sections[0].size(), 10);
        assert_eq!(sections[1].size(), 6);

        let d0 = sections[0].data().unwrap();
        assert_eq!(&d0[8..10], &[0xCC, 0xCC], "padding attached to preceding function");
        assert_eq!(&d0[6..8], &[7, 8], "non-reloc bytes preserved");
        let d1 = sections[1].data().unwrap();
        assert_eq!(d1[0], 11, "fnB data starts at section offset 10");
        assert_eq!(&d1[1..5], &[0, 0, 0, 0], "Abs32 reloc site zeroed chunk-relative");

        // Relocations rebased into their chunks
        let relocs0: Vec<_> = sections[0].relocations().collect();
        assert_eq!(relocs0.len(), 1);
        assert_eq!(relocs0[0].0, 2);
        let relocs1: Vec<_> = sections[1].relocations().collect();
        assert_eq!(relocs1.len(), 1);
        assert_eq!(relocs1[0].0, 1);

        // Symbols land in their chunks with chunk-relative values
        let find = |name: &str| file.symbols().find(|s| s.name() == Ok(name)).unwrap();
        let fna = find("fnA");
        assert_eq!(fna.section_index(), Some(sections[0].index()));
        assert_eq!(fna.address(), 0);
        let fnb = find("fnB");
        assert_eq!(fnb.section_index(), Some(sections[1].index()));
        assert_eq!(fnb.address(), 0);
        let lbl = find("lbl_12");
        assert_eq!(lbl.section_index(), Some(sections[1].index()));
        assert_eq!(lbl.address(), 2);
    }

    #[test]
    fn test_no_function_sections() {
        let obj = test_obj();
        let out = write_coff(&obj, true, false, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let sections: Vec<_> = file.sections().collect();
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].name().unwrap(), ".text");
        assert_eq!(sections[0].size(), 16);
        let relocs: Vec<_> = sections[0].relocations().collect();
        assert_eq!(relocs.len(), 2);
        assert_eq!(relocs[0].0, 2);
        assert_eq!(relocs[1].0, 11);
        let fnb = file.symbols().find(|s| s.name() == Ok("fnB")).unwrap();
        assert_eq!(fnb.address(), 10);
    }

    #[test]
    fn test_scope_local_static() {
        let obj = test_obj();
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let find = |name: &str| file.symbols().find(|s| s.name() == Ok(name)).unwrap();
        // scope:local honored despite export_all
        assert!(find("dat").is_local(), "Local flag must emit IMAGE_SYM_CLASS_STATIC");
        // globalized/global symbols stay external
        assert!(find("fnA").is_global());
        assert!(find("fnB").is_global());
    }

    #[test]
    fn test_multi_range_unit_chunks_per_section() {
        // Two same-named code sections (non-contiguous unit): chunked
        // independently, no index collisions.
        let text_a = section(".text", ObjSectionKind::Code, 0, vec![0x90; 8], vec![]);
        let text_b = section(".text", ObjSectionKind::Code, 1, vec![0x90; 8], vec![]);
        let symbols = vec![
            symbol(
                "fn1",
                0,
                Some(0),
                8,
                ObjSymbolKind::Function,
                ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ),
            symbol(
                "fn2",
                0,
                Some(1),
                4,
                ObjSymbolKind::Function,
                ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ),
            symbol(
                "fn3",
                4,
                Some(1),
                4,
                ObjSymbolKind::Function,
                ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ),
        ];
        let obj = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![text_a, text_b],
        );
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let sections: Vec<_> = file.sections().collect();
        // section A: 1 chunk; section B: 2 chunks
        assert_eq!(sections.len(), 3);
        assert!(sections.iter().all(|s| s.name() == Ok(".text")));
        assert_eq!(sections[0].size(), 8);
        assert_eq!(sections[1].size(), 4);
        assert_eq!(sections[2].size(), 4);
        let find = |name: &str| file.symbols().find(|s| s.name() == Ok(name)).unwrap();
        assert_eq!(find("fn1").section_index(), Some(sections[0].index()));
        assert_eq!(find("fn2").section_index(), Some(sections[1].index()));
        let fn3 = find("fn3");
        assert_eq!(fn3.section_index(), Some(sections[2].index()));
        assert_eq!(fn3.address(), 0);
    }

    #[test]
    fn test_comdat_data_symbols_get_own_sections() {
        // .rdata: a@0 (4 bytes), k1@4 (4, comdat), 4 unnamed bytes @8, k2@12 (8,
        // comdat), b@20 (4). Each comdat constant must lead a section of its
        // own so a duplicate in another object folds into it, and every other
        // chunk of the section becomes a NODUPLICATES COMDAT (led by its first
        // symbol, or a synthetic local one) so lld keeps the chunks in order.
        let rdata =
            section(".rdata", ObjSectionKind::ReadOnlyData, 0, (1..=24u8).collect(), vec![]);
        let comdat = ObjSymbolFlagSet(ObjSymbolFlags::Global | ObjSymbolFlags::Comdat);
        let global = ObjSymbolFlagSet(ObjSymbolFlags::Global.into());
        let symbols = vec![
            symbol("a", 0, Some(0), 4, ObjSymbolKind::Object, global),
            symbol("k1", 4, Some(0), 4, ObjSymbolKind::Object, comdat),
            symbol("k2", 12, Some(0), 8, ObjSymbolKind::Object, comdat),
            symbol("b", 20, Some(0), 4, ObjSymbolKind::Object, global),
        ];
        let obj = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![rdata],
        );
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();

        let sections: Vec<_> = file.sections().collect();
        assert!(sections.iter().all(|s| s.name() == Ok(".rdata")));
        assert_eq!(sections.iter().map(|s| s.size()).collect::<Vec<_>>(), vec![4, 4, 4, 8, 4]);
        assert_eq!(sections[1].data().unwrap(), &[5, 6, 7, 8], "k1 bytes");
        assert_eq!(sections[3].data().unwrap(), &[13, 14, 15, 16, 17, 18, 19, 20], "k2 bytes");

        // One COMDAT per chunk, led by the symbol that starts the chunk.
        let mut by_section: Vec<Option<(String, ComdatKind, bool, object::SymbolIndex)>> =
            vec![None; sections.len()];
        for c in file.comdats() {
            let secs: Vec<_> = c.sections().collect();
            assert_eq!(secs.len(), 1);
            let leader = file.symbol_by_index(c.symbol()).unwrap();
            let pos = sections.iter().position(|s| s.index() == secs[0]).unwrap();
            by_section[pos] =
                Some((leader.name().unwrap().to_string(), c.kind(), leader.is_local(), c.symbol()));
        }
        let leaders: Vec<_> =
            by_section.into_iter().map(|c| c.expect("chunk is a COMDAT")).collect();
        assert_eq!((leaders[0].0.as_str(), leaders[0].1), ("a", ComdatKind::NoDuplicates));
        assert_eq!((leaders[1].0.as_str(), leaders[1].1), ("k1", ComdatKind::Any));
        assert!(leaders[2].0.starts_with("comdat_"), "unnamed chunk gets a synthetic leader");
        assert!(leaders[2].2, "synthetic leader is local");
        assert_eq!(leaders[2].1, ComdatKind::NoDuplicates);
        assert_eq!((leaders[3].0.as_str(), leaders[3].1), ("k2", ComdatKind::Any));
        assert_eq!((leaders[4].0.as_str(), leaders[4].1), ("b", ComdatKind::NoDuplicates));
        // Leaders sit in the symbol table in chunk order, which is the order
        // lld lays the COMDAT chunks out in.
        let order: Vec<_> = leaders.iter().map(|l| l.3.0).collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "leader order {:?}", order);

        // Without function COMDATs (a /OPT:REF link) only the comdat symbols'
        // own chunks are COMDATs; the rest stay plain so nothing dead-strips them.
        let out = write_coff(&obj, true, true, false).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let sections: Vec<_> = file.sections().collect();
        assert_eq!(sections.iter().map(|s| s.size()).collect::<Vec<_>>(), vec![4, 4, 4, 8, 4]);
        let mut comdat_sections: Vec<usize> = file
            .comdats()
            .map(|c| {
                let secs: Vec<_> = c.sections().collect();
                assert_eq!(c.kind(), ComdatKind::Any);
                sections.iter().position(|s| s.index() == secs[0]).unwrap()
            })
            .collect();
        comdat_sections.sort();
        assert_eq!(comdat_sections, vec![1, 3], "only k1 and k2 are COMDATs");
    }

    /// `(leader name, selection, leader value)` of the COMDAT of each section.
    fn comdat_leaders(
        file: &object::File,
        sections: &[object::Section],
    ) -> Vec<Option<(String, ComdatKind, u64)>> {
        let mut leaders = vec![None; sections.len()];
        for c in file.comdats() {
            let secs: Vec<_> = c.sections().collect();
            assert_eq!(secs.len(), 1);
            let leader = file.symbol_by_index(c.symbol()).unwrap();
            let pos = sections.iter().position(|s| s.index() == secs[0]).unwrap();
            leaders[pos] = Some((leader.name().unwrap().to_string(), c.kind(), leader.address()));
        }
        leaders
    }

    #[test]
    fn test_comdat_vftable_starts_at_locator() {
        // .rdata: A's locator pointer @0, ??_7A@@6B@ @4 (16 bytes as symbols.txt
        // gives it, running over B's locator), B's locator @16 with a label on it,
        // ??_7B@@6B@ @20 (4). cl.exe /GR emits each vftable as a LARGEST COMDAT
        // that starts at its locator, with the vftable at +4.
        let r4 = |target_symbol| ObjReloc {
            kind: ObjRelocKind::X86Abs32,
            target_symbol,
            addend: 0,
            module: None,
        };
        let rdata = section(
            ".rdata",
            ObjSectionKind::ReadOnlyData,
            0,
            vec![0; 24],
            vec![(0, r4(3)), (16, r4(4))],
        );
        let mut rdata = rdata;
        rdata.align = 4;
        let rtti = section(".rdata$r", ObjSectionKind::ReadOnlyData, 1, vec![0; 16], vec![]);
        let comdat = ObjSymbolFlagSet(ObjSymbolFlags::Global | ObjSymbolFlags::Comdat);
        let global = ObjSymbolFlagSet(ObjSymbolFlags::Global.into());
        let symbols = vec![
            symbol("??_7A@@6B@", 4, Some(0), 16, ObjSymbolKind::Object, comdat),
            symbol("lbl_10", 16, Some(0), 0, ObjSymbolKind::Unknown, Default::default()),
            symbol("??_7B@@6B@", 20, Some(0), 4, ObjSymbolKind::Object, comdat),
            symbol("??_R4A@@6B@", 0, Some(1), 8, ObjSymbolKind::Object, global),
            symbol("??_R4B@@6B@", 8, Some(1), 8, ObjSymbolKind::Object, global),
        ];
        let obj = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![rdata, rtti],
        );
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let sections: Vec<_> = file.sections().filter(|s| s.name() == Ok(".rdata")).collect();
        assert_eq!(sections.iter().map(|s| s.size()).collect::<Vec<_>>(), vec![16, 8]);
        assert!(sections.iter().all(|s| s.align() == 4));
        let leaders = comdat_leaders(&file, &sections);
        assert_eq!(leaders[0], Some(("??_7A@@6B@".to_string(), ComdatKind::Largest, 4)));
        assert_eq!(leaders[1], Some(("??_7B@@6B@".to_string(), ComdatKind::Largest, 4)));
        for s in &sections {
            let relocs: Vec<_> = s.relocations().map(|(o, _)| o).collect();
            assert_eq!(relocs, vec![0], "the locator pointer leads its vftable's section");
        }
        let lbl = file.symbols().find(|s| s.name() == Ok("lbl_10")).unwrap();
        assert_eq!(lbl.section_index(), Some(sections[1].index()));
        assert_eq!(lbl.address(), 0);
    }

    #[test]
    fn test_comdat_bss_symbols_get_own_sections() {
        // .bss: x@0 (4), g@4 (1, comdat), 3 unnamed bytes @5, s@8 (8, comdat).
        // Each comdat static leads a COMDAT of its own, aligned as cl.exe aligns
        // it (4, or 8 for 8 bytes or more at an 8-aligned address).
        let mut bss = section(".bss", ObjSectionKind::Bss, 0, vec![], vec![]);
        bss.size = 16;
        bss.align = 4;
        let comdat = ObjSymbolFlagSet(ObjSymbolFlags::Global | ObjSymbolFlags::Comdat);
        let global = ObjSymbolFlagSet(ObjSymbolFlags::Global.into());
        let symbols = vec![
            symbol("x", 0, Some(0), 4, ObjSymbolKind::Object, global),
            symbol("g", 4, Some(0), 1, ObjSymbolKind::Object, comdat),
            symbol("s", 8, Some(0), 8, ObjSymbolKind::Object, comdat),
        ];
        let obj = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![bss],
        );
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let sections: Vec<_> = file.sections().collect();
        assert!(sections.iter().all(|s| s.name() == Ok(".bss")));
        assert_eq!(sections.iter().map(|s| s.size()).collect::<Vec<_>>(), vec![4, 1, 3, 8]);
        assert_eq!(sections.iter().map(|s| s.align()).collect::<Vec<_>>(), vec![4, 4, 1, 8]);
        let leaders: Vec<_> = comdat_leaders(&file, &sections)
            .into_iter()
            .map(|l| {
                let (name, kind, _) = l.expect("chunk is a COMDAT");
                (if name.starts_with("comdat_") { "comdat_".to_string() } else { name }, kind)
            })
            .collect();
        assert_eq!(leaders, vec![
            ("x".to_string(), ComdatKind::NoDuplicates),
            ("g".to_string(), ComdatKind::Any),
            ("comdat_".to_string(), ComdatKind::NoDuplicates),
            ("s".to_string(), ComdatKind::Any),
        ]);
    }

    #[test]
    fn test_comdat_data_alignment() {
        // A split at 0x1008: a 4-byte comdat string at its start gets cl.exe's 4,
        // not the split's 8; RTTI of 8 bytes or more gets 8 where the address
        // has it.
        let mut data = section(".data", ObjSectionKind::Data, 0, vec![0; 0x2c], vec![]);
        data.align = 8;
        data.virtual_address = Some(0x1008);
        let comdat = ObjSymbolFlagSet(ObjSymbolFlags::Global | ObjSymbolFlags::Comdat);
        let symbols = vec![
            symbol("??_C@_03ABC@abc?$AA@", 0, Some(0), 4, ObjSymbolKind::Object, comdat),
            symbol("??_R0?AVA@@@8", 4, Some(0), 0x14, ObjSymbolKind::Object, comdat),
            symbol("??_R0?AVB@@@8", 0x18, Some(0), 0x10, ObjSymbolKind::Object, comdat),
            symbol("??_R0?AVC@@@8", 0x28, Some(0), 0x4, ObjSymbolKind::Object, comdat),
        ];
        let obj = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![data],
        );
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let aligns: Vec<_> = file.sections().map(|s| (s.size(), s.align())).collect();
        assert_eq!(aligns, vec![(4, 4), (0x14, 4), (0x10, 8), (4, 4)]);
    }

    #[test]
    fn test_comdat_padding_measured_at_image_address() {
        // A split at 0x1004: a 3-byte string, 5 zero bytes, then RTTI at +8
        // (0x100C). +8 is 8-aligned within the split but 0x100C is not, so the
        // RTTI is aligned to 4 and the padding stays: dropping it would let the
        // linker place the RTTI at 0x1008.
        let mut data = section(".data", ObjSectionKind::Data, 0, vec![0; 0x10], vec![]);
        data.align = 4;
        data.virtual_address = Some(0x1004);
        let comdat = ObjSymbolFlagSet(ObjSymbolFlags::Global | ObjSymbolFlags::Comdat);
        let symbols = vec![
            symbol("??_C@_02ABC@ab?$AA@", 0, Some(0), 3, ObjSymbolKind::Object, comdat),
            symbol("??_R0?AVA@@@8", 8, Some(0), 8, ObjSymbolKind::Object, comdat),
        ];
        let obj = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "test".to_string(),
            symbols,
            vec![data],
        );
        let out = write_coff(&obj, true, true, true).unwrap();
        let file = object::File::parse(&*out).unwrap();
        let aligns: Vec<_> = file.sections().map(|s| (s.size(), s.align())).collect();
        assert_eq!(aligns, vec![(3, 4), (5, 1), (8, 4)]);
    }

    #[test]
    fn test_extract_comment_directives() {
        // Runs inside the region: "abc" \0 "def"; a trailing NUL yields no empty
        // run. Bytes outside the declared region must be ignored.
        let mut data = Vec::new();
        let region_off = data.len() as u32;
        data.extend_from_slice(b"abc\0def\0");
        data.extend_from_slice(b"JUNK_OUTSIDE"); // outside the declared size
        let region_size = 8u32; // covers "abc\0def\0" only

        let (mut obj, _) =
            process_coff(&write_coff(&test_obj(), true, false, true).unwrap(), "test").unwrap();
        obj.pe_comment_directives.clear();
        let unit = Some("amaths".to_string());
        extract_comment_directives(
            &data,
            &[(region_off, region_size, unit.clone())],
            &mut obj,
            "t",
        )
        .unwrap();
        assert_eq!(
            obj.pe_comment_directives,
            vec![(unit.clone(), b"abc".to_vec()), (unit, b"def".to_vec()),]
        );
    }

    #[test]
    fn test_write_coff_comments() {
        assert!(write_coff_comments(&[]).unwrap().is_none());

        let out =
            write_coff_comments(&[b"Intel(R) foo".as_slice(), b"bar".as_slice()]).unwrap().unwrap();
        let file = object::File::parse(&*out).unwrap();
        let sections: Vec<_> = file.sections().collect();
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].name().unwrap(), ".drectve");
        assert_eq!(sections[0].kind(), object::SectionKind::Linker);
        assert_eq!(sections[0].data().unwrap(), br#"-?comment:"Intel(R) foo" -?comment:"bar""#);
    }
}
