use base64::{Engine as _, engine::general_purpose::STANDARD};
use rayon::prelude::*;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    fs::DirBuilder,
    io::Write,
    time::Instant,
};

use anyhow::{Context, Result, bail};
use argp::FromArgs;
use itertools::Itertools;
use tracing::{debug, info};
use typed_path::{Utf8NativePath, Utf8NativePathBuf};
use xxhash_rust::xxh3::xxh3_64;

use crate::util::path::{NativePathExt, UnixPathExt};
use crate::{
    analysis::{
        objects::{detect_objects, detect_strings},
        pe::detect_pe_symbols,
        rtti::detect_rtti,
        signatures::{apply_signatures_post_x86, apply_signatures_x86},
        x86::{analyze_x86_functions, compute_x86_function_sizes},
    },
    cmd::{
        dol::{
            LibObjectConfig, ModuleConfig, ObjectBase, OutputConfig, OutputLink, OutputModule,
            OutputUnit, ProjectConfig, find_object_base,
        },
        shasum::file_sha1_string,
    },
    obj::{
        ObjDataKind, ObjInfo, ObjKind, ObjRelocKind, ObjSymbol, ObjSymbolFlagSet, ObjSymbolFlags,
        ObjSymbolKind, ObjSymbolScope, SectionIndex, SymbolIndex, best_match_for_reloc,
    },
    util::{
        coff::{
            apply_base_relocations, create_function_splits, extract_comment_directives,
            process_coff, write_coff,
        },
        config::{
            apply_splits_file, apply_symbols_file, create_auto_symbol_name, is_auto_symbol,
            read_comment_regions, write_splits_file, write_symbols_file,
        },
        dep::DepFile,
        file::{FileReadInfo, buf_writer, process_rsp, touch, verify_hash},
        lcf::obj_path_for_unit,
        rsp::{PeHeaderInfo, generate_args_rsp, generate_objs_rsp},
        signatures::{
            FunctionSignature, compare_signature, generate_all_signatures_x86,
            generate_signature_x86, signature_is_usable,
        },
        split::{split_obj, update_splits},
    },
    vfs::open_file,
};

#[derive(FromArgs, PartialEq, Debug)]
/// Commands for processing COFF/PE files.
#[argp(subcommand, name = "coff")]
pub struct Args {
    #[argp(subcommand)]
    command: SubCommand,
}

#[derive(FromArgs, PartialEq, Debug)]
#[argp(subcommand)]
enum SubCommand {
    Split(SplitArgs),
    Diff(DiffArgs),
    Apply(ApplyArgs),
    Sigs(SignaturesArgs),
    SigsLib(SigsLibArgs),
    Fold(FoldArgs),
}

#[derive(FromArgs, PartialEq, Eq, Debug)]
/// Fold a compiled object's COMDAT definitions onto the copies the shipped
/// image already holds elsewhere, the way the original link resolved them.
#[argp(subcommand, name = "fold")]
pub struct FoldArgs {
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// compiled COFF object (rewritten in place unless -o is given)
    object: Utf8NativePathBuf,
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// project configuration file
    config: Utf8NativePathBuf,
    #[argp(option, long = "unit")]
    /// splits.txt unit the object was compiled from, e.g. Black/GameThing.cpp
    unit: String,
    #[argp(option, short = 'o', from_str_fn(crate::util::path::native_path))]
    /// output object path
    output: Option<Utf8NativePathBuf>,
    #[argp(option, long = "module")]
    /// module (DLL) the unit belongs to, by its config `name`; the base image if omitted
    module: Option<String>,
    #[argp(option, long = "fold-static")]
    /// static function that /OPT:ICF folded across units onto the copy the symbols file
    /// names as a global function (repeatable)
    fold_static: Vec<String>,
    #[argp(option, long = "needs", from_str_fn(crate::util::path::native_path))]
    /// the unit's split object: the folded object lists the symbols it leaves undefined in
    /// that object's order, and those only that object lists after them
    needs: Option<Utf8NativePathBuf>,
}

#[derive(FromArgs, PartialEq, Eq, Debug)]
/// Generate x86 byte-pattern signatures from COFF/PE object files.
#[argp(subcommand, name = "sigs")]
pub struct SignaturesArgs {
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// input COFF/PE files (or @response files)
    files: Vec<Utf8NativePathBuf>,
    #[argp(option, short = 's')]
    /// symbol name
    symbol: String,
    #[argp(option, short = 'o', from_str_fn(crate::util::path::native_path))]
    /// output .yml file
    out_file: Utf8NativePathBuf,
}

#[derive(FromArgs, PartialEq, Eq, Debug)]
/// Generate x86 signatures for every defined function across all .obj members of one or
/// more static libraries (.lib), writing one .yml per symbol into an output directory.
/// Multiple .lib files (e.g. different compiler versions) are merged: symbols with
/// differing byte patterns produce multiple entries in the same .yml.
#[argp(subcommand, name = "sigs-lib")]
pub struct SigsLibArgs {
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// input static library (.lib) files
    lib_files: Vec<Utf8NativePathBuf>,
    #[argp(option, short = 'o', from_str_fn(crate::util::path::native_path))]
    /// output directory for .yml signature files
    out_dir: Utf8NativePathBuf,
}

#[derive(FromArgs, PartialEq, Eq, Debug)]
/// Applies updated symbols from a linked PE to the project configuration.
#[argp(subcommand, name = "apply")]
pub struct ApplyArgs {
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// input configuration file
    config: Utf8NativePathBuf,
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// linked PE (.exe) to read symbols from
    exe_file: Utf8NativePathBuf,
}

#[derive(FromArgs, PartialEq, Eq, Debug)]
/// Diffs symbols in a linked PE against the original.
#[argp(subcommand, name = "diff")]
pub struct DiffArgs {
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// input configuration file
    config: Utf8NativePathBuf,
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// linked PE (.exe) to compare against
    exe_file: Utf8NativePathBuf,
}

#[derive(FromArgs, PartialEq, Eq, Debug)]
/// Splits a COFF/PE binary into relocatable objects.
#[argp(subcommand, name = "split")]
pub struct SplitArgs {
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// input configuration file
    config: Utf8NativePathBuf,
    #[argp(positional, from_str_fn(crate::util::path::native_path))]
    /// output directory
    out_dir: Utf8NativePathBuf,
    #[argp(switch)]
    /// skip updating splits & symbol files (for build systems)
    no_update: bool,
    #[argp(option, short = 'j')]
    /// number of threads to use (default: number of logical CPUs)
    jobs: Option<usize>,
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        SubCommand::Split(c_args) => split(c_args),
        SubCommand::Diff(c_args) => diff(c_args),
        SubCommand::Apply(c_args) => apply(c_args),
        SubCommand::Sigs(c_args) => signatures(c_args),
        SubCommand::SigsLib(c_args) => sigs_lib(c_args),
        SubCommand::Fold(c_args) => fold(c_args),
    }
}

/// One `name = .section:0xADDR; // ...` line of a symbols file, as far as folding needs it.
struct FoldSymbol {
    address: u32,
    alias: bool,
    local: bool,
}

/// `coff fold`: the original link resolved every selectany COMDAT (inline
/// functions, `__real@` constants, RTTI descriptors, string literals) to one
/// copy somewhere in the image, and with identical-code folding also merged
/// distinct functions with the same bytes. The split objects carry those copies
/// at their shipped addresses, under every name the symbols file lists there
/// (`alias` marks the extra names). A recompiled unit defines its own copy of
/// each such symbol, and lld would place that copy at the unit's position, so
/// this pass turns every COMDAT definition whose name the symbols file puts
/// outside the unit into an undefined reference (dropping its section), and
/// every one whose name is an `alias` inside the unit into a second symbol on
/// the function it was folded onto.
///
/// A static function folded across units keeps its own name on the kept copy,
/// which the symbols file then gives as a global function so that the split
/// objects reference it. The name alone does not tell such a fold from a
/// static that merely shares the name of another unit's global function, so
/// only the statics named with `--fold-static` are treated this way: the unit
/// holding the kept copy makes its static external, and every other unit folds
/// its copy out onto it.
fn fold(args: FoldArgs) -> Result<()> {
    const IMAGE_SCN_LNK_COMDAT: u32 = 0x0000_1000;
    const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
    const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
    const IMAGE_SYM_CLASS_STATIC: u8 = 3;
    const IMAGE_SYM_CLASS_LABEL: u8 = 6;

    let mut config_file = open_file(&args.config, true)?;
    let config: ProjectConfig = serde_yaml::from_reader(config_file.as_mut())?;
    // A module's units resolve their COMDATs against that module's own image.
    let module_config = match &args.module {
        Some(name) => config
            .modules
            .iter()
            .find(|m| m.name.as_deref() == Some(name.as_str()))
            .with_context(|| format!("Module '{name}' not found in config"))?,
        None => &config.base,
    };
    let Some(symbols_path) = &module_config.symbols else {
        bail!("No symbols file specified in config");
    };
    let Some(splits_path) = &module_config.splits else {
        bail!("No splits file specified in config");
    };

    // Symbols file: name -> entries (a name can appear at several addresses,
    // e.g. per-TU statics), and (address) -> the non-alias name there.
    let mut by_name: HashMap<String, Vec<FoldSymbol>> = HashMap::new();
    let mut primary_at: HashMap<u32, String> = HashMap::new();
    for line in fs::read_to_string(symbols_path.to_native())?.lines() {
        let Some((name, rest)) = line.split_once(" = .") else { continue };
        let Some((sec_addr, attrs)) = rest.split_once(';') else { continue };
        let Some((_, addr)) = sec_addr.split_once(":0x") else { continue };
        let Ok(address) = u32::from_str_radix(addr.trim(), 16) else { continue };
        let alias = attrs.split_whitespace().any(|a| a == "alias");
        let local = attrs.split_whitespace().any(|a| matches!(a, "scope:local" | "noexport"));
        if !alias {
            primary_at.entry(address).or_insert_with(|| name.to_string());
        }
        by_name.entry(name.to_string()).or_default().push(FoldSymbol { address, alias, local });
    }

    // Splits file: the unit's address ranges, any section.
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut range_sections: Vec<(String, u32)> = Vec::new();
    let mut in_unit = false;
    for line in fs::read_to_string(splits_path.to_native())?.lines() {
        if !line.starts_with(['\t', ' ']) {
            in_unit = line.trim_end() == format!("{}:", args.unit);
            continue;
        }
        if !in_unit {
            continue;
        }
        let mut start = None;
        let mut end = None;
        for tok in line.split_whitespace() {
            if let Some(v) = tok.strip_prefix("start:0x") {
                start = u32::from_str_radix(v, 16).ok();
            } else if let Some(v) = tok.strip_prefix("end:0x") {
                end = u32::from_str_radix(v, 16).ok();
            }
        }
        if let (Some(s), Some(e)) = (start, end) {
            ranges.push((s, e));
            range_sections
                .push((line.split_whitespace().next().unwrap_or_default().to_string(), s));
        }
    }
    if ranges.is_empty() {
        bail!("Unit '{}' not found in {}", args.unit, splits_path);
    }
    let inside = |a: u32| ranges.iter().any(|&(s, e)| s <= a && a < e);

    // The object: header, section headers, symbol table, string table.
    let mut data =
        fs::read(&args.object).with_context(|| format!("Failed to read {}", args.object))?;
    let nsec = u16::from_le_bytes([data[2], data[3]]) as usize;
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let stroff = symoff + nsym * 18;
    let sym_name = |data: &[u8], o: usize| -> String {
        if data[o..o + 4] == [0, 0, 0, 0] {
            let so = u32::from_le_bytes(data[o + 4..o + 8].try_into().unwrap()) as usize;
            let s = &data[stroff + so..];
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        } else {
            let s = &data[o..o + 8];
            let end = s.iter().position(|&b| b == 0).unwrap_or(8);
            String::from_utf8_lossy(&s[..end]).into_owned()
        }
    };
    let section_chars = |data: &[u8], sec: usize| -> u32 {
        let h = 20 + (sec - 1) * 40;
        u32::from_le_bytes(data[h + 36..h + 40].try_into().unwrap())
    };
    // (record offset, name, value, section, class, type) for every symbol record, and
    // the parent of every associative COMDAT section (its section symbol's aux
    // record carries selection 5 and the parent's number).
    const IMAGE_COMDAT_SELECT_ASSOCIATIVE: u8 = 5;
    let mut records: Vec<(usize, String, u32, i16, u8, u16)> = Vec::new();
    let mut assoc_parent: HashMap<usize, usize> = HashMap::new();
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        let name = sym_name(&data, o);
        let value = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap());
        let section = i16::from_le_bytes([data[o + 12], data[o + 13]]);
        let symbol_type = u16::from_le_bytes([data[o + 14], data[o + 15]]);
        let class = data[o + 16];
        let naux = data[o + 17] as usize;
        if class == IMAGE_SYM_CLASS_STATIC
            && symbol_type == 0
            && section > 0
            && naux >= 1
            && value == 0
        {
            let aux = o + 18;
            if data[aux + 14] == IMAGE_COMDAT_SELECT_ASSOCIATIVE {
                let parent = u16::from_le_bytes([data[aux + 12], data[aux + 13]]) as usize;
                assoc_parent.insert(section as usize, parent);
            }
        }
        records.push((o, name, value, section, class, symbol_type));
        i += 1 + naux;
    }
    let mut removed: HashSet<usize> = HashSet::new();
    let defined: HashMap<String, (u32, i16)> = records
        .iter()
        .filter(|r| {
            r.3 > 0
                && (r.4 == IMAGE_SYM_CLASS_EXTERNAL
                    || (r.4 == IMAGE_SYM_CLASS_STATIC && r.5 & 0x30 == 0x20))
        })
        .map(|r| (r.1.clone(), (r.2, r.3)))
        .collect();
    // The COMDAT symbol of each section: the first external definition or local
    // function, excluding static section symbols and debug records. It need
    // not sit at offset 0: with /GR, a vtable's section starts with
    // the pointer to its RTTI complete object locator and `??_7X@@6B@` follows
    // at +4.
    let mut leader: HashMap<i16, usize> = HashMap::new();
    for (o, _, _, section, class, symbol_type) in &records {
        if *section > 0
            && (*class == IMAGE_SYM_CLASS_EXTERNAL
                || (*class == IMAGE_SYM_CLASS_STATIC && symbol_type & 0x30 == 0x20))
        {
            leader.entry(*section).or_insert(*o);
        }
    }

    let mut folded_out = 0usize;
    let mut folded_out_records: Vec<usize> = Vec::new();
    let mut aliased = 0usize;
    let mut globalized = 0usize;
    for (o, name, _, section, class, _) in &records {
        if *section <= 0 || leader.get(section) != Some(o) || name.is_empty() {
            continue;
        }
        let Some(entries) = by_name.get(name) else { continue };
        // A static the original link folded across units (`--fold-static`), whose
        // kept copy the symbols file names as a global function.
        let icf_static = *class == IMAGE_SYM_CLASS_STATIC
            && args.fold_static.iter().any(|n| n == name)
            && entries.iter().any(|e| !e.alias && !e.local);
        // Our own definition: some non-alias entry of this name lies in the unit.
        if entries.iter().any(|e| !e.alias && inside(e.address)) {
            if icf_static && entries.iter().any(|e| !e.alias && !e.local && inside(e.address)) {
                // The kept copy: the other units reference it by name.
                data[o + 16] = IMAGE_SYM_CLASS_EXTERNAL;
                debug!("make {} global in {}", name, args.object);
                globalized += 1;
            }
            continue;
        }
        // A private name in another unit is not a linkable definition of this
        // unit's static function. A static folds onto an in-unit alias, onto a
        // global alias in another unit (that unit defines the name on its copy),
        // or, with `--fold-static`, onto a global function of that name there.
        if *class == IMAGE_SYM_CLASS_STATIC
            && !icf_static
            && !entries.iter().any(|e| e.alias && (inside(e.address) || !e.local))
        {
            continue;
        }
        let sec = *section as usize;
        if sec > nsec {
            bail!("{}: {} refers to section {} of {}", args.object, name, sec, nsec);
        }
        if section_chars(&data, sec) & IMAGE_SCN_LNK_COMDAT == 0 {
            log::warn!(
                "{}: {} is defined outside unit {} in the symbols file but is not a COMDAT here; left alone",
                args.object,
                name,
                args.unit
            );
            continue;
        }
        if let Some(entry) = entries.iter().find(|e| e.alias && inside(e.address)) {
            // Folded onto another function of this very unit: point the name at it.
            let Some(primary) = primary_at.get(&entry.address) else {
                bail!(
                    "{}: alias {} at {:#010X} has no primary symbol",
                    symbols_path,
                    name,
                    entry.address
                );
            };
            let Some(&(pvalue, psection)) = defined.get(primary) else {
                bail!(
                    "{}: {} is an alias of {}, which {} does not define",
                    args.object,
                    name,
                    primary,
                    args.object
                );
            };
            data[o + 8..o + 12].copy_from_slice(&pvalue.to_le_bytes());
            data[o + 12..o + 14].copy_from_slice(&psection.to_le_bytes());
            if *class == IMAGE_SYM_CLASS_STATIC {
                // This is now a local label on another function, not a second
                // function definition. lld treats any STATIC auxiliary record
                // as a section definition while its COMDAT is pending; leaving
                // the old function aux on an early alias corrupts that selection.
                // LABEL preserves local linkage without reordering symbol indices.
                data[o + 16] = IMAGE_SYM_CLASS_LABEL;
            }
            debug!("alias {} -> {} (+{:#X})", name, primary, pvalue);
            aliased += 1;
        } else {
            // Folded onto a copy in another unit: leave only a reference.
            data[o + 8..o + 12].copy_from_slice(&0u32.to_le_bytes());
            data[o + 12..o + 14].copy_from_slice(&0i16.to_le_bytes());
            if *class == IMAGE_SYM_CLASS_STATIC {
                // A static folded onto another unit's copy resolves by name.
                data[o + 16] = IMAGE_SYM_CLASS_EXTERNAL;
            }
            debug!("fold {} out of {}", name, args.object);
            folded_out_records.push(*o);
            folded_out += 1;
        }
        removed.insert(sec);
    }
    // Drop the folded sections along with their associative children (.debug$S,
    // .debug$F): lld rejects an associative COMDAT whose parent is gone.
    loop {
        let more: Vec<usize> = assoc_parent
            .iter()
            .filter(|(child, parent)| removed.contains(parent) && !removed.contains(child))
            .map(|(child, _)| *child)
            .collect();
        if more.is_empty() {
            break;
        }
        removed.extend(more);
    }
    // A removed section must not stay a COMDAT: lld parks COMDAT sections until
    // their leader prevails, and a leader that is now undefined never does, so
    // associative children would report an invalid parent. As a plain removed
    // section it is skipped outright, children included.
    for &sec in &removed {
        let h = 20 + (sec - 1) * 40;
        let chars = (section_chars(&data, sec) | IMAGE_SCN_LNK_REMOVE) & !IMAGE_SCN_LNK_COMDAT;
        data[h + 36..h + 40].copy_from_slice(&chars.to_le_bytes());
    }

    // An alias folded onto a function of this unit can still be missing from the
    // object: its body is inline here and nothing in the unit referenced it, but
    // another unit (a vtable, say) does. Define the name on the primary so that
    // reference resolves to the folded copy. An undefined record of that name is
    // turned into the definition; otherwise a new record is appended.
    let mut synthesized = 0usize;
    let mut new_records: Vec<u8> = Vec::new();
    let mut new_strings: Vec<u8> = Vec::new();
    let old_strsize = u32::from_le_bytes(data[stroff..stroff + 4].try_into().unwrap()) as usize;
    let mut names: Vec<&String> = by_name.keys().collect();
    names.sort();
    for name in names {
        if defined.contains_key(name.as_str()) {
            continue;
        }
        let Some(entry) = by_name[name].iter().find(|e| e.alias && !e.local && inside(e.address))
        else {
            continue;
        };
        let Some(primary) = primary_at.get(&entry.address) else { continue };
        let Some(&(pvalue, psection)) = defined.get(primary) else { continue };
        let ptype = records
            .iter()
            .find(|r| &r.1 == primary && r.3 == psection && r.2 == pvalue)
            .map(|r| r.5)
            .unwrap_or(0x20);
        if let Some(r) = records
            .iter()
            .find(|r| &r.1 == name && r.3 == 0 && r.4 == IMAGE_SYM_CLASS_EXTERNAL && r.2 == 0)
        {
            let o = r.0;
            data[o + 8..o + 12].copy_from_slice(&pvalue.to_le_bytes());
            data[o + 12..o + 14].copy_from_slice(&psection.to_le_bytes());
            data[o + 14..o + 16].copy_from_slice(&ptype.to_le_bytes());
        } else {
            let mut rec = [0u8; 18];
            if name.len() <= 8 {
                rec[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                let so = (old_strsize + new_strings.len()) as u32;
                rec[4..8].copy_from_slice(&so.to_le_bytes());
                new_strings.extend_from_slice(name.as_bytes());
                new_strings.push(0);
            }
            rec[8..12].copy_from_slice(&pvalue.to_le_bytes());
            rec[12..14].copy_from_slice(&psection.to_le_bytes());
            rec[14..16].copy_from_slice(&ptype.to_le_bytes());
            rec[16] = IMAGE_SYM_CLASS_EXTERNAL;
            new_records.extend_from_slice(&rec);
        }
        debug!("define alias {} -> {} (+{:#X})", name, primary, pvalue);
        synthesized += 1;
    }
    if !new_records.is_empty() {
        let strtab_end = stroff + old_strsize;
        let mut strtab = data[stroff..strtab_end].to_vec();
        strtab.extend_from_slice(&new_strings);
        let new_strsize = strtab.len() as u32;
        strtab[0..4].copy_from_slice(&new_strsize.to_le_bytes());
        let tail = data[strtab_end..].to_vec();
        data.truncate(stroff);
        data.extend_from_slice(&new_records);
        data.extend_from_slice(&strtab);
        data.extend_from_slice(&tail);
        let new_nsym = (nsym + new_records.len() / 18) as u32;
        data[12..16].copy_from_slice(&new_nsym.to_le_bytes());
    }

    // Without `generate_exports` the image's export directory is carried verbatim by the split
    // objects, so a recompiled unit must not ask the linker to build a second one from its
    // `__declspec(dllexport)` directives. Blank them out in place (the section
    // keeps its size; the remaining directives still apply).
    let mut exports_removed = 0;
    for sec in 1..=nsec {
        let h = 20 + (sec - 1) * 40;
        if &data[h..h + 8] != b".drectve" || module_config.generate_exports {
            continue;
        }
        let size = u32::from_le_bytes(data[h + 16..h + 20].try_into().unwrap()) as usize;
        let raw = u32::from_le_bytes(data[h + 20..h + 24].try_into().unwrap()) as usize;
        let Some(directives) = data.get_mut(raw..raw + size) else { continue };
        let mut start = 0;
        while start < directives.len() {
            if directives[start].is_ascii_whitespace() {
                start += 1;
                continue;
            }
            let end = directives[start..]
                .iter()
                .position(|b| b.is_ascii_whitespace())
                .map_or(directives.len(), |p| start + p);
            let token = &directives[start..end];
            if token.len() > 8 && token[1..8].eq_ignore_ascii_case(b"export:") {
                directives[start..end].fill(b' ');
                exports_removed += 1;
            }
            start = end;
        }
    }

    if args.needs.is_some() {
        data = weaken_references(data, &folded_out_records);
    }
    if let Some(needs) = &args.needs {
        let split = fs::read(needs).with_context(|| format!("Failed to read {}", needs))?;
        // Only the references the configuration gives the unit are added: whatever else
        // the split object alone lists is its own name for something the unit reaches
        // otherwise.
        let added: HashSet<&str> = module_config
            .add_references
            .iter()
            .filter(|r| r.unit == args.unit)
            .map(|r| r.symbol.as_str())
            .collect();
        let address_of = |name: &str| -> Option<u32> { Some(by_name.get(name)?.first()?.address) };
        data = define_placeholders(data, &split, &range_sections, &primary_at);
        let object_base = find_object_base(&config)?;
        // Without following links: `object` may lead out of a linked `object_base` with `..`.
        let image_path = object_base.join(&module_config.object).normalize();
        let mut image = open_file(&image_path, true)?;
        let image = object::File::parse(image.map()?)?;
        let import_name_of = |name: &str| import_name_address(&image, address_of(name)?);
        data = order_needs(data, &split, &added, &address_of, &import_name_of);
    }

    data = crate::util::coff::comdat_section_symbols_first(data);

    let out = args.output.as_ref().unwrap_or(&args.object);
    fs::write(out, &data).with_context(|| format!("Failed to write {}", out))?;
    info!(
        "{}: folded {} COMDAT definitions onto the image, {} onto unit-local functions, \
         made {} folded statics global, defined {} missing aliases, dropped {} export directives",
        out, folded_out, aliased, globalized, synthesized, exports_removed
    );
    Ok(())
}

/// Names of the symbol records of a COFF object, with each record's offset, value, section,
/// class and auxiliary count.
fn coff_symbol_records(data: &[u8]) -> Vec<(usize, String, u32, i16, u8, u8)> {
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let stroff = symoff + nsym * 18;
    let mut out = Vec::new();
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        let name = if data[o..o + 4] == [0, 0, 0, 0] {
            let so = u32::from_le_bytes(data[o + 4..o + 8].try_into().unwrap()) as usize;
            let s = &data[stroff + so..];
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        } else {
            let s = &data[o..o + 8];
            let end = s.iter().position(|&b| b == 0).unwrap_or(8);
            String::from_utf8_lossy(&s[..end]).into_owned()
        };
        let value = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap());
        let section = i16::from_le_bytes([data[o + 12], data[o + 13]]);
        out.push((o, name, value, section, data[o + 16], data[o + 17]));
        i += 1 + data[o + 17] as usize;
    }
    out
}

/// Turn the undefined records at `offsets` into weak externals that no library is searched
/// for.
///
/// The object defined these functions before the fold moved them onto another unit's copy,
/// so the original link never went looking for them: a plain reference would load the
/// member that holds the copy as soon as this object is read, ahead of its turn. A weak
/// external of each name is added at the end of the table for the relocations to use, and
/// the record itself is left an absolute placeholder; the copy's definition replaces the
/// weak external when its member is loaded. The default is the linker's own
/// `___ImageBase`: one every object can share, as lld requires of a weak external's
/// default, and that no library is searched for.
fn weaken_references(mut data: Vec<u8>, offsets: &[usize]) -> Vec<u8> {
    const IMAGE_SYM_ABSOLUTE: i16 = -1;
    const IMAGE_SYM_CLASS_STATIC: u8 = 3;
    const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;
    const IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY: u32 = 1;
    if offsets.is_empty() {
        return data;
    }
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let stroff = symoff + nsym * 18;
    let strsize = u32::from_le_bytes(data[stroff..stroff + 4].try_into().unwrap()) as usize;
    let mut new_records: Vec<u8> = Vec::new();
    let mut moved: HashMap<u32, u32> = HashMap::new();
    const DEFAULT: &[u8] = b"___ImageBase\0";
    let default = nsym as u32;
    let mut rec = [0u8; 18];
    rec[4..8].copy_from_slice(&(strsize as u32).to_le_bytes());
    rec[16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
    new_records.extend_from_slice(&rec);
    for &o in offsets {
        let old = ((o - symoff) / 18) as u32;
        let new = (nsym + new_records.len() / 18) as u32;
        let mut rec: [u8; 18] = data[o..o + 18].try_into().unwrap();
        rec[8..12].copy_from_slice(&0u32.to_le_bytes());
        rec[12..14].copy_from_slice(&0i16.to_le_bytes());
        rec[16] = IMAGE_SYM_CLASS_WEAK_EXTERNAL;
        rec[17] = 1;
        let mut aux = [0u8; 18];
        aux[0..4].copy_from_slice(&default.to_le_bytes());
        aux[4..8].copy_from_slice(&IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY.to_le_bytes());
        new_records.extend_from_slice(&rec);
        new_records.extend_from_slice(&aux);
        data[o + 12..o + 14].copy_from_slice(&IMAGE_SYM_ABSOLUTE.to_le_bytes());
        data[o + 16] = IMAGE_SYM_CLASS_STATIC;
        moved.insert(old, new);
    }
    let nsec = u16::from_le_bytes([data[2], data[3]]) as usize;
    for sec in 0..nsec {
        let h = 20 + sec * 40;
        let relocs = u32::from_le_bytes(data[h + 24..h + 28].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes([data[h + 32], data[h + 33]]) as usize;
        for r in 0..count {
            let p = relocs + r * 10 + 4;
            let index = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
            if let Some(&to) = moved.get(&index) {
                data[p..p + 4].copy_from_slice(&to.to_le_bytes());
            }
        }
    }
    let mut strtab = data[stroff..stroff + strsize].to_vec();
    strtab.extend_from_slice(DEFAULT);
    let new_strsize = strtab.len() as u32;
    strtab[0..4].copy_from_slice(&new_strsize.to_le_bytes());
    let tail = data[stroff + strsize..].to_vec();
    data.truncate(stroff);
    data.extend_from_slice(&new_records);
    data.extend_from_slice(&strtab);
    data.extend_from_slice(&tail);
    let new_nsym = (nsym + new_records.len() / 18) as u32;
    data[12..16].copy_from_slice(&new_nsym.to_le_bytes());
    data
}

/// Give a compiled object the `pad_` names of its unit.
///
/// The split names the start of a section's bytes `pad_<section>_<address>_<kind>` where
/// nothing else is sure to name them, and the configuration's `add_references` use those
/// names to have a unit loaded. The compiled object gets the ones the split object
/// defines and one for the start of each of the unit's ranges, each where it defines the
/// symbol the image has at that address.
fn define_placeholders(
    mut data: Vec<u8>,
    split: &[u8],
    ranges: &[(String, u32)],
    primary_at: &HashMap<u32, String>,
) -> Vec<u8> {
    const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
    let records = coff_symbol_records(&data);
    let present: HashSet<&str> = records.iter().map(|r| r.1.as_str()).collect();
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let stroff = symoff + nsym * 18;
    let strsize = u32::from_le_bytes(data[stroff..stroff + 4].try_into().unwrap()) as usize;
    let mut new_records: Vec<u8> = Vec::new();
    let mut new_strings: Vec<u8> = Vec::new();
    // The names the split object has, and the name of each of the unit's ranges.
    let mut pads: Vec<String> = coff_symbol_records(split)
        .into_iter()
        .filter(|pad| pad.1.starts_with("pad_") && pad.3 > 0 && pad.4 == IMAGE_SYM_CLASS_EXTERNAL)
        .map(|pad| pad.1)
        .collect();
    for (section, start) in ranges {
        let (index, kind) = if section.starts_with(".text") {
            (0, "text")
        } else if section.starts_with(".rdata")
            || section.starts_with(".xdata")
            || section.starts_with(".idata")
            || section.starts_with(".edata")
        {
            (1, "rdata")
        } else {
            (2, "data")
        };
        let name = format!("pad_{index:02}_{start:08X}_{kind}");
        if !pads.contains(&name) {
            pads.push(name);
        }
    }
    for pad in pads.iter().map(|name| (0usize, name.clone())) {
        if present.contains(pad.1.as_str()) {
            continue;
        }
        let Some(address) =
            pad.1.split('_').nth(2).and_then(|hex| u32::from_str_radix(hex, 16).ok())
        else {
            continue;
        };
        let Some(primary) = primary_at.get(&address) else { continue };
        let Some(at) = records.iter().find(|r| &r.1 == primary && r.3 > 0) else { continue };
        let mut rec = [0u8; 18];
        let so = (strsize + new_strings.len()) as u32;
        rec[4..8].copy_from_slice(&so.to_le_bytes());
        new_strings.extend_from_slice(pad.1.as_bytes());
        new_strings.push(0);
        rec[8..12].copy_from_slice(&at.2.to_le_bytes());
        rec[12..14].copy_from_slice(&at.3.to_le_bytes());
        rec[16] = IMAGE_SYM_CLASS_EXTERNAL;
        new_records.extend_from_slice(&rec);
    }
    if new_records.is_empty() {
        return data;
    }
    let mut strtab = data[stroff..stroff + strsize].to_vec();
    strtab.extend_from_slice(&new_strings);
    let new_strsize = strtab.len() as u32;
    strtab[0..4].copy_from_slice(&new_strsize.to_le_bytes());
    let tail = data[stroff + strsize..].to_vec();
    data.truncate(stroff);
    data.extend_from_slice(&new_records);
    data.extend_from_slice(&strtab);
    data.extend_from_slice(&tail);
    let new_nsym = (nsym + new_records.len() / 18) as u32;
    data[12..16].copy_from_slice(&new_nsym.to_le_bytes());
    data
}

/// Name the image's exports in the split objects that define them, and mark the split's copy of the
/// export directory as made by the linker (`generate_exports`).
///
/// An export of a symbol under its own name takes `-export:name`, as cl.exe writes it. One that leads
/// to something else, as to a jump of an incremental link, names that too: `-export:name=symbol`.
fn export_from_objects(obj: &ObjInfo, objects: &mut [ObjInfo]) -> Result<()> {
    let mut definer: HashMap<String, usize> = HashMap::new();
    for (i, object) in objects.iter().enumerate() {
        for (_, symbol) in object.symbols.iter() {
            if symbol.section.is_some() && !symbol.flags.is_local() {
                definer.entry(symbol.name.clone()).or_insert(i);
            }
        }
    }
    for (name, address) in &obj.pe_exports {
        let (section_index, section) = obj.sections.at_address(*address as u32)?;
        let there = obj
            .symbols
            .at_section_address(section_index, *address as u32)
            .map(|(_, s)| s.name.as_str())
            .filter(|n| definer.contains_key(*n))
            .collect_vec();
        // C names have an underscore the export lacks.
        let own = there.iter().find(|n| **n == name || n.strip_prefix('_') == Some(name.as_str()));
        let Some(symbol) = own.or(there.first()) else {
            bail!("generate_exports: no object defines '{name}' at {address:#010X}");
        };
        let target = if own.is_some() { symbol.to_string() } else { format!("{name}={symbol}") };
        let data = if section.kind == crate::obj::ObjSectionKind::Code { "" } else { ",DATA" };
        objects[definer[*symbol]].pe_directives.push(format!("-export:{target}{data}"));
    }
    for (object, unit) in objects.iter_mut().zip(&obj.link_order) {
        if unit.autogenerated && unit.name.ends_with("_edata") {
            object.pe_linker_made = true;
        }
    }
    Ok(())
}

/// Where the hint and name are that the import address table's slot at `slot` points to. None
/// for an import by ordinal.
fn import_name_address(image: &object::File, slot: u32) -> Option<u32> {
    use object::{Object, ObjectSection};
    let slot = slot as u64;
    let entry = image.sections().find_map(|s| s.data_range(slot, 4).ok().flatten())?;
    let entry = u32::from_le_bytes(entry.try_into().ok()?);
    (entry != 0 && entry >> 31 == 0).then_some(entry)
}

/// Make a compiled object ask for what its unit's split object asks for, in that order.
///
/// A library search loads members in the order objects list the symbols they leave
/// undefined. The split object lists them in the order the image shows their definers were
/// loaded, with the references the configuration adds; a recompiled unit lists what its
/// source refers to, which lacks whatever the original object referred to from code the
/// link later dropped. The undefined records of `data` are rearranged among their own slots
/// to follow `split`. One the split does not list goes behind the listed symbol that was
/// loaded last before it, or else stays behind the records ahead of it. Of the ones only
/// the split lists, those in `added` are added.
///
/// The image lays members out in the order they were loaded, so `address_of` a symbol tells
/// when that was. An import's is the slot in the import address table, which the linker
/// sorts: `import_name_of` gives the place of its name instead, which does follow that order.
fn order_needs(
    mut data: Vec<u8>,
    split: &[u8],
    added: &HashSet<&str>,
    address_of: &dyn Fn(&str) -> Option<u32>,
    import_name_of: &dyn Fn(&str) -> Option<u32>,
) -> Vec<u8> {
    const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
    let undefined =
        |r: &(usize, String, u32, i16, u8, u8)| r.4 == IMAGE_SYM_CLASS_EXTERNAL && r.3 == 0 && r.2 == 0 && r.5 == 0;
    let wanted: Vec<String> =
        coff_symbol_records(split).iter().filter(|r| undefined(r)).map(|r| r.1.clone()).collect();
    let rank: HashMap<&str, usize> =
        wanted.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
    // Imports only compare with imports.
    let loaded = |name: &str| -> Option<(bool, u32)> {
        let is_import = name.starts_with("__imp_");
        let place = if is_import { import_name_of(name) } else { address_of(name) };
        place.map(|place| (is_import, place))
    };
    let mut by_load: BTreeMap<(bool, u32), usize> = BTreeMap::new();
    for (i, name) in wanted.iter().enumerate() {
        if let Some(place) = loaded(name) {
            by_load.insert(place, i);
        }
    }

    // Add the records only the split object has.
    let present: HashSet<String> = coff_symbol_records(&data).into_iter().map(|r| r.1).collect();
    let symoff = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let nsym = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let stroff = symoff + nsym * 18;
    let strsize = u32::from_le_bytes(data[stroff..stroff + 4].try_into().unwrap()) as usize;
    let mut new_records: Vec<u8> = Vec::new();
    let mut new_strings: Vec<u8> = Vec::new();
    for name in wanted.iter().filter(|n| !present.contains(*n) && added.contains(n.as_str())) {
        let mut rec = [0u8; 18];
        if name.len() <= 8 {
            rec[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            let so = (strsize + new_strings.len()) as u32;
            rec[4..8].copy_from_slice(&so.to_le_bytes());
            new_strings.extend_from_slice(name.as_bytes());
            new_strings.push(0);
        }
        rec[16] = IMAGE_SYM_CLASS_EXTERNAL;
        new_records.extend_from_slice(&rec);
    }
    if !new_records.is_empty() {
        let strtab_end = stroff + strsize;
        let mut strtab = data[stroff..strtab_end].to_vec();
        strtab.extend_from_slice(&new_strings);
        let new_strsize = strtab.len() as u32;
        strtab[0..4].copy_from_slice(&new_strsize.to_le_bytes());
        let tail = data[strtab_end..].to_vec();
        data.truncate(stroff);
        data.extend_from_slice(&new_records);
        data.extend_from_slice(&strtab);
        data.extend_from_slice(&tail);
        let new_nsym = (nsym + new_records.len() / 18) as u32;
        data[12..16].copy_from_slice(&new_nsym.to_le_bytes());
    }

    // Rearrange the undefined records among their slots.
    let slots: Vec<(usize, String)> = coff_symbol_records(&data)
        .into_iter()
        .filter(|r| undefined(r))
        .map(|r| (r.0, r.1))
        .collect();
    let mut keyed: Vec<((usize, usize), usize)> = Vec::with_capacity(slots.len());
    // One with no place in the image either (what it names was dropped) stays behind
    // everything the object listed ahead of it.
    let mut furthest = 0usize;
    for (i, (_, name)) in slots.iter().enumerate() {
        let key = match rank.get(name.as_str()) {
            Some(&r) => (r + 1, 0),
            None => match loaded(name).and_then(|place| {
                by_load.range((place.0, 0)..=place).next_back().map(|(_, &r)| r)
            }) {
                Some(r) => (r + 1, 1 + i),
                None => (furthest, 1 + i),
            },
        };
        furthest = furthest.max(key.0);
        keyed.push((key, i));
    }
    keyed.sort();
    let index_of = |offset: usize| ((offset - symoff) / 18) as u32;
    let mut moved: HashMap<u32, u32> = HashMap::new();
    let contents: Vec<[u8; 18]> =
        slots.iter().map(|(o, _)| data[*o..*o + 18].try_into().unwrap()).collect();
    for (to, &(_, from)) in keyed.iter().enumerate() {
        let o = slots[to].0;
        data[o..o + 18].copy_from_slice(&contents[from]);
        moved.insert(index_of(slots[from].0), index_of(o));
    }
    // A weak external names its default by index.
    const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;
    for r in coff_symbol_records(&data) {
        if r.4 == IMAGE_SYM_CLASS_WEAK_EXTERNAL && r.5 >= 1 {
            let o = r.0 + 18;
            let index = u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            if let Some(&to) = moved.get(&index) {
                data[o..o + 4].copy_from_slice(&to.to_le_bytes());
            }
        }
    }
    let nsec = u16::from_le_bytes([data[2], data[3]]) as usize;
    for sec in 0..nsec {
        let h = 20 + sec * 40;
        let relocs = u32::from_le_bytes(data[h + 24..h + 28].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes([data[h + 32], data[h + 33]]) as usize;
        for r in 0..count {
            let o = relocs + r * 10 + 4;
            let index = u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            if let Some(&to) = moved.get(&index) {
                data[o..o + 4].copy_from_slice(&to.to_le_bytes());
            }
        }
    }
    data
}

#[cfg(test)]
mod export_tests {
    use super::*;
    use crate::obj::{
        ObjArchitecture, ObjSection, ObjSectionKind, ObjSymbolFlagSet, ObjSymbolFlags, ObjUnit,
    };

    fn object(name: &str, kind: ObjSectionKind, symbols: &[(&str, u64)]) -> ObjInfo {
        let section = ObjSection {
            name: name.into(),
            kind,
            address: 0x1000,
            size: 0x100,
            data: vec![0; 0x100],
            align: 4,
            elf_index: 0,
            relocations: Default::default(),
            virtual_address: None,
            file_offset: 0,
            section_known: true,
            splits: Default::default(),
            sub_regions: Vec::new(),
        };
        let symbols = symbols
            .iter()
            .map(|&(name, address)| ObjSymbol {
                name: name.into(),
                address,
                section: Some(0),
                flags: ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
                ..Default::default()
            })
            .collect();
        ObjInfo::new(ObjKind::Executable, ObjArchitecture::X86, name.into(), symbols, vec![section])
    }

    fn unit(name: &str, autogenerated: bool) -> ObjUnit {
        ObjUnit { name: name.into(), autogenerated, comment_version: None, order: None }
    }

    #[test]
    fn objects_name_what_they_export() {
        let all = [("?Own@@YAXXZ", 0x1000), ("_plain", 0x1010), ("jump", 0x1020)];
        let mut image = object(".text", ObjSectionKind::Code, &all);
        image.link_order = vec![unit("a.cpp", false), unit("auto_01_00002000_edata", true)];
        image.pe_exports = vec![
            ("?Own@@YAXXZ".into(), 0x1000),
            ("plain".into(), 0x1010),
            ("?Far@@YAXXZ".into(), 0x1020),
        ];
        let mut objects =
            vec![object(".text", ObjSectionKind::Code, &all), object(".edata", ObjSectionKind::ReadOnlyData, &[])];
        export_from_objects(&image, &mut objects).unwrap();
        assert_eq!(
            objects[0].pe_directives,
            ["-export:?Own@@YAXXZ", "-export:_plain", "-export:?Far@@YAXXZ=jump"]
        );
        assert!(!objects[0].pe_linker_made);
        assert!(objects[1].pe_linker_made);

        image.pe_exports.push(("?Lost@@YAXXZ".into(), 0x1030));
        assert!(export_from_objects(&image, &mut objects).is_err());
    }
}

#[cfg(test)]
mod order_needs_tests {
    use super::*;

    /// An i386 object that leaves `names` undefined, in that order.
    fn object(names: &[&str]) -> Vec<u8> {
        let mut data = vec![0u8; 20];
        data[..2].copy_from_slice(&0x14Cu16.to_le_bytes());
        data[8..12].copy_from_slice(&20u32.to_le_bytes());
        data[12..16].copy_from_slice(&(names.len() as u32).to_le_bytes());
        let mut strings = vec![0u8; 4];
        for name in names {
            let mut record = [0u8; 18];
            record[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
            record[16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
            data.extend_from_slice(&record);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        let size = strings.len() as u32;
        strings[..4].copy_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&strings);
        data
    }

    #[test]
    fn a_dropped_import_goes_where_it_was_loaded() {
        // The slots are sorted. The names follow the load order: First, Dropped, Last.
        let slot = |name: &str| match name {
            "__imp__Dropped@4" => Some(0x1000),
            "__imp__Last@4" => Some(0x1004),
            "__imp__First@4" => Some(0x1008),
            "_member" => Some(0x0800),
            _ => None,
        };
        let name_of = |name: &str| match name {
            "__imp__First@4" => Some(0x2000),
            "__imp__Dropped@4" => Some(0x2010),
            "__imp__Last@4" => Some(0x2020),
            _ => None,
        };
        let split = object(&["_member", "__imp__First@4", "__imp__Last@4"]);
        let compiled = object(&["__imp__Last@4", "__imp__Dropped@4", "__imp__First@4", "_member"]);
        let ordered = order_needs(compiled, &split, &HashSet::new(), &slot, &name_of);
        let names: Vec<String> = coff_symbol_records(&ordered).into_iter().map(|r| r.1).collect();
        assert_eq!(names, ["_member", "__imp__First@4", "__imp__Dropped@4", "__imp__Last@4"]);
    }
}

#[cfg(test)]
mod fold_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use object::{Object, ObjectSection, ObjectSymbol};

    use super::*;

    struct Fixture {
        dir: Utf8NativePathBuf,
    }

    impl Fixture {
        fn new(local: bool, alias_first: bool, symbols: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "dtk-coff-fold-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            let dir = Utf8NativePathBuf::from(dir.to_str().unwrap());
            let mut data = vec![0u8; 143];
            data[..2].copy_from_slice(&0x14cu16.to_le_bytes());
            data[2..4].copy_from_slice(&3u16.to_le_bytes());
            data[8..12].copy_from_slice(&143u32.to_le_bytes());
            data[12..16].copy_from_slice(&10u32.to_le_bytes());
            for sec in 0..3 {
                let h = 20 + sec * 40;
                let name: &[u8] = if sec == 2 { b".debug$S" } else { b".text" };
                data[h..h + name.len()].copy_from_slice(name);
                data[h + 16..h + 20].copy_from_slice(&1u32.to_le_bytes());
                data[h + 20..h + 24].copy_from_slice(&(140u32 + sec as u32).to_le_bytes());
                let chars: u32 = if sec == 2 { 0x4230_1040 } else { 0x6030_1020 };
                data[h + 36..h + 40].copy_from_slice(&chars.to_le_bytes());
                data[140 + sec] = 0xc3;
            }
            let class = if local { 3 } else { 2 };
            let first = if alias_first { "alias" } else { "primary" };
            let second = if alias_first { "primary" } else { "alias" };
            for (sec, name) in [(1i16, first), (2, second), (3, ".debug$S")] {
                let mut record = [0u8; 18];
                let section_name = if sec == 3 { ".debug$S" } else { ".text" };
                record[..section_name.len()].copy_from_slice(section_name.as_bytes());
                record[12..14].copy_from_slice(&sec.to_le_bytes());
                record[16] = 3;
                record[17] = 1;
                data.extend_from_slice(&record);
                let mut aux = [0u8; 18];
                aux[..4].copy_from_slice(&1u32.to_le_bytes());
                aux[14] = if sec == 3 { 5 } else { 1 };
                if sec == 3 {
                    let parent: u16 = if alias_first { 1 } else { 2 };
                    aux[12..14].copy_from_slice(&parent.to_le_bytes());
                }
                data.extend_from_slice(&aux);
                if sec != 3 {
                    record.fill(0);
                    record[..name.len()].copy_from_slice(name.as_bytes());
                    record[12..14].copy_from_slice(&sec.to_le_bytes());
                    record[14..16].copy_from_slice(&0x20u16.to_le_bytes());
                    record[16] = class;
                    record[17] = 1;
                    data.extend_from_slice(&record);
                    // A function auxiliary record, not a section definition.
                    aux.fill(0);
                    aux[4..8].copy_from_slice(&1u32.to_le_bytes());
                    data.extend_from_slice(&aux);
                }
            }
            data.extend_from_slice(&4u32.to_le_bytes());
            fs::write(dir.join("input.obj"), data).unwrap();
            fs::write(dir.join("symbols.txt"), symbols).unwrap();
            fs::write(dir.join("splits.txt"), "unit.cpp:\n\t.text start:0x1000 end:0x1100\n")
                .unwrap();
            fs::write(
                dir.join("config.yml"),
                format!(
                    "object: unused.exe\nsymbols: '{}'\nsplits: '{}'\n",
                    dir.join("symbols.txt"),
                    dir.join("splits.txt")
                ),
            )
            .unwrap();
            Self { dir }
        }

        fn fold(&self) -> Vec<u8> { self.fold_statics(&[]) }

        fn fold_statics(&self, fold_static: &[&str]) -> Vec<u8> {
            fold(FoldArgs {
                object: self.dir.join("input.obj"),
                config: self.dir.join("config.yml"),
                unit: "unit.cpp".into(),
                output: Some(self.dir.join("output.obj")),
                module: None,
                needs: None,
                fold_static: fold_static.iter().map(|s| s.to_string()).collect(),
            })
            .unwrap();
            fs::read(self.dir.join("output.obj")).unwrap()
        }
    }

    fn removed(obj: &object::File, sec: usize) -> bool {
        let section = obj.section_by_index(object::SectionIndex(sec)).unwrap();
        let object::SectionFlags::Coff { characteristics } = section.flags() else {
            panic!("expected COFF section");
        };
        characteristics & 0x1000 == 0 && characteristics & 0x0800 != 0
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    const LOCAL_ALIASES: &str = "primary = .text:0x1000; // type:function scope:local\nalias = .text:0x1000; // type:label scope:local alias\n";

    #[test]
    fn folds_local_functions_in_both_symbol_orders() {
        for alias_first in [true, false] {
            let fixture = Fixture::new(true, alias_first, LOCAL_ALIASES);
            let data = fixture.fold();
            let obj = object::File::parse(data.as_slice()).unwrap();
            let primary = obj.symbols().find(|s| s.name().unwrap() == "primary").unwrap();
            let alias = obj.symbols().find(|s| s.name().unwrap() == "alias").unwrap();
            assert_eq!(alias.section_index(), primary.section_index());
            assert_eq!(alias.address(), primary.address());
            assert!(alias.is_local());
            assert!(primary.is_local());
            assert_eq!(alias.kind(), object::SymbolKind::Label);
            let alias_sec = if alias_first { 1 } else { 2 };
            for sec in [alias_sec, 3] {
                let section = obj.section_by_index(object::SectionIndex(sec)).unwrap();
                let object::SectionFlags::Coff { characteristics } = section.flags() else {
                    panic!("expected COFF section");
                };
                assert_eq!(characteristics & 0x1000, 0);
                assert_ne!(characteristics & 0x0800, 0);
            }
        }
    }

    #[test]
    fn leaves_local_definitions_from_other_units_alone() {
        let fixture =
            Fixture::new(true, true, "alias = .text:0x2000; // type:function scope:local\n");
        assert_eq!(fixture.fold(), fs::read(fixture.dir.join("input.obj")).unwrap());
    }

    #[test]
    fn folds_local_definitions_onto_global_aliases_in_other_units() {
        let symbols = "other = .text:0x2000; // type:function scope:local\nalias = .text:0x2000; // type:label scope:global alias\n";
        let fixture = Fixture::new(true, true, symbols);
        let data = fixture.fold();
        let obj = object::File::parse(data.as_slice()).unwrap();
        let alias = obj.symbols().find(|s| s.name().unwrap() == "alias").unwrap();
        assert!(alias.is_undefined());
        assert!(alias.is_global());
        let primary = obj.symbols().find(|s| s.name().unwrap() == "primary").unwrap();
        assert!(primary.is_local());
        assert!(!primary.is_undefined());
    }

    #[test]
    fn still_folds_external_definitions_outside_the_unit() {
        let fixture = Fixture::new(false, true, "alias = .text:0x2000; // type:function\n");
        let data = fixture.fold();
        let obj = object::File::parse(data.as_slice()).unwrap();
        let alias = obj.symbols().find(|s| s.name().unwrap() == "alias").unwrap();
        assert!(alias.is_undefined());
        assert!(alias.is_global());
    }

    #[test]
    fn folds_a_module_unit_against_the_module_symbols() {
        let fixture = Fixture::new(false, true, "alias = .text:0x2000; // type:function\n");
        // The unit belongs to a module: the base image has no symbols or splits.
        fs::write(
            fixture.dir.join("config.yml"),
            format!(
                "object: unused.exe\nmodules:\n- object: unused.dll\n  name: dll\n  symbols: '{}'\n  splits: '{}'\n",
                fixture.dir.join("symbols.txt"),
                fixture.dir.join("splits.txt")
            ),
        )
        .unwrap();
        let args = |module: Option<&str>| FoldArgs {
            object: fixture.dir.join("input.obj"),
            config: fixture.dir.join("config.yml"),
            unit: "unit.cpp".into(),
            output: Some(fixture.dir.join("output.obj")),
            module: module.map(str::to_string),
            fold_static: Vec::new(),
            needs: None,
        };
        assert!(fold(args(None)).is_err());
        assert!(fold(args(Some("other"))).is_err());
        fold(args(Some("dll"))).unwrap();
        let data = fs::read(fixture.dir.join("output.obj")).unwrap();
        let obj = object::File::parse(data.as_slice()).unwrap();
        let alias = obj.symbols().find(|s| s.name().unwrap() == "alias").unwrap();
        assert!(alias.is_undefined());
    }

    #[test]
    fn drops_export_directives() {
        let fixture = Fixture::new(false, true, "alias = .text:0x1000; // type:function\n");
        // Turn the fixture's third section into a .drectve that exports a symbol.
        let mut data = fs::read(fixture.dir.join("input.obj")).unwrap();
        let directives = b" /DEFAULTLIB:LIBCMT -export:alias /EXPORT:other,DATA ";
        let raw = data.len() as u32;
        data.extend_from_slice(directives);
        let h = 20 + 2 * 40;
        data[h..h + 8].copy_from_slice(b".drectve");
        data[h + 16..h + 20].copy_from_slice(&(directives.len() as u32).to_le_bytes());
        data[h + 20..h + 24].copy_from_slice(&raw.to_le_bytes());
        fs::write(fixture.dir.join("input.obj"), &data).unwrap();
        let out = fixture.fold();
        let drectve = &out[raw as usize..raw as usize + directives.len()];
        assert_eq!(drectve.len(), directives.len());
        let text = std::str::from_utf8(drectve).unwrap();
        assert_eq!(text.split_whitespace().collect::<Vec<_>>(), ["/DEFAULTLIB:LIBCMT"]);
    }

    #[test]
    fn synthesizes_global_but_not_private_aliases_on_a_local_primary() {
        let symbols = format!(
            "{LOCAL_ALIASES}public = .text:0x1000; // type:label scope:global alias\nprivate = .text:0x1000; // type:label scope:local alias\n"
        );
        let fixture = Fixture::new(true, true, &symbols);
        let data = fixture.fold();
        let obj = object::File::parse(data.as_slice()).unwrap();
        let primary = obj.symbols().find(|s| s.name().unwrap() == "primary").unwrap();
        let public = obj.symbols().find(|s| s.name().unwrap() == "public").unwrap();
        assert!(public.is_global());
        assert_eq!(public.section_index(), primary.section_index());
        assert!(obj.symbols().all(|s| s.name().unwrap() != "private"));
    }

    const GLOBAL_IN_UNIT: &str = "alias = .text:0x1000; // type:function scope:global\n";
    const GLOBAL_ELSEWHERE: &str = "alias = .text:0x2000; // type:function scope:global\n";

    #[test]
    fn leaves_statics_named_like_global_functions_alone_unless_listed() {
        for symbols in [GLOBAL_IN_UNIT, GLOBAL_ELSEWHERE] {
            let fixture = Fixture::new(true, true, symbols);
            assert_eq!(fixture.fold(), fs::read(fixture.dir.join("input.obj")).unwrap());
            assert_eq!(
                fixture.fold_statics(&["primary"]),
                fs::read(fixture.dir.join("input.obj")).unwrap()
            );
        }
    }

    #[test]
    fn makes_the_kept_copy_of_a_folded_static_global() {
        let fixture = Fixture::new(true, true, GLOBAL_IN_UNIT);
        let data = fixture.fold_statics(&["alias"]);
        let obj = object::File::parse(data.as_slice()).unwrap();
        let alias = obj.symbols().find(|s| s.name().unwrap() == "alias").unwrap();
        assert!(alias.is_global());
        assert!(!alias.is_undefined());
        assert_eq!(alias.section_index(), Some(object::SectionIndex(1)));
        assert!(!removed(&obj, 1));
        assert!(!removed(&obj, 3));
        let primary = obj.symbols().find(|s| s.name().unwrap() == "primary").unwrap();
        assert!(primary.is_local());
    }

    #[test]
    fn folds_a_static_out_onto_another_units_global_function() {
        let fixture = Fixture::new(true, true, GLOBAL_ELSEWHERE);
        let data = fixture.fold_statics(&["alias"]);
        let obj = object::File::parse(data.as_slice()).unwrap();
        let alias = obj.symbols().find(|s| s.name().unwrap() == "alias").unwrap();
        assert!(alias.is_undefined());
        assert!(alias.is_global());
        // The dropped copy's associative debug section goes with it.
        assert!(removed(&obj, 1));
        assert!(removed(&obj, 3));
        assert!(!removed(&obj, 2));
    }

    #[test]
    fn keeps_a_units_own_private_static_of_a_listed_name() {
        let symbols = format!(
            "alias = .text:0x1000; // type:function scope:local\n{GLOBAL_ELSEWHERE}"
        );
        let fixture = Fixture::new(true, true, &symbols);
        assert_eq!(
            fixture.fold_statics(&["alias"]),
            fs::read(fixture.dir.join("input.obj")).unwrap()
        );
    }
}

fn sigs_lib(args: SigsLibArgs) -> Result<()> {
    use object::read::archive::ArchiveFile;

    let out_dir = args.out_dir.with_encoding();
    fs::DirBuilder::new().recursive(true).create(&out_dir)?;

    let mut by_symbol: HashMap<String, HashMap<String, FunctionSignature>> = HashMap::new();
    let mut total_members = 0u32;
    let mut skipped_weak = 0u32;

    for lib_path in &args.lib_files {
        let lib_path_native = lib_path.with_encoding();
        info!("Processing {}", lib_path_native);
        let lib_data = fs::read(&lib_path_native)
            .with_context(|| format!("Failed to read '{lib_path_native}'"))?;
        let archive = ArchiveFile::parse(lib_data.as_slice())
            .with_context(|| format!("Failed to parse archive '{lib_path_native}'"))?;
        let mut member_count = 0u32;

        for member in archive.members() {
            let member: object::read::archive::ArchiveMember =
                member.with_context(|| format!("Error reading member in '{lib_path_native}'"))?;
            let member_name = String::from_utf8_lossy(member.name()).into_owned();

            // Copy into a fresh Vec so the data starts at a heap-aligned address.
            // Without the `unaligned` object crate feature, parsing fails if the member
            // happens to sit at an odd offset within the archive buffer.
            let data: Vec<u8> = member
                .data(lib_data.as_slice())
                .with_context(|| format!("Failed to read member '{member_name}'"))?
                .to_vec();

            let sigs = match generate_all_signatures_x86(&data, &member_name) {
                Ok(s) => s,
                Err(e) => {
                    log::debug!("Skipping '{member_name}': {e:?}");
                    continue;
                }
            };
            if sigs.is_empty() {
                continue;
            }
            member_count += 1;
            for (sym_name, sig) in sigs {
                // Drop patterns the checker can never accept — a signature with
                // too few concrete bytes (a six-byte import thunk is four
                // relocated bytes out of six) is rejected at match time, so
                // writing it out only costs scan time later.
                match STANDARD.decode(&sig.signature) {
                    Ok(blob) if !signature_is_usable(&blob) => {
                        skipped_weak += 1;
                        continue;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        log::debug!("Skipping '{sym_name}': undecodable signature: {e}");
                        continue;
                    }
                }
                let entry = by_symbol.entry(sym_name).or_default();
                if let Some(existing) = entry.get_mut(&sig.hash) {
                    compare_signature(existing, &sig).ok();
                } else {
                    entry.insert(sig.hash.clone(), sig);
                }
            }
        }

        info!("  {} object member(s) with signatures", member_count);
        total_members += member_count;
    }

    info!(
        "Processed {} total member(s), writing signatures for {} symbol(s) \
         ({skipped_weak} pattern(s) skipped as too weak to match)",
        total_members,
        by_symbol.len()
    );
    let mut written = 0u32;
    for (sym_name, hash_map) in &by_symbol {
        let mut sigs: Vec<_> = hash_map.values().cloned().collect();
        sigs.sort_by_key(|s| s.signature.len());

        let mut safe_name = sym_name.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
        // Windows MAX_PATH = 260; account for workspace prefix + output subdir (~75 chars).
        // Use 128 to leave headroom for deeper local dev paths.
        const MAX_STEM: usize = 128;
        if safe_name.len() > MAX_STEM {
            let hash = xxh3_64(sym_name.as_bytes());
            safe_name.truncate(MAX_STEM - 16);
            safe_name.push_str(&format!("{:016x}", hash));
        }
        let out_path = out_dir.join(format!("{safe_name}.yml"));
        let mut f = buf_writer(&out_path)?;
        serde_yaml::to_writer(&mut f, &sigs)?;
        f.flush()?;
        written += 1;
    }
    info!("Wrote {written} .yml file(s) to '{out_dir}'");
    Ok(())
}

fn signatures(args: SignaturesArgs) -> Result<()> {
    let files = process_rsp(&args.files)?;

    let mut sigs: HashMap<String, FunctionSignature> = HashMap::new();
    for path in files {
        info!("Processing {}", path);
        let sig = match generate_signature_x86(&path, &args.symbol) {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("Failed: {e:?}");
                continue;
            }
        };
        info!("Hash {}", sig.hash);
        if let Some(existing) = sigs.get_mut(&sig.hash) {
            compare_signature(existing, &sig)?;
        } else {
            sigs.insert(sig.hash.clone(), sig);
        }
    }

    let mut sigs: Vec<FunctionSignature> = sigs.into_values().collect();
    info!("{} unique signature(s)", sigs.len());
    sigs.sort_by_key(|s| s.signature.len());

    let mut out = buf_writer(&args.out_file)?;
    serde_yaml::to_writer(&mut out, &sigs)?;
    out.flush()?;
    Ok(())
}

fn diff(args: DiffArgs) -> Result<()> {
    log::info!("Loading {}", args.config);
    let mut config_file = open_file(&args.config, true)?;
    let config: ProjectConfig = serde_yaml::from_reader(config_file.as_mut())?;
    let object_base = find_object_base(&config)?;

    let (mut obj, image_base, _, _) = load_coff_module(&config.base, &object_base)?;
    if let Some(base) = image_base {
        apply_base_relocations(&mut obj, base)?;
    }
    if let Some(symbols_path) = &config.base.symbols {
        apply_symbols_file(&symbols_path.to_native(), &mut obj)?;
    }

    log::info!("Loading {}", args.exe_file);
    let linked_data =
        fs::read(args.exe_file.with_encoding()).context("Failed to read linked PE")?;
    let (linked_obj, _) = process_coff(&linked_data, "linked")?;

    let mut mismatches = 0u32;

    for (_, orig_sym) in obj.symbols.iter().filter(|(_, s)| {
        s.size > 0
            && s.section.is_some()
            && !matches!(s.kind, ObjSymbolKind::Unknown | ObjSymbolKind::Section)
            && !s.flags.is_stripped()
            && !is_auto_symbol(s)
    }) {
        let orig_section_index = orig_sym.section.unwrap();
        let orig_section = &obj.sections[orig_section_index];

        // BSS has no raw data to compare
        if orig_section.kind == crate::obj::ObjSectionKind::Bss {
            continue;
        }

        let orig_start = orig_sym.address as u32;
        let orig_end = orig_start + orig_sym.size as u32;
        let orig_data = match orig_section.data_range(orig_start, orig_end) {
            Ok(d) => d,
            Err(_) => {
                log::warn!(
                    "Symbol {} at {:#010X} extends past section boundary, skipping",
                    orig_sym.name,
                    orig_sym.address
                );
                continue;
            }
        };

        let Ok((linked_section_index, linked_section)) = linked_obj.sections.at_address(orig_start)
        else {
            log::error!(
                "Symbol {} (size {:#X}) at {:#010X}: no section in linked PE covers this address",
                orig_sym.name,
                orig_sym.size,
                orig_sym.address
            );
            mismatches += 1;
            continue;
        };
        let _ = linked_section_index;

        let linked_data = match linked_section.data_range(orig_start, orig_end) {
            Ok(d) => d,
            Err(_) => {
                log::error!(
                    "Symbol {} (size {:#X}) at {:#010X}: extends past linked section boundary",
                    orig_sym.name,
                    orig_sym.size,
                    orig_sym.address
                );
                mismatches += 1;
                continue;
            }
        };

        if orig_data != linked_data {
            log::error!(
                "Data mismatch for {} (type {:?}, size {:#X}) at {:#010X}",
                orig_sym.name,
                orig_sym.kind,
                orig_sym.size,
                orig_sym.address
            );
            log::error!("Original: {}", hex::encode_upper(orig_data));
            log::error!("Linked:   {}", hex::encode_upper(linked_data));
            mismatches += 1;
        }
    }

    if mismatches > 0 {
        log::error!("{} mismatch(es) found", mismatches);
        std::process::exit(1);
    }
    log::info!("OK");
    Ok(())
}

fn apply(args: ApplyArgs) -> Result<()> {
    log::info!("Loading {}", args.config);
    let mut config_file = open_file(&args.config, true)?;
    let config: ProjectConfig = serde_yaml::from_reader(config_file.as_mut())?;
    let object_base = find_object_base(&config)?;

    let (mut obj, image_base, _, _) = load_coff_module(&config.base, &object_base)?;
    if let Some(base) = image_base {
        apply_base_relocations(&mut obj, base)?;
    }

    let Some(symbols_path) = &config.base.symbols else {
        bail!("No symbols file specified in config");
    };
    let symbols_path = symbols_path.to_native();
    let Some(symbols_cache) = apply_symbols_file(&symbols_path, &mut obj)? else {
        bail!("Symbols file '{}' does not exist", symbols_path);
    };

    log::info!("Loading {}", args.exe_file);
    let linked_data =
        fs::read(args.exe_file.with_encoding()).context("Failed to read linked PE")?;
    let (linked_obj, _) = process_coff(&linked_data, "linked")?;

    let mut replacements: Vec<(SymbolIndex, ObjSymbol)> = vec![];
    for (orig_idx, orig_sym) in obj.symbols.iter() {
        if orig_sym.section.is_none() {
            continue;
        }
        if matches!(orig_sym.kind, ObjSymbolKind::Section) {
            continue;
        }

        let Ok((linked_section_index, _)) = linked_obj.sections.at_address(orig_sym.address as u32)
        else {
            log::warn!(
                "Symbol {} (type {:?}, size {:#X}) at {:#010X}: no section in linked PE",
                orig_sym.name,
                orig_sym.kind,
                orig_sym.size,
                orig_sym.address
            );
            continue;
        };

        // Find by name first, then fall back to matching kind at same address.
        let linked_sym = linked_obj
            .symbols
            .at_section_address(linked_section_index, orig_sym.address as u32)
            .find(|(_, s)| s.name == orig_sym.name)
            .or_else(|| {
                linked_obj
                    .symbols
                    .at_section_address(linked_section_index, orig_sym.address as u32)
                    .find(|(_, s)| s.kind == orig_sym.kind)
            });

        let Some((_, linked_sym)) = linked_sym else {
            log::warn!(
                "Symbol not in linked PE: {} (type {:?}, size {:#X}) at {:#010X}",
                orig_sym.name,
                orig_sym.kind,
                orig_sym.size,
                orig_sym.address
            );
            continue;
        };

        let mut updated = orig_sym.clone();
        if linked_sym.name != orig_sym.name {
            log::info!(
                "Renaming {} → {} (type {:?}) at {:#010X}",
                orig_sym.name,
                linked_sym.name,
                orig_sym.kind,
                orig_sym.address
            );
            updated.name.clone_from(&linked_sym.name);
        }
        if linked_sym.size != orig_sym.size {
            log::info!(
                "Resizing {} (type {:?}) {:#X} → {:#X} at {:#010X}",
                orig_sym.name,
                orig_sym.kind,
                orig_sym.size,
                linked_sym.size,
                orig_sym.address
            );
            updated.size = linked_sym.size;
            updated.size_known = true;
        }
        let linked_scope = linked_sym.flags.scope();
        if linked_scope != ObjSymbolScope::Unknown
            && linked_scope != orig_sym.flags.scope()
            // Don't promote an explicit Local to Global just because lld exported it
            && !(linked_scope == ObjSymbolScope::Global
                && orig_sym.flags.scope() == ObjSymbolScope::Local)
        {
            log::info!(
                "Changing scope of {} (type {:?}) {:?} → {:?} at {:#010X}",
                orig_sym.name,
                orig_sym.kind,
                orig_sym.flags.scope(),
                linked_scope,
                orig_sym.address
            );
            updated.flags.set_scope(linked_scope);
        }
        if updated != *orig_sym {
            replacements.push((orig_idx, updated));
        }
    }

    // Add symbols present in the linked PE but missing from the original.
    for (_, linked_sym) in linked_obj.symbols.iter() {
        if matches!(linked_sym.kind, ObjSymbolKind::Section | ObjSymbolKind::Unknown)
            || is_auto_symbol(linked_sym)
            || linked_sym.section.is_none()
        {
            continue;
        }
        let Ok((orig_section_index, _)) = obj.sections.at_address(linked_sym.address as u32) else {
            continue;
        };
        let already_present = obj
            .symbols
            .at_section_address(orig_section_index, linked_sym.address as u32)
            .any(|(_, s)| s.name == linked_sym.name || s.kind == linked_sym.kind);
        if !already_present {
            log::info!(
                "Adding {} (type {:?}, size {:#X}) at {:#010X}",
                linked_sym.name,
                linked_sym.kind,
                linked_sym.size,
                linked_sym.address
            );
            obj.symbols.add_direct(ObjSymbol {
                name: linked_sym.name.clone(),
                demangled_name: linked_sym.demangled_name.clone(),
                address: linked_sym.address,
                section: Some(orig_section_index),
                size: linked_sym.size,
                size_known: linked_sym.size_known,
                flags: linked_sym.flags,
                kind: linked_sym.kind,
                align: linked_sym.align,
                data_kind: linked_sym.data_kind,
                name_hash: linked_sym.name_hash,
                demangled_name_hash: linked_sym.demangled_name_hash,
            })?;
        }
    }

    for (idx, updated) in replacements {
        obj.symbols.replace(idx, updated)?;
    }

    write_symbols_file(&symbols_path, &obj, Some(symbols_cache))?;
    log::info!("OK");
    Ok(())
}

struct ModuleState<'a> {
    obj: ObjInfo,
    size_data: Option<crate::analysis::x86::X86FunctionSizeData>,
    pe_header: Option<PeHeaderInfo>,
    config: &'a ModuleConfig,
    symbols_cache: Option<FileReadInfo>,
    splits_cache: Option<FileReadInfo>,
    dep: Vec<Utf8NativePathBuf>,
}

fn load_coff_module(
    config: &ModuleConfig,
    object_base: &ObjectBase,
) -> Result<(ObjInfo, Option<u32>, Option<PeHeaderInfo>, Utf8NativePathBuf)> {
    let object_path = object_base.join(&config.object);
    log::debug!("Loading {}", object_path);
    let (obj, image_base, pe_header) = {
        let mut file = object_base.open(&config.object)?;
        let data = file.map()?;
        if let Some(hash_str) = &config.hash {
            verify_hash(data, hash_str)?;
        }
        let pe_header = PeHeaderInfo::parse(data);
        let (mut obj, image_base) = process_coff(data, config.name())?;
        detect_pe_symbols(&mut obj, data)?;
        // Extract exestr comments declared as `type:comment` ranges in the
        // splits file's Sections block, re-emitted later as `.drectve` directives.
        if let Some(splits) = &config.splits {
            let regions = comment_regions_from_splits(&splits.to_native(), image_base)?;
            extract_comment_directives(data, &regions, &mut obj, config.name())?;
        }
        (obj, image_base, pe_header)
    };
    Ok((obj, image_base, pe_header, object_path))
}

/// Resolve `type:comment` entries in the splits file's Sections block to
/// `(file_offset, size)` ranges. Header padding maps 1:1, so the file offset is
/// `vaddr - image_base`.
fn comment_regions_from_splits(
    splits_path: &Utf8NativePath,
    image_base: Option<u32>,
) -> Result<Vec<(u32, u32, Option<String>)>> {
    let base = image_base.unwrap_or(0);
    Ok(read_comment_regions(splits_path)?
        .into_iter()
        .map(|(start, end, unit)| (start - base, end - start, unit))
        .collect())
}

/// cl points a vftable's deleting-destructor slot at the vector deleting
/// destructor `??_E…`, a weak external the linker resolves to the scalar
/// `??_G…` when nothing needs the vector form. The image only shows the `??_G`
/// address; where the symbols file names a `??_E` alias at that address, point
/// the slot back at it so the split vftable references what cl emitted.
fn retarget_vftable_deleting_destructors(obj: &mut ObjInfo) -> usize {
    let vftables: Vec<(SectionIndex, u64, u64)> = obj
        .symbols
        .iter()
        .filter(|(_, symbol)| symbol.name.starts_with("??_7") && symbol.size > 0)
        .filter_map(|(_, symbol)| {
            symbol.section.map(|section| (section, symbol.address, symbol.address + symbol.size))
        })
        .collect();
    let mut updates = vec![];
    for &(section, start, end) in &vftables {
        for (address, reloc) in obj.sections[section].relocations.range(start as u32..end as u32) {
            let target = &obj.symbols[reloc.target_symbol];
            let Some(rest) = target.name.strip_prefix("??_G") else { continue };
            // An alias at the target's own address; names alone may repeat.
            let alias = obj.symbols.for_name(&format!("??_E{rest}")).find(|(_, symbol)| {
                symbol.section == target.section && symbol.address == target.address
            });
            if let Some((alias, _)) = alias {
                updates.push((section, address, alias));
            }
        }
    }
    for &(section, address, alias) in &updates {
        if let Some(reloc) = obj.sections[section].relocations.at_mut(address) {
            reloc.target_symbol = alias;
        }
    }
    updates.len()
}

/// `fs:[0]` accesses inside verbatim library units, taken from the original
/// objects (see [`apply_except_list_relocations`]).
#[derive(Default)]
struct LibExceptList {
    /// Code ranges of the library units present in this image.
    ranges: Vec<(SectionIndex, u32, u32)>,
    /// Operand addresses the original objects relocate against `__except_list`.
    sites: std::collections::BTreeSet<(SectionIndex, u32)>,
    /// Whether a library object defines `__except_list` (LIBCMT's exsup.obj, as
    /// an absolute symbol). Without a definition the relocations cannot link.
    defined: bool,
}

/// Relocates exception-registration accesses (`mov eax, fs:[0]`,
/// `mov fs:[0], esp`) against `__except_list`, the absolute symbol cl emits for
/// them; the linked image only shows a 0 displacement. Skips operands that
/// already carry a relocation or are blocked by config. Inside verbatim library
/// units only the original object's relocations are restored: its assembly
/// (SEH helpers, `__asm` blocks) uses a plain 0. Does nothing unless one of the
/// module's library objects defines `__except_list`, so the result links.
fn apply_except_list_relocations(
    obj: &mut ObjInfo,
    sites: &[(SectionIndex, u32)],
    lib: &LibExceptList,
) -> Result<usize> {
    if !lib.defined {
        return Ok(0);
    }
    // Library code ranges are disjoint splits; sort once and binary-search.
    let mut ranges = lib.ranges.clone();
    ranges.sort_unstable();
    let in_lib = |section: SectionIndex, address: u32| {
        let i = ranges.partition_point(|&(sec, start, _)| (sec, start) <= (section, address));
        i > 0 && {
            let (sec, _, end) = ranges[i - 1];
            sec == section && address < end
        }
    };
    let mut target_symbol = None;
    let mut added = 0;
    for &(section, address) in sites.iter().collect::<std::collections::BTreeSet<_>>() {
        if obj.sections[section].relocations.contains(address)
            || obj
                .blocked_relocation_sources
                .contains(crate::analysis::cfa::SectionAddress::new(section, address))
        {
            continue;
        }
        if in_lib(section, address) && !lib.sites.contains(&(section, address)) {
            continue;
        }
        let symbol = match target_symbol {
            Some(symbol) => symbol,
            None => {
                let existing = obj.symbols.for_name("__except_list").next().map(|(index, _)| index);
                let symbol = match existing {
                    Some(index) => index,
                    None => obj.symbols.add_direct(ObjSymbol {
                        name: "__except_list".into(),
                        ..Default::default()
                    })?,
                };
                target_symbol = Some(symbol);
                symbol
            }
        };
        obj.sections[section].relocations.replace(
            address,
            crate::obj::ObjReloc {
                kind: ObjRelocKind::X86Abs32,
                target_symbol: symbol,
                addend: 0,
                module: None,
            },
        );
        added += 1;
    }
    Ok(added)
}

/// Import BSS sizes and pointer-storage evidence from a verbatim library object.
///
/// The object's symbol layout (sizes inferred as the gap to the next symbol in
/// each section) is mapped onto the main image at the unit's split ranges: the
/// matching main-image symbol is widened to the real size, and any placeholder
/// symbols dtk synthesized strictly inside that range are stripped. Interior
/// references then fold into `<symbol> + addend` (matching the verbatim object)
/// during relocation reconstruction, instead of pointing at per-element labels
/// the verbatim object never defines.
fn import_lib_object_sizes(
    obj: &mut ObjInfo,
    lib: &LibObjectConfig,
    dep: &mut Vec<Utf8NativePathBuf>,
    except_list: &mut LibExceptList,
) -> Result<()> {
    // Group this unit's splits by their emitted section name, carrying the main
    // image section index. The PE image has no `.bss`/`.CRT$*` sections of its
    // own — those are split renames inside `.data` — so match the object's
    // section names against the splits' emitted names, not physical sections.
    let mut unit_layout: std::collections::BTreeMap<String, Vec<(u32, u32, SectionIndex)>> =
        std::collections::BTreeMap::new();
    for (sec_idx, section) in obj.sections.iter() {
        for (addr, sp) in section.splits.iter() {
            if sp.unit != lib.unit {
                continue;
            }
            let name = sp.rename.clone().unwrap_or_else(|| section.name.clone());
            unit_layout.entry(name).or_default().push((addr, sp.end, sec_idx));
        }
    }
    // Skip units that aren't present in this image's splits (and so are never
    // linked — the prebuilt object may not even have been extracted).
    if unit_layout.is_empty() {
        return Ok(());
    }
    for ranges in unit_layout.values_mut() {
        ranges.sort_unstable_by_key(|&(a, _, _)| a);
    }
    // Claim the unit's code even if its object turns out to be unreadable: an
    // unknown object then gets no `__except_list` relocations rather than guesses.
    for &(start, end, section_index) in unit_layout.values().flatten() {
        if obj.sections[section_index].kind == crate::obj::ObjSectionKind::Code {
            except_list.ranges.push((section_index, start, end));
        }
    }

    let path = lib.object.to_native();
    let Ok(mut file) = open_file(&path, true) else {
        log::warn!("Verbatim object {} not found at {}, skipping size import", lib.unit, path);
        return Ok(());
    };
    let data = file.map()?;
    let (lib_obj, _) = process_coff(data, &lib.unit)?;
    // process_coff doesn't keep absolute vs undefined apart, so re-read only the
    // few objects that mention `__except_list` at all.
    if !except_list.defined && lib_obj.symbols.for_name("__except_list").next().is_some() {
        use object::{Object, ObjectSymbol, SymbolSection};
        let file = object::File::parse(data)?;
        except_list.defined = file.symbols().any(|symbol| {
            symbol.name() == Ok("__except_list") && symbol.section() == SymbolSection::Absolute
        });
    }
    dep.push(path);

    let mut size_updates: Vec<(SymbolIndex, u64)> = vec![];
    let mut strips: Vec<SymbolIndex> = vec![];
    let mut pointer_symbols = std::collections::BTreeSet::<SymbolIndex>::new();

    for (lib_sec_idx, lib_sec) in lib_obj.sections.iter() {
        let Some(layout) = unit_layout.get(&lib_sec.name) else { continue };
        let map_off = |off: u32| -> Option<(u32, u32, SectionIndex)> {
            let mut cursor = 0u32;
            for &(start, end, section_index) in layout {
                let span = end - start;
                if off < cursor + span {
                    return Some((start + (off - cursor), end, section_index));
                }
                cursor += span;
            }
            None
        };
        // The original object says which `fs:[0]` accesses are compiled code
        // (relocated against `__except_list`) and which are assembly (plain 0).
        if lib_sec.kind == crate::obj::ObjSectionKind::Code
            && lib_obj.sections.iter().filter(|(_, section)| section.name == lib_sec.name).count()
                == 1
        {
            for (off, reloc) in lib_sec.relocations.iter() {
                if lib_obj.symbols[reloc.target_symbol].name != "__except_list" {
                    continue;
                }
                if let Some((abs, _, section_index)) = map_off(off) {
                    except_list.sites.insert((section_index, abs));
                }
            }
        }
        if matches!(
            lib_sec.kind,
            crate::obj::ObjSectionKind::Data | crate::obj::ObjSectionKind::ReadOnlyData
        ) {
            // Initialized sections may contain folded COMDAT contributions.
            // Only use offsets when one original section maps to the complete
            // emitted range; otherwise pointer locations are ambiguous.
            if lib_obj.sections.iter().filter(|(_, section)| section.name == lib_sec.name).count()
                != 1
                || layout.iter().map(|&(start, end, _)| (end - start) as u64).sum::<u64>()
                    != lib_sec.size
            {
                continue;
            }
            let string_hints = layout
                .iter()
                .flat_map(|&(start, end, section_index)| {
                    obj.symbols.for_section_range(section_index, start..end)
                })
                .filter(|(_, symbol)| {
                    matches!(
                        symbol.data_kind,
                        ObjDataKind::String
                            | ObjDataKind::String16
                            | ObjDataKind::ShiftJIS
                            | ObjDataKind::StringTable
                            | ObjDataKind::String16Table
                            | ObjDataKind::ShiftJISTable
                    )
                })
                .collect_vec();
            // An original COFF relocation proves this field is pointer storage.
            // Discard string hints inferred from the address's ASCII-looking bytes
            // before the PE scanner uses those hints to suppress references.
            for (off, reloc) in lib_sec.relocations.iter() {
                if reloc.kind != ObjRelocKind::X86Abs32 {
                    continue;
                }
                let Some((abs, end, section_index)) = map_off(off) else { continue };
                if end - abs < 4 {
                    continue;
                }
                for &(idx, symbol) in &string_hints {
                    if symbol.section == Some(section_index)
                        && symbol.address <= abs as u64
                        && symbol.address + symbol.size > abs as u64
                    {
                        pointer_symbols.insert(idx);
                    }
                }
            }
        }
        // Only uninitialized data. Code sizes come from analysis (widening a
        // function across its fixed split boundary breaks split validation), and
        // initialized .data/.rdata are sized by dtk's own object/RTTI analysis —
        // importing there fights it and the symbol file never converges. BSS is
        // the case dtk can't size on its own, so interior array references turn
        // into placeholder labels the verbatim object never defines.
        if lib_sec.kind != crate::obj::ObjSectionKind::Bss {
            continue;
        }
        let sec_size = lib_sec.size as u32;
        // Object symbols in this section, by ascending offset (deduped).
        let mut offsets: Vec<u32> = lib_obj
            .symbols
            .for_section(lib_sec_idx)
            .filter(|(_, s)| !s.name.is_empty() && s.kind != ObjSymbolKind::Section)
            .map(|(_, s)| s.address as u32)
            .collect();
        offsets.sort_unstable();
        offsets.dedup();
        if offsets.is_empty() {
            continue;
        }

        // The unit's split ranges with this emitted section name concatenate (in
        // address order) to cover the object section's [0, sec_size) verbatim.
        for i in 0..offsets.len() {
            let off = offsets[i];
            let next = offsets.get(i + 1).copied().unwrap_or(sec_size);
            let Some((abs, split_end, _)) = map_off(off) else { continue };
            // Clamp to the containing split: a symbol never extends past its
            // split boundary (the gap to the next object symbol may straddle a
            // boundary into another unit's data).
            let size = ((next - off) as u64).min((split_end - abs) as u64);
            if size == 0 {
                continue;
            }
            // Look up by absolute address (the bss tail and `.CRT$*` slices have
            // no physical section of their own, so a section-scoped query would
            // miss them).
            for (a, idxs) in obj.symbols.indexes_for_range(abs..abs + size as u32) {
                for &idx in idxs {
                    let s = &obj.symbols[idx];
                    if s.kind == ObjSymbolKind::Section {
                        continue;
                    }
                    if a == abs {
                        if !s.flags.is_stripped() && s.size < size {
                            size_updates.push((idx, size));
                        }
                    } else {
                        // A placeholder strictly inside the real symbol's extent.
                        strips.push(idx);
                    }
                }
            }
        }
    }

    for idx in pointer_symbols {
        let mut sym = obj.symbols[idx].clone();
        sym.data_kind = ObjDataKind::Unknown;
        obj.symbols.replace(idx, sym)?;
    }
    for (idx, size) in size_updates {
        let mut sym = obj.symbols[idx].clone();
        sym.size = size;
        sym.size_known = true;
        obj.symbols.replace(idx, sym)?;
    }
    for idx in strips {
        let mut sym = obj.symbols[idx].clone();
        sym.flags = ObjSymbolFlagSet(sym.flags.0 | ObjSymbolFlags::Stripped);
        obj.symbols.replace(idx, sym)?;
    }
    Ok(())
}

type LoadAnalyzeCoffResult = (
    ObjInfo,
    crate::analysis::x86::X86FunctionSizeData,
    Option<PeHeaderInfo>,
    Vec<Utf8NativePathBuf>,
    Option<FileReadInfo>,
    Option<FileReadInfo>,
);

fn load_analyze_coff(
    config: &ProjectConfig,
    module_config: &ModuleConfig,
    object_base: &ObjectBase,
) -> Result<LoadAnalyzeCoffResult> {
    let (mut obj, image_base, pe_header, object_path) =
        load_coff_module(module_config, object_base)?;
    let mut dep = vec![object_path];

    info!("Loading and analyzing COFF/PE binary");

    // Apply the symbols file BEFORE analysis so every hand-named function
    // (and any from a prior split) becomes a seed for the recursive x86
    // disassembler. Functions reached only via indirect paths (function
    // pointers, callbacks) are never reached from the PE entry/export seeds;
    // without seeding them their bodies stay untraced and their outbound
    // CALL/JMP displacements are left raw (invisible to /OPT:REF). Seeding
    // lets the recursive pass walk each named function, mint + trace its
    // callees, and emit the cross-unit relocations.
    let symbols_cache = if let Some(symbols_path) = &module_config.symbols {
        let symbols_path = symbols_path.to_native();
        let cache = apply_symbols_file(&symbols_path, &mut obj)?;
        dep.push(symbols_path);
        cache
    } else {
        None
    };

    // Discover functions and rel32 relocations by scanning code.
    // Returns size data to be applied after RTTI runs.
    let size_data = analyze_x86_functions(&mut obj)?;

    // Apply x86 signatures for already-known symbols (entry point, named stubs).
    let sig_dir_buf: Option<Utf8NativePathBuf> =
        config.x86_signatures.as_ref().map(|p| p.to_native());
    apply_signatures_x86(&mut obj, sig_dir_buf.as_ref().map(|p| std::path::Path::new(p.as_str())))?;

    if let Some(map_path) = &module_config.map {
        let map_path = map_path.to_native();
        crate::util::map::apply_map_file(
            &map_path,
            &mut obj,
            config.common_start,
            config.mw_comment_version,
        )?;
        dep.push(map_path);
    }

    let splits_cache = if let Some(splits_path) = &module_config.splits {
        let splits_path = splits_path.to_native();
        let cache = apply_splits_file(&splits_path, &mut obj)?;
        dep.push(splits_path);
        cache
    } else {
        None
    };

    // Import authoritative symbol sizes from prebuilt verbatim library objects.
    // Runs after splits (so unit ranges are known) and before abs32
    // reconstruction (so interior references fold into the real symbol + addend
    // via for_relocation instead of dtk's per-element placeholder labels).
    let mut lib_except_list = LibExceptList::default();
    for lib in &module_config.lib_objects {
        import_lib_object_sizes(&mut obj, lib, &mut dep, &mut lib_except_list)?;
    }

    // Apply block relocations from config
    for reloc in &module_config.block_relocations {
        let end = reloc.end.as_ref().map(|end| end.resolve(&obj)).transpose()?;
        match (&reloc.source, &reloc.target) {
            (Some(_), Some(_)) => {
                bail!("Cannot specify both source and target for blocked relocation")
            }
            (Some(source), None) => {
                let start = source.resolve(&obj)?;
                obj.blocked_relocation_sources.insert(start, end.unwrap_or(start + 1));
            }
            (None, Some(target)) => {
                let start = target.resolve(&obj)?;
                obj.blocked_relocation_targets.insert(start, end.unwrap_or(start + 1));
            }
            (None, None) => bail!("Blocked relocation must specify either source or target"),
        }
    }

    obj.pe_common_symbols = module_config.common_symbols.iter().cloned().collect();
    obj.pe_add_references = module_config
        .add_references
        .iter()
        .map(|r| (r.unit.clone(), r.symbol.clone(), r.after.clone()))
        .collect();

    // Apply add_relocations from config
    for reloc in &module_config.add_relocations {
        let crate::analysis::cfa::SectionAddress { section, address } =
            reloc.source.resolve(&obj)?;
        let (target_symbol, _) = match obj.symbols.by_ref(&obj.sections, &reloc.target)? {
            Some(v) => v,
            None => {
                let symbol_index = obj.symbols.add_direct(crate::obj::ObjSymbol {
                    name: reloc.target.clone(),
                    demangled_name: cwdemangle::demangle(&reloc.target, &Default::default()),
                    ..Default::default()
                })?;
                (symbol_index, &obj.symbols[symbol_index])
            }
        };
        obj.sections[section].relocations.replace(
            address,
            crate::obj::ObjReloc {
                kind: reloc.kind,
                target_symbol,
                addend: reloc.addend,
                module: None,
            },
        );
    }

    // Exception-registration accesses (`mov eax, fs:[0]`) after add_relocations,
    // so a hand-written relocation at the same operand wins.
    let n =
        apply_except_list_relocations(&mut obj, &size_data.except_list_sites, &lib_except_list)?;
    debug!("Added {n} __except_list relocations");

    // Reconstruct abs32 relocations from the PE base relocation table. Done last
    // so that targets resolve against fully-sized symbols (from analysis and the
    // symbols file), keeping interior pointers as addends instead of new labels.
    if let Some(base) = image_base {
        apply_base_relocations(&mut obj, base)?;
    }
    let n = retarget_vftable_deleting_destructors(&mut obj);
    debug!("Retargeted {n} vftable slots to vector deleting destructors");

    // Reconcile relocations against C translation-unit scoping. Runs AFTER reloc
    // reconstruction so it also sees the abs32 data relocations recovered above.
    // A rel32/abs32 whose target can't be referenced across units — a file-local
    // (static) symbol, or an auto-generated name (fn_/lbl_/…) that a compiled
    // unit exports under its real source name rather than dtk's placeholder — is
    // dropped, leaving the original raw fixed-address word exactly as the
    // original linker resolved it. A verbatim unit's auto-label simply reverts to
    // its raw value; a compiled unit's would otherwise link as `undefined`.
    {
        // Only reconcile abs32 relocations that we *reconstructed* — i.e. for a
        // /FIXED image with no .reloc table. When a .reloc table is present (e.g.
        // the PE DLL modules) its abs32 relocations are authoritative and were
        // imported verbatim by apply_base_relocations; dropping any would change
        // the emitted base relocation table and break the byte match. rel32 is
        // always reconstructed from code, so it is reconciled regardless.
        let reconcile_abs = obj.pe_reloc_data.is_empty();
        // Unit name covering `addr` in `sec_idx`, if any split contains it.
        let unit_at = |obj: &ObjInfo, sec_idx: SectionIndex, addr: u32| -> Option<String> {
            obj.sections[sec_idx]
                .splits
                .for_range(..=addr)
                .next_back()
                .filter(|(_, split)| split.end > addr)
                .map(|(_, split)| split.unit.clone())
        };
        let mut to_remove: Vec<(SectionIndex, u32)> = Vec::new();
        for (sec_idx, section) in obj.sections.iter() {
            for (reloc_addr, reloc) in section.relocations.iter() {
                let kind_ok = reloc.kind == ObjRelocKind::X86Rel32
                    || (reconcile_abs && reloc.kind == ObjRelocKind::X86Abs32);
                if !kind_ok || reloc.target_symbol >= obj.symbols.count() {
                    continue;
                }
                let sym = &obj.symbols[reloc.target_symbol];
                if !sym.flags.is_local() && !is_auto_symbol(sym) {
                    continue;
                }
                let tgt_sec = match sym.section {
                    Some(s) => s,
                    None => continue,
                };
                if unit_at(&obj, sec_idx, reloc_addr) != unit_at(&obj, tgt_sec, sym.address as u32)
                {
                    to_remove.push((sec_idx, reloc_addr));
                }
            }
        }
        let dropped = to_remove.len();
        for (sec_idx, addr) in to_remove {
            obj.sections[sec_idx].relocations.remove(addr);
        }
        if dropped > 0 {
            info!(
                "{}: dropped {dropped} cross-unit relocation(s) to non-exportable targets",
                obj.name
            );
        }
    }

    Ok((obj, size_data, pe_header, dep, splits_cache, symbols_cache))
}

fn write_if_changed(path: &Utf8NativePath, contents: &[u8]) -> Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.is_file()) {
        let mut old_file = open_file(path, true)?;
        let old_data = old_file.map()?;
        if old_data.len() == contents.len() && xxh3_64(old_data) == xxh3_64(contents) {
            return Ok(());
        }
    }
    fs::write(path, contents).with_context(|| format!("Failed to write file '{path}'"))?;
    Ok(())
}

fn split_write_coff(
    module: &mut ModuleState,
    config: &ProjectConfig,
    out_dir: &Utf8NativePath,
    no_update: bool,
) -> Result<OutputModule> {
    // No relocation analysis for COFF (no PPC tracker)
    if !config.symbols_known && config.detect_objects {
        debug!("Detecting object boundaries");
        detect_objects(&mut module.obj)?;
    }

    if config.detect_strings {
        debug!("Detecting strings");
        detect_strings(&mut module.obj)?;
    }

    detect_rtti(&mut module.obj)?;

    // Apply function sizes now that all symbol-discovery passes have run.
    // Stash the abs32 candidates first; they are resolved into relocations later,
    // once sizes and splits are final (see resolve_abs32_candidates below).
    let abs32_candidates =
        module.size_data.as_ref().map(|d| d.abs32_candidates.clone()).unwrap_or_default();
    let abs32_immediates =
        module.size_data.as_ref().map(|d| d.abs32_immediates.clone()).unwrap_or_default();
    if let Some(size_data) = module.size_data.take() {
        compute_x86_function_sizes(&mut module.obj, size_data)?;
    }

    // Post-analysis signature scan: check all functions against the sig dir.
    let sig_dir_buf: Option<Utf8NativePathBuf> =
        config.x86_signatures.as_ref().map(|p| p.to_native());
    apply_signatures_post_x86(
        &mut module.obj,
        sig_dir_buf.as_ref().map(|p| std::path::Path::new(p.as_str())),
    )?;

    // Assign generated names to any unnamed symbols. Unnamed symbols (common in
    // stripped DLLs) would otherwise be written to the symbols file with an empty
    // left-hand side (" = .text:0x...;"), which fails to parse on reload.
    {
        let module_id = module.obj.module_id;
        let mut renames: Vec<(SymbolIndex, String)> = Vec::new();
        for (idx, sym) in module.obj.symbols.iter() {
            if sym.kind == ObjSymbolKind::Section || !sym.name.is_empty() {
                continue;
            }
            let prefix = if sym.kind == ObjSymbolKind::Function { "fn" } else { "lbl" };
            renames.push((idx, create_auto_symbol_name(prefix, module_id, sym.address as u32)));
        }
        for (idx, new_name) in renames {
            let mut sym = module.obj.symbols[idx].clone();
            sym.name = new_name;
            module.obj.symbols.replace(idx, sym)?;
        }
    }

    // Deduplicate symbol names before creating function splits.
    // Two identical functions (e.g. CRT statics) or COMDAT-folded RTTI data
    // can end up with the same name at different addresses.  Keep the first
    // occurrence and rename duplicates so each split object has unique symbol
    // names (the splitter also needs this for local data symbols, otherwise a
    // duplicate name at an unaligned address forces an impossible split).
    // Relocations use symbol indices, so the renamed symbol is still reachable
    // from all callers.
    //
    // This must run BEFORE create_function_splits so that split units use the
    // already-deduplicated names.  If it ran after, two split ranges would be
    // assigned to the same unit (creating two .text sections in one object)
    // and the renamed unit would be missing from the link order.
    {
        use std::collections::{BTreeSet, HashMap, HashSet};
        // Local symbols that some *other* unit references. Only these get globalized
        // by split_obj, so only these can collide at link; a local referenced solely
        // from its own unit stays local and may safely share a name with the copy in
        // another unit. A static defined in a widely included header (each including
        // unit gets its own private copy) is exactly that case.
        let cross_unit_refs: HashSet<SymbolIndex> = {
            let obj = &module.obj;
            let unit_at = |sec_idx: SectionIndex, addr: u32| -> Option<&str> {
                obj.sections[sec_idx]
                    .splits
                    .for_range(..=addr)
                    .next_back()
                    .filter(|(_, split)| split.end > addr)
                    .map(|(_, split)| split.unit.as_str())
            };
            let mut set = HashSet::new();
            for (sec_idx, section) in obj.sections.iter() {
                for (reloc_addr, reloc) in section.relocations.iter() {
                    if reloc.target_symbol >= obj.symbols.count() {
                        continue;
                    }
                    let sym = &obj.symbols[reloc.target_symbol];
                    let Some(tgt_sec) = sym.section else { continue };
                    let (Some(from), Some(to)) =
                        (unit_at(sec_idx, reloc_addr), unit_at(tgt_sec, sym.address as u32))
                    else {
                        continue;
                    };
                    if from != to {
                        set.insert(reloc.target_symbol);
                    }
                }
            }
            set
        };
        // name -> all (idx, address) occurrences, so a name with multiple distinct
        // addresses can be resolved with a full view (not just first-seen order).
        let mut groups: HashMap<String, Vec<(u32, u64)>> = HashMap::new();
        for (idx, sym) in module.obj.symbols.iter() {
            if sym.kind == ObjSymbolKind::Section || sym.name.is_empty() {
                continue;
            }
            groups.entry(sym.name.clone()).or_default().push((idx, sym.address));
        }
        let mut renames: Vec<(u32, String)> = Vec::new();
        for occ in groups.values() {
            let distinct: BTreeSet<u64> = occ.iter().map(|&(_, a)| a).collect();
            if distinct.len() < 2 {
                continue;
            }
            let lowest = *distinct.iter().next().unwrap();
            for &(idx, addr) in occ {
                let sym = &module.obj.symbols[idx];
                let local = sym.flags.0.contains(ObjSymbolFlags::NoExport)
                    || sym.flags.0.contains(ObjSymbolFlags::Local);
                // Local duplicates (base image and modules alike):
                //   Functions/labels get their own function splits and the
                //     globalize pass renames any cross-unit reference to
                //     <name>_<addr>, so duplicate names never collide. Keep them
                //     (this also preserves hand-applied labels on CRT statics that
                //     legitimately appear at several addresses).
                //   Data is gap-split: an unaligned duplicate name forces an
                //     impossible split, so only an aligned occurrence can be kept.
                //     Globalizing is what makes a duplicate fatal — an isolated unit
                //     re-emits the symbol as a plain global and lld then sees two of
                //     them — but split_obj only globalizes locals that another unit
                //     references. A local nothing else refers to stays local, so
                //     duplicates of it are fine (a static in a widely included header
                //     gives every including unit its own copy of the same name).
                // Exported names keep the lowest-address occurrence and rename the
                // rest. Modules follow the same rules: every unit of a DLL has its
                // own copies of header statics and of its `_$E`/`_$S` initializers.
                let keep = if local {
                    if sym.kind != ObjSymbolKind::Object {
                        true
                    } else if config.globalize_symbols && cross_unit_refs.contains(&idx) {
                        addr == lowest
                    } else {
                        addr & 3 == 0
                    }
                } else {
                    addr == lowest
                };
                if keep {
                    continue;
                }
                let prefix = if sym.kind == ObjSymbolKind::Object { "data" } else { "fn" };
                let generated = format!("{prefix}_{:#010x}", addr);
                log::warn!(
                    "Duplicate {} name '{}' at {:#010X}; renaming to '{generated}'",
                    prefix,
                    sym.name,
                    addr,
                );
                renames.push((idx, generated));
            }
        }
        for (idx, new_name) in renames {
            let mut sym = module.obj.symbols[idx].clone();
            sym.name = new_name;
            sym.demangled_name = None;
            module.obj.symbols.replace(idx, sym)?;
        }
    }

    // Convert Function-kind symbols into per-function splits (mirrors DOL Tracker behaviour)
    if !config.symbols_known {
        debug!("Creating function splits");
        create_function_splits(&mut module.obj)?;
    }

    debug!("Adjusting splits");
    update_splits(&mut module.obj, config.common_start, config.fill_gaps)?;

    if !no_update {
        debug!("Writing configuration");
        if let Some(symbols_path) = &module.config.symbols {
            write_symbols_file(&symbols_path.to_native(), &module.obj, module.symbols_cache)?;
        }
        if let Some(splits_path) = &module.config.splits {
            write_splits_file(&splits_path.to_native(), &module.obj, false, module.splits_cache)?;
        }
    }

    // Resolve abs32 candidates into relocations now that sizes and splits are
    // final and the symbols/splits files are already written. Emitting here keeps
    // these relocations entirely out of the persisted configuration, so they
    // cannot perturb the size analysis on the next run (the split stays a fixed
    // point) while still appearing in the emitted objects.
    if !abs32_candidates.is_empty() {
        let n = crate::analysis::x86::resolve_abs32_candidates(
            &mut module.obj,
            &abs32_candidates,
            &abs32_immediates,
        )?;
        debug!("Resolved {n} abs32 relocations from {} candidates", abs32_candidates.len());
    }

    debug!("Splitting {} objects", module.obj.link_order.len());
    let module_name = module.config.name().to_string();
    let mut split_objs =
        split_obj(&module.obj, Some(module_name.as_str()), config.globalize_symbols)?;
    if module.config.generate_exports {
        export_from_objects(&module.obj, &mut split_objs)?;
    }

    debug!("Writing object files");
    DirBuilder::new()
        .recursive(true)
        .create(out_dir)
        .with_context(|| format!("Failed to create out dir '{out_dir}'"))?;
    let obj_dir = out_dir.join("obj");

    let entry = if module.obj.kind == ObjKind::Executable {
        module.obj.entry.and_then(|e| {
            let (section_index, _) = module.obj.sections.at_address(e as u32).ok()?;
            let symbols =
                module.obj.symbols.at_section_address(section_index, e as u32).collect_vec();
            best_match_for_reloc(symbols, ObjRelocKind::Absolute).map(|(_, s)| s.name.clone())
        })
    } else {
        None
    };

    let mut out_config = OutputModule {
        name: module_name,
        module_id: module.obj.module_id,
        ldscript: out_dir.join("args.rsp").to_unix(),
        units: Vec::with_capacity(split_objs.len()),
        entry,
        extract: Vec::with_capacity(module.config.extract.len()),
        pe_metadata: module.obj.pe_metadata.clone(),
    };

    // Serialize all split objects in parallel (CPU-bound), then write serially.
    let serialized: Vec<Result<Vec<u8>>> = split_objs
        .par_iter()
        .map(|split_obj| {
            write_coff(
                split_obj,
                config.export_all,
                config.function_sections,
                config.function_comdat,
            )
        })
        .collect();

    // Serial bookkeeping (path dedup, unit order, directory creation), then write
    // the objects in parallel — writing 18k+ files dominates the split otherwise.
    let mut object_paths = BTreeMap::new();
    let mut created_dirs = HashSet::new();
    let mut pending_writes: Vec<(Utf8NativePathBuf, Vec<u8>)> =
        Vec::with_capacity(split_objs.len());
    for ((unit, split_obj), out_obj) in
        module.obj.link_order.iter().zip(&split_objs).zip(serialized)
    {
        let out_obj = out_obj?;
        let obj_path = obj_path_for_unit(&unit.name);
        let out_path = obj_dir.join(&obj_path);
        if let Some(existing) = object_paths.insert(obj_path, unit) {
            bail!(
                "Duplicate object path: {} and {} both resolve to {}",
                existing.name,
                unit.name,
                out_path,
            );
        }
        out_config.units.push(OutputUnit {
            object: out_path.to_unix(),
            name: unit.name.clone(),
            autogenerated: unit.autogenerated,
            code_size: split_obj.code_size(),
            data_size: split_obj.data_size(),
            import_library: split_obj.pe_import_library.clone(),
            linker_made: split_obj.pe_linker_made,
        });
        if let Some(parent) = out_path.parent() {
            if created_dirs.insert(parent.to_owned()) {
                DirBuilder::new().recursive(true).create(parent)?;
            }
        }
        pending_writes.push((out_path, out_obj));
    }

    // Comments attributed to a unit are emitted into that unit's object by
    // write_coff. Unattributed comments go in a shared `.drectve`-only object,
    // appended to the link order so it lands in objs.rsp.
    let unattributed: Vec<&[u8]> = module
        .obj
        .pe_comment_directives
        .iter()
        .filter(|(unit, _)| unit.is_none())
        .map(|(_, bytes)| bytes.as_slice())
        .collect();
    if let Some(comment_obj) = crate::util::coff::write_coff_comments(&unattributed)? {
        let unit_name = "auto_comments".to_string();
        let obj_path = obj_path_for_unit(&unit_name);
        let out_path = obj_dir.join(&obj_path);
        if object_paths.contains_key(&obj_path) {
            bail!("Comment object path {} collides with an existing unit", out_path);
        }
        if let Some(parent) = out_path.parent() {
            if created_dirs.insert(parent.to_owned()) {
                DirBuilder::new().recursive(true).create(parent)?;
            }
        }
        // Link the shared comment object first: its comments sit at the lowest
        // header addresses (before any code), so a comment-aware linker embeds
        // them ahead of any per-unit `.drectve`, preserving header address order.
        out_config.units.insert(
            0,
            OutputUnit {
                object: out_path.to_unix(),
                name: unit_name.clone(),
                autogenerated: true,
                code_size: 0,
                data_size: 0,
                import_library: None,
                linker_made: false,
            },
        );
        module.obj.link_order.insert(
            0,
            crate::obj::ObjUnit {
                name: unit_name,
                autogenerated: true,
                comment_version: None,
                order: None,
            },
        );
        pending_writes.push((out_path, comment_obj));
    }

    pending_writes.par_iter().try_for_each(|(path, data)| write_if_changed(path, data))?;

    // Generate args.rsp (flags) and objs.rsp (object file list)
    let force_includes = module.config.force_active.clone();
    let out_dir_path = out_config.ldscript.parent().unwrap();
    let obj_dir = out_dir_path.join("obj").with_unix_encoding();
    let pe_default = PeHeaderInfo::default();
    let pe = module.pe_header.as_ref().unwrap_or(&pe_default);

    let args_string = generate_args_rsp(&module.obj, pe, &force_includes, config.dead_strip)?;
    let args_path = out_config.ldscript.to_native();
    write_if_changed(&args_path, args_string.as_bytes())?;

    let objs_string = generate_objs_rsp(&module.obj, &obj_dir)?;
    let objs_path = out_dir_path.join("objs.rsp").to_native();
    write_if_changed(&objs_path, objs_string.as_bytes())?;

    Ok(out_config)
}

fn split(args: SplitArgs) -> Result<()> {
    if let Some(jobs) = args.jobs {
        rayon::ThreadPoolBuilder::new().num_threads(jobs).build_global()?;
    }

    let command_start = Instant::now();
    info!("Loading {}", args.config);
    let mut config: ProjectConfig = {
        let mut config_file = open_file(&args.config, true)?;
        serde_yaml::from_reader(config_file.as_mut())?
    };

    let mut object_base = find_object_base(&config)?;
    if config.extract_objects && matches!(object_base, ObjectBase::Vfs(..)) {
        // For COFF, just resolve to directory base
        let target_dir = match &config.object_base {
            Some(p) => p.to_native(),
            None => bail!("No object base specified for VFS extraction"),
        };
        object_base = ObjectBase::Directory(target_dir);
    }

    if let Some(hash_str) = &config.base.hash {
        let mut file = object_base.open(&config.base.object)?;
        let data = file.map()?;
        verify_hash(data, hash_str)?;
    } else {
        let mut file = object_base.open(&config.base.object)?;
        let mut data = file.map()?;
        config.base.hash = Some(file_sha1_string(&mut data)?);
    }

    // Verify (or compute) the hash of each module (DLL). Done before any
    // immutable borrow of `config` below, since this mutates `config.modules`.
    for module_config in config.modules.iter_mut() {
        if let Some(hash_str) = &module_config.hash {
            let mut file = object_base.open(&module_config.object)?;
            let data = file.map()?;
            verify_hash(data, hash_str)?;
        } else {
            let mut file = object_base.open(&module_config.object)?;
            let mut data = file.map()?;
            module_config.hash = Some(file_sha1_string(&mut data)?);
        }
    }

    let out_config_path = args.out_dir.join("config.json");
    let mut dep = DepFile::new(out_config_path.clone());

    let start = Instant::now();
    let (obj, size_data, pe_header, obj_dep, splits_cache, symbols_cache) =
        load_analyze_coff(&config, &config.base, &object_base)
            .with_context(|| format!("While loading '{}'", config.base.file_name()))?;
    dep.extend(obj_dep);

    let function_count = obj.symbols.by_kind(crate::obj::ObjSymbolKind::Function).count();
    let duration = start.elapsed();
    info!(
        "Analysis completed in {}.{:03}s (found {} functions)",
        duration.as_secs(),
        duration.subsec_millis(),
        function_count
    );

    // Create output directories
    DirBuilder::new().recursive(true).create(&args.out_dir)?;
    touch(&args.out_dir)?;
    let include_dir = args.out_dir.join("include");
    DirBuilder::new().recursive(true).create(&include_dir)?;
    fs::write(include_dir.join("macros.inc"), include_str!("../../assets/macros.inc"))?;

    info!("Splitting objects");
    let start = Instant::now();
    let mut module = ModuleState {
        obj,
        size_data: Some(size_data),
        pe_header,
        config: &config.base,
        symbols_cache,
        splits_cache,
        dep: Default::default(),
    };

    let out_module = split_write_coff(&mut module, &config, &args.out_dir, args.no_update)
        .with_context(|| format!("While processing '{}'", config.base.file_name()))?;

    let mut object_count = out_module.units.len();

    // Process each module (DLL) independently. Unlike REL modules, PE DLLs are
    // self-contained images that resolve cross-module references through their
    // own import/export tables, so no cross-module relocation analysis is
    // needed here. Each module is split into its own subdirectory.
    let mut out_modules: Vec<OutputModule> = Vec::with_capacity(config.modules.len());
    for (idx, module_config) in config.modules.iter().enumerate() {
        let (obj, size_data, pe_header, obj_dep, splits_cache, symbols_cache) =
            load_analyze_coff(&config, module_config, &object_base)
                .with_context(|| format!("While loading '{}'", module_config.file_name()))?;
        dep.extend(obj_dep);

        let mut module_state = ModuleState {
            obj,
            size_data: Some(size_data),
            pe_header,
            config: module_config,
            symbols_cache,
            splits_cache,
            dep: Default::default(),
        };
        // Assign a sequential module ID (the base is 0).
        module_state.obj.module_id = (idx + 1) as u32;

        let module_out_dir = args.out_dir.join(module_config.name());
        let out_mod = split_write_coff(&mut module_state, &config, &module_out_dir, args.no_update)
            .with_context(|| format!("While processing '{}'", module_config.file_name()))?;
        dep.extend(std::mem::take(&mut module_state.dep));

        object_count += out_mod.units.len();
        out_modules.push(out_mod);
    }

    let duration = start.elapsed();
    info!(
        "Splitting completed in {}.{:03}s (wrote {} objects)",
        duration.as_secs(),
        duration.subsec_millis(),
        object_count
    );

    // Each module links independently against the base; emit one link per
    // module plus the base-only link.
    let mut links = vec![OutputLink { modules: vec![config.base.name().to_string()] }];
    for module_config in config.modules.iter() {
        links.push(OutputLink {
            modules: vec![config.base.name().to_string(), module_config.name().to_string()],
        });
    }

    let out_config = OutputConfig {
        version: env!("CARGO_PKG_VERSION").to_string(),
        base: out_module,
        modules: out_modules,
        links,
    };

    // Write config.json only if content changed, to avoid triggering configure cycles
    {
        let mut buf = Vec::new();
        serde_json::to_writer_pretty(&mut buf, &out_config)?;
        let need_write = fs::read(&out_config_path)
            .map(|existing| xxh3_64(&existing) != xxh3_64(&buf))
            .unwrap_or(true);
        if need_write {
            fs::write(&out_config_path, &buf)?;
        }
    }

    // Write dep file
    dep.extend(module.dep);
    {
        let dep_path = args.out_dir.join("dep");
        let mut dep_file = buf_writer(&dep_path)?;
        dep.write(&mut dep_file)?;
        dep_file.flush()?;
    }

    let duration = command_start.elapsed();
    info!("Total time: {}.{:03}s", duration.as_secs(), duration.subsec_millis());
    Ok(())
}

#[cfg(test)]
mod lib_pointer_tests {
    use super::*;
    use crate::obj::{
        ObjArchitecture, ObjReloc, ObjRelocations, ObjSection, ObjSectionKind, ObjSplit, ObjSplits,
    };

    #[test]
    fn original_library_relocations_correct_string_hints_only_with_a_complete_layout() {
        let pointer = ObjSymbol {
            name: "pointer".into(),
            section: Some(0),
            size: 4,
            size_known: true,
            kind: ObjSymbolKind::Object,
            flags: ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ..Default::default()
        };
        let callback = ObjSymbol {
            name: "callback".into(),
            kind: ObjSymbolKind::Function,
            flags: ObjSymbolFlagSet(ObjSymbolFlags::Global.into()),
            ..Default::default()
        };
        let data = ObjSection {
            name: ".data".into(),
            kind: ObjSectionKind::Data,
            address: 0,
            size: 4,
            data: vec![0; 4],
            align: 4,
            elf_index: 0,
            virtual_address: None,
            file_offset: 0,
            section_known: true,
            splits: ObjSplits::default(),
            sub_regions: vec![],
            relocations: ObjRelocations::new(vec![(
                0,
                ObjReloc {
                    kind: ObjRelocKind::X86Abs32,
                    target_symbol: 1,
                    addend: 0,
                    module: None,
                },
            )])
            .unwrap(),
        };
        let lib = ObjInfo::new(
            ObjKind::Relocatable,
            ObjArchitecture::X86,
            "fixture".into(),
            vec![pointer, callback],
            vec![data],
        );
        let path = std::env::temp_dir().join(format!("dtk-lib-pointer-{}.obj", std::process::id()));
        fs::write(&path, crate::util::coff::write_coff(&lib, true, false, false).unwrap()).unwrap();
        let config = LibObjectConfig {
            unit: "lib/fixture.obj".into(),
            object: path.to_str().unwrap().replace('\\', "/").into(),
        };

        for complete in [true, false] {
            let mut pointer = lib.symbols[0].clone();
            pointer.address = 0x00600000;
            pointer.data_kind = ObjDataKind::String;
            let mut section = lib.sections[0].clone();
            section.address = 0x00600000;
            section.relocations = ObjRelocations::default();
            section.splits.push(
                0x00600000,
                ObjSplit {
                    unit: config.unit.clone(),
                    end: 0x00600000 + if complete { 4 } else { 8 },
                    align: Some(4),
                    common: false,
                    autogenerated: false,
                    skip: false,
                    rename: None,
                },
            );
            let mut image = ObjInfo::new(
                ObjKind::Executable,
                ObjArchitecture::X86,
                "image".into(),
                vec![pointer],
                vec![section],
            );
            import_lib_object_sizes(
                &mut image,
                &config,
                &mut vec![],
                &mut LibExceptList::default(),
            )
            .unwrap();
            assert_eq!(
                image.symbols[0].data_kind,
                if complete { ObjDataKind::Unknown } else { ObjDataKind::String }
            );
        }
        fs::remove_file(path).unwrap();
    }
}
