use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::Result;
use flagset::Flags as _;
use iced_x86::{
    Code, ConstantOffsets, Decoder, DecoderOptions, FlowControl, Instruction,
    InstructionInfoFactory, MemorySize, Mnemonic, OpAccess, OpKind, Register,
};

use crate::{
    analysis::cfa::SectionAddress,
    obj::{
        ObjInfo, ObjReloc, ObjRelocKind, ObjSectionKind, ObjSymbol, ObjSymbolFlagSet,
        ObjSymbolFlags, ObjSymbolKind, SectionIndex, SymbolIndex,
    },
};

/// Data produced by [`analyze_x86_functions`] that is needed by the deferred
/// size pass [`compute_x86_function_sizes`].  Keep opaque — callers just
/// thread it through.
pub struct X86FunctionSizeData {
    /// (section, fn_va) → raw (uncapped) instruction-end VA from phase-1 disassembly.
    fn_raw_ends: BTreeMap<(SectionIndex, u32), u32>,
    /// (section, fn_va) → VAs of jump tables referenced by indirect JMPs in that function.
    fn_tables: BTreeMap<(SectionIndex, u32), Vec<u32>>,
    /// Snapshot of code sections (idx, base, data).
    code_snap: Vec<(SectionIndex, u64, Vec<u8>)>,
    /// Candidate abs32 references (src_section, operand_va, target_va) found in
    /// instruction immediate/displacement operands during phase-1. Resolved into
    /// relocations *after* the size passes (see `resolve_abs32_candidates`), so
    /// the volatile guessed sizes they depend on are finalized first and the
    /// split is idempotent.
    pub abs32_candidates: Vec<(SectionIndex, u32, u32)>,
    /// The candidates that are instruction immediates (src_section, operand_va), as opposed
    /// to memory displacements.
    pub abs32_immediates: BTreeSet<(SectionIndex, u32)>,
    /// Operand VAs of exception-registration accesses (`mov eax, fs:[0]`,
    /// `mov fs:[0], esp`). cl emits these against the absolute symbol
    /// `__except_list`; the linked image only shows a 0 displacement.
    pub except_list_sites: Vec<(SectionIndex, u32)>,
}

/// Recursively disassemble all reachable code in `obj` starting from every
/// known function entry point, discovering new entries via CALL targets and
/// recording [`ObjRelocKind::X86Rel32`] relocations only for cross-function
/// references (CALLs and tail-call JMPs).
///
/// Within-function branches (Jcc, internal JMP) are followed for control-flow
/// coverage but produce no relocations and no label symbols — their relative
/// displacements are self-contained within the same output `.obj`.
///
/// A second pass scans all non-code sections for 4-byte-aligned pointer slots
/// whose values point into `.text`. Candidates are accepted only if they were
/// not already decoded as interior (non-entry) instruction addresses in phase 1,
/// and if they decode as a valid instruction.
///
/// Returns [`X86FunctionSizeData`] that must be passed to
/// [`compute_x86_function_sizes`] **after** all other symbol-discovery passes
/// (e.g. RTTI) have run, so that size caps account for every function entry.
pub fn analyze_x86_functions(obj: &mut ObjInfo) -> Result<X86FunctionSizeData> {
    // Snapshot code sections first so we can resolve VAs to (section, offset) pairs
    // during seeding.  COFF .obj relocatables set all section addresses to 0, so we
    // track (section_index, va) pairs throughout — not bare VAs — to avoid conflating
    // functions that live in different COMDAT sections at the same offset.
    let code_snap: Vec<(SectionIndex, u64, Vec<u8>)> = obj
        .sections
        .iter()
        .filter(|(_, s)| s.kind == ObjSectionKind::Code && !s.data.is_empty())
        .map(|(idx, s)| (idx, s.address, s.data.clone()))
        .collect();

    // Snapshot non-code, non-BSS sections for the function-pointer sweep.
    let data_snap: Vec<(u64, Vec<u8>)> = obj
        .sections
        .iter()
        .filter(|(_, s)| {
            s.kind != ObjSectionKind::Code && s.kind != ObjSectionKind::Bss && !s.data.is_empty()
        })
        .map(|(_, s)| (s.address, s.data.clone()))
        .collect();

    let find_code = |va: u32| -> Option<(SectionIndex, usize)> {
        code_snap.iter().find_map(|(idx, base, data)| {
            let off = (va as u64).checked_sub(*base)? as usize;
            if off < data.len() { Some((*idx, off)) } else { None }
        })
    };

    let snap_for_section = |sec_idx: SectionIndex| -> Option<(u64, &[u8])> {
        code_snap
            .iter()
            .find(|(idx, _, _)| *idx == sec_idx)
            .map(|(_, base, data)| (*base, data.as_slice()))
    };

    // `pending` stores (section_index, va) pairs.  Using the section index as part
    // of the key ensures that two functions in different sections at the same VA
    // (the common case for COFF COMDAT .obj files where every section starts at 0)
    // are treated as distinct worklist entries and both get disassembled.
    let mut pending: BTreeSet<(SectionIndex, u32)> = BTreeSet::new();

    let enqueue = |key: (SectionIndex, u32), pending: &mut BTreeSet<(SectionIndex, u32)>| {
        pending.insert(key);
    };

    // Seed worklist: PE entry point + any Function symbols already known.
    if let Some(entry_va) = obj.entry {
        if let Some((sec_idx, _)) = find_code(entry_va as u32) {
            enqueue((sec_idx, entry_va as u32), &mut pending);
        }
    }
    for (_, sym) in obj.symbols.iter() {
        if sym.kind == ObjSymbolKind::Function {
            if let Some(sec_idx) = sym.section {
                enqueue((sec_idx, sym.address as u32), &mut pending);
            }
        }
    }

    // Snapshot of pre-existing relocation addresses (from COFF .obj loading).
    // Keyed by (section, va) so that two sections at offset 0 don't share entries.
    // For Relocatable objects, displacement bytes at these sites are unresolved
    // placeholders — the computed branch targets must not be trusted.
    let coff_reloc_sites: BTreeSet<(SectionIndex, u32)> =
        if obj.kind == crate::obj::ObjKind::Relocatable {
            obj.sections
                .iter()
                .filter(|(_, s)| s.kind == ObjSectionKind::Code)
                .flat_map(|(sec_idx, s)| s.relocations.iter().map(move |(addr, _)| (sec_idx, addr)))
                .collect()
        } else {
            BTreeSet::new()
        };

    // Instruction spans decoded in phase 1: (section, start_va) → exclusive end VA.
    // Keyed by section so spans from one section don't shadow another section's
    // addresses at the same offset.
    let mut decoded_spans: BTreeMap<(SectionIndex, u32), u32> = BTreeMap::new();

    // Uncapped function sizes: (section, fn_va) → raw instruction-end VA.
    // Capping against the next function start is deferred to
    // compute_x86_function_sizes, which runs after RTTI adds its own entries.
    let mut fn_raw_ends: BTreeMap<(SectionIndex, u32), u32> = BTreeMap::new();
    // Jump-table VAs per function for the deferred size pass.
    let mut fn_tables: BTreeMap<(SectionIndex, u32), Vec<u32>> = BTreeMap::new();

    let mut fn_new_count = 0u32;
    let mut rel_count = 0u32;
    // Abs32 references are only *collected* here; resolution to relocations is
    // deferred until after the size passes (see resolve_abs32_candidates).
    let mut abs32_candidates: Vec<(SectionIndex, u32, u32)> = Vec::new();
    let mut abs32_immediates: BTreeSet<(SectionIndex, u32)> = BTreeSet::new();
    let mut except_list_sites: Vec<(SectionIndex, u32)> = Vec::new();
    let mut data_scanned = false;

    // Image address bounds, for a cheap reject of immediates that can't be a
    // pointer (small integer constants, flags) before the section/symbol lookups.
    let (img_lo, img_hi) = {
        let mut lo = u32::MAX;
        let mut hi = 0u32;
        for (_, s) in obj.sections.iter() {
            lo = lo.min(s.address as u32);
            hi = hi.max((s.address + s.size) as u32);
        }
        (lo, hi)
    };

    loop {
        if let Some((fn_sec_idx, fn_va)) = pending.pop_first() {
            // A phase-2 candidate may have been enqueued before we knew its
            // address fell inside another function's instruction span.  Skip it
            // now that decoded_spans is more complete.
            if is_within_decoded_span(fn_sec_idx, fn_va, &decoded_spans) {
                continue;
            }

            // Likewise skip an address that falls strictly inside the body of a
            // size-known function (e.g. a data-section pointer into the middle of
            // a known function). Minting a sub-entry here would split that
            // function and conflict with its declared size.
            if inside_known_function(obj, fn_sec_idx, fn_va) {
                continue;
            }

            // Ensure a Function symbol exists at this entry.
            if obj
                .symbols
                .kind_at_section_address(fn_sec_idx, fn_va, ObjSymbolKind::Function)?
                .is_none()
            {
                obj.symbols.add_direct(ObjSymbol {
                    name: format!("fn_{:08X}", fn_va),
                    address: fn_va as u64,
                    section: Some(fn_sec_idx),
                    kind: ObjSymbolKind::Function,
                    flags: ObjSymbolFlagSet(ObjSymbolFlags::none()),
                    ..Default::default()
                })?;
                fn_new_count += 1;
            }

            // Hoist the section data lookup for this function so that all instruction
            // decoding uses fn_sec_idx's bytes — not whichever section find_code(pc)
            // happens to return first (which can be the wrong section when multiple
            // COMDAT sections share the same base VA of 0).
            let (fn_base, fn_data) = match snap_for_section(fn_sec_idx) {
                Some(v) => v,
                None => continue,
            };

            // Recursively disassemble the function body.
            let mut visited: BTreeSet<u32> = BTreeSet::new();
            let mut flow: VecDeque<u32> = VecDeque::new();
            // VAs of jump tables referenced by indirect JMPs in this function.
            // Used after the loop to extend the function's size over embedded tables.
            let mut potential_tables: Vec<u32> = Vec::new();
            let mut switches = SwitchTracker::default();
            flow.push_back(fn_va);

            // Once the flow runs dry, recover the jump tables whose bounds are now
            // known; their case blocks continue the trace.
            while let Some(pc) = flow.pop_front().or_else(|| {
                switches.recover(
                    fn_base,
                    fn_data,
                    fn_sec_idx,
                    fn_va,
                    &mut abs32_candidates,
                    &mut decoded_spans,
                    &mut flow,
                );
                flow.pop_front()
            }) {
                if !visited.insert(pc) {
                    continue;
                }

                // Decode from this function's own section.  Using find_code(pc) would
                // return the wrong section for functions in COMDAT sections that share
                // the same base VA as another section (the COFF .obj case where every
                // section starts at 0).
                let off = match (pc as u64).checked_sub(fn_base).map(|o| o as usize) {
                    Some(o) if o < fn_data.len() => o,
                    _ => continue,
                };
                // sec_idx for this instruction is fn_sec_idx.
                let sec_idx = fn_sec_idx;

                let mut decoder =
                    Decoder::with_ip(32, &fn_data[off..], pc as u64, DecoderOptions::NONE);
                let mut instr = Instruction::default();
                decoder.decode_out(&mut instr);
                if instr.is_invalid() {
                    continue;
                }
                decoded_spans.insert((fn_sec_idx, pc), pc + instr.len() as u32);

                // Recover abs32 references carried by immediate/absolute-displacement
                // operands (e.g. `mov reg, &data`, `mov reg, [abs]`). The /FIXED image
                // has no .reloc table and the data scan skips code, so these are the
                // only place such references can be reconstructed. Conservative:
                // resolves to an existing symbol only (see add_abs32).
                let co = decoder.get_constant_offsets(&instr);
                scan_abs32(
                    &mut abs32_candidates,
                    &mut abs32_immediates,
                    sec_idx,
                    pc,
                    &instr,
                    &co,
                    img_lo..img_hi,
                );
                if is_except_list_access(&instr, &co) {
                    except_list_sites.push((sec_idx, pc + co.displacement_offset() as u32));
                }

                let next_pc = pc + instr.len() as u32;
                switches.observe(pc, next_pc, &instr, fn_base, fn_data);

                match instr.flow_control() {
                    FlowControl::Next => {
                        flow.push_back(next_pc);
                    }

                    FlowControl::ConditionalBranch => {
                        // Both edges continue within the function — no relocation needed.
                        flow.push_back(next_pc);
                        if instr.op0_kind() == OpKind::NearBranch32 {
                            let target = instr.near_branch32();
                            if find_code(target).is_some() {
                                flow.push_back(target);
                            }
                        }
                    }

                    FlowControl::Call => {
                        if instr.op0_kind() == OpKind::NearBranch32 {
                            // For COFF .obj files, the displacement may be an
                            // unresolved placeholder (external symbol). Skip if
                            // the operand sits on a COFF relocation site.
                            let operand_va = if instr.code() == Code::Call_rel32_32 {
                                pc + 1
                            } else {
                                next_pc - 4
                            };
                            let target = instr.near_branch32();
                            if coff_reloc_sites.contains(&(sec_idx, operand_va)) {
                                // Unresolved external — don't trust the displacement.
                                // Still continue to the next instruction.
                                flow.push_back(next_pc);
                                continue;
                            }
                            if let Some((tgt_sec, _)) = find_code(target) {
                                // A CALL whose target lands inside an already-known
                                // function's body is a reference into that function,
                                // not a new entry: don't mint a sub-function or trace
                                // it (the function is traced from its own entry), but
                                // still emit the relocation (resolves to the containing
                                // function + addend).
                                if !inside_known_function(obj, tgt_sec, target) {
                                    // Ensure the callee has a Function symbol now so the
                                    // relocation can reference it directly (no lbl_ needed).
                                    if obj
                                        .symbols
                                        .kind_at_section_address(
                                            tgt_sec,
                                            target,
                                            ObjSymbolKind::Function,
                                        )?
                                        .is_none()
                                    {
                                        obj.symbols.add_direct(ObjSymbol {
                                            name: format!("fn_{:08X}", target),
                                            address: target as u64,
                                            section: Some(tgt_sec),
                                            kind: ObjSymbolKind::Function,
                                            flags: ObjSymbolFlagSet(ObjSymbolFlags::none()),
                                            ..Default::default()
                                        })?;
                                        fn_new_count += 1;
                                    }
                                    enqueue((tgt_sec, target), &mut pending);
                                }
                                add_rel32(
                                    obj,
                                    sec_idx,
                                    operand_va,
                                    tgt_sec,
                                    target,
                                    &mut rel_count,
                                )?;
                            }
                        }
                        flow.push_back(next_pc);
                    }

                    FlowControl::UnconditionalBranch => {
                        if instr.op0_kind() == OpKind::NearBranch32 {
                            let target = instr.near_branch32();
                            // Only 5-byte near JMPs (e9 XX XX XX XX) have a 4-byte
                            // displacement field that needs a DISP32 relocation.
                            // Short JMPs (eb XX, Jmp_rel8_32) have a 1-byte displacement
                            // that is self-contained in the object data — no reloc needed.
                            let is_near32 = instr.code() == Code::Jmp_rel32_32;
                            if is_near32 {
                                let operand_va = next_pc - 4;
                                if coff_reloc_sites.contains(&(sec_idx, operand_va)) {
                                    // Unresolved external — don't follow.
                                    continue;
                                }
                                if let Some((tgt_sec, _)) = find_code(target) {
                                    // Tail call if target already has a Function symbol or is
                                    // pending as one; otherwise treat as within-function JMP.
                                    let is_tail_call = pending.contains(&(tgt_sec, target))
                                        || obj
                                            .symbols
                                            .kind_at_section_address(
                                                tgt_sec,
                                                target,
                                                ObjSymbolKind::Function,
                                            )?
                                            .is_some();
                                    if is_tail_call && inside_known_function(obj, tgt_sec, target) {
                                        // Tail JMP into the body of a known function:
                                        // emit the reference (resolves to the containing
                                        // function + addend) but don't mint a sub-entry
                                        // or follow it.
                                        add_rel32(
                                            obj,
                                            sec_idx,
                                            operand_va,
                                            tgt_sec,
                                            target,
                                            &mut rel_count,
                                        )?;
                                    } else if is_tail_call {
                                        if obj
                                            .symbols
                                            .kind_at_section_address(
                                                tgt_sec,
                                                target,
                                                ObjSymbolKind::Function,
                                            )?
                                            .is_none()
                                        {
                                            obj.symbols.add_direct(ObjSymbol {
                                                name: format!("fn_{:08X}", target),
                                                address: target as u64,
                                                section: Some(tgt_sec),
                                                kind: ObjSymbolKind::Function,
                                                flags: ObjSymbolFlagSet(ObjSymbolFlags::none()),
                                                ..Default::default()
                                            })?;
                                            fn_new_count += 1;
                                        }
                                        enqueue((tgt_sec, target), &mut pending);
                                        add_rel32(
                                            obj,
                                            sec_idx,
                                            operand_va,
                                            tgt_sec,
                                            target,
                                            &mut rel_count,
                                        )?;
                                    } else {
                                        // Within-function jump — follow without relocation.
                                        flow.push_back(target);
                                    }
                                }
                            } else {
                                // Short JMP (eb XX): no DISP32 reloc; still follow the
                                // target to ensure reachable code is analyzed.
                                if let Some((tgt_sec, _)) = find_code(target) {
                                    let is_tail_call = pending.contains(&(tgt_sec, target))
                                        || obj
                                            .symbols
                                            .kind_at_section_address(
                                                tgt_sec,
                                                target,
                                                ObjSymbolKind::Function,
                                            )?
                                            .is_some();
                                    if is_tail_call {
                                        // Enqueue the function for analysis but do NOT add a
                                        // DISP32 reloc — the 1-byte displacement is baked in.
                                        enqueue((tgt_sec, target), &mut pending);
                                    } else {
                                        flow.push_back(target);
                                    }
                                }
                            }
                        }
                    }

                    FlowControl::IndirectBranch => {
                        // Indirect JMP (switch dispatch): record any memory displacement
                        // that points into the same code section as a potential jump table.
                        // Both first-order (JMP [eax*4+table]) and second-order
                        // (MOVZX eax,[idx_table+eax]; JMP [eax*4+target_table]) emit a
                        // displacement here, so one pass covers both.
                        let table = (instr.op0_kind() == OpKind::Memory)
                            .then(|| instr.memory_displacement32())
                            .filter(|&disp| disp != 0 && find_code(disp).is_some());
                        if let Some(table) = table {
                            potential_tables.push(table);
                        }
                        // There is no fall-through, but cl.exe usually lays the first
                        // case block out right after the dispatch, and tracing it is
                        // how the cases of a switch without a recoverable table get
                        // analyzed. Skip it only when the bytes are the table itself.
                        if table != Some(next_pc) {
                            flow.push_back(next_pc);
                        }
                    }

                    FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => {
                        // End of this path.
                    }

                    FlowControl::IndirectCall | FlowControl::XbeginXabortXend => {
                        flow.push_back(next_pc);
                    }
                }
            }

            // Record the raw end and jump tables for the post-pass size computation.
            let raw_end = visited
                .iter()
                .filter_map(|&pc| decoded_spans.get(&(fn_sec_idx, pc)).copied())
                .max()
                .unwrap_or(fn_va);
            if raw_end > fn_va {
                fn_raw_ends.insert((fn_sec_idx, fn_va), raw_end);
            }
            if !potential_tables.is_empty() {
                fn_tables.insert((fn_sec_idx, fn_va), potential_tables);
            }
        } else if !data_scanned {
            // Phase 2: scan non-code sections for 4-byte-aligned pointer slots
            // whose values point into .text (vtables, callback arrays, SEH tables).
            //
            // Acceptance criteria for a candidate target VA:
            //   1. Points into a code section.
            //   2. Not already queued (would be a no-op).
            //   3. Not within any decoded instruction span from phase 1. This
            //      rejects both known function-interior addresses and bytes that
            //      fall inside multi-byte instruction operands (e.g. the rel32
            //      field of a CALL), preventing false splits mid-instruction.
            //   4. Decodes as a valid instruction at that address.
            data_scanned = true;
            let mut ptr_count = 0u32;
            for (_, data) in &data_snap {
                let mut i = 0usize;
                while i + 4 <= data.len() {
                    let va = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                    if let Some((sec_idx, _)) = find_code(va) {
                        if !pending.contains(&(sec_idx, va))
                            && !is_within_decoded_span(sec_idx, va, &decoded_spans)
                            && decode_valid(va, &code_snap)
                        {
                            enqueue((sec_idx, va), &mut pending);
                            ptr_count += 1;
                        }
                    }
                    i += 4;
                }
            }
            if ptr_count > 0 {
                log::debug!(
                    "x86 analysis: data-section sweep enqueued {ptr_count} function-pointer \
                     candidates"
                );
            }
            // Loop continues — pending may now be non-empty again.
        } else {
            break;
        }
    }

    // Phase 3: linear sweep of code bytes the flow-based disassembler never
    // entered (un-seeded function bodies, indirect-only blocks). These gaps
    // still contain CALL/JMP rel32 instructions whose displacements were left
    // raw — invisible to the linker's reference graph (`/OPT:REF`).
    //
    // Data-in-code (jump tables, embedded constants in .text) is the false-
    // positive hazard: linear-decoding non-instruction bytes yields garbage
    // that may look like a `call rel32`. Two guards make a bad relocation
    // astronomically unlikely:
    //   1. A relocation is emitted only when the branch target lands *exactly*
    //      on an already-known Function symbol. A coincidental garbage decode
    //      whose displacement happens to hit a real function entry is rare.
    //   2. No new symbols are minted here (unlike phases 1-2): the sweep only
    //      connects existing entries, never invents targets from garbage.
    // The byte-exact link check is the ultimate backstop — any wrong reloc
    // perturbs a displacement and breaks the rebuild.
    {
        let mut sweep_count = 0u32;
        // Snapshot existing function-entry VAs per section so the sweep does
        // not react to entries it would add (it adds none, but keep it pure).
        for (sec_idx, base, data) in &code_snap {
            let sec_idx = *sec_idx;
            let base = *base as u32;
            let sec_end = base + data.len() as u32;
            let mut pc = base;
            while pc < sec_end {
                // If pc is inside an already-decoded span, trust it and skip to
                // its end — those relocations were emitted in phase 1.
                if let Some((&(_s, start), &end)) = decoded_spans
                    .range((
                        std::ops::Bound::Included((sec_idx, 0u32)),
                        std::ops::Bound::Included((sec_idx, pc)),
                    ))
                    .next_back()
                {
                    if start <= pc && pc < end {
                        pc = end;
                        continue;
                    }
                }

                let off = (pc - base) as usize;
                let mut decoder =
                    Decoder::with_ip(32, &data[off..], pc as u64, DecoderOptions::NONE);
                let mut instr = Instruction::default();
                decoder.decode_out(&mut instr);
                if instr.is_invalid() {
                    // Likely data or a misaligned start — resync one byte.
                    pc += 1;
                    continue;
                }
                let ins_len = instr.len() as u32;
                // NOTE: deliberately do not record this span in `decoded_spans`.
                // That map drives function-size capping and the stale-symbol
                // downgrade pass; a speculative linear decode across a gap must
                // not influence either, or it shrinks/merges real functions and
                // explodes downstream diffing. The sweep only *reads* the map to
                // skip flow-decoded regions.

                // Only CALL/JMP with a 4-byte rel32 displacement field carry a
                // cross-unit reference that needs a relocation.
                let is_call = instr.code() == Code::Call_rel32_32;
                let is_jmp = instr.code() == Code::Jmp_rel32_32;
                if (is_call || is_jmp) && instr.op0_kind() == OpKind::NearBranch32 {
                    let target = instr.near_branch32();
                    let operand_va = pc + ins_len - 4; // rel32 is the last 4 bytes
                    if let Some((tgt_sec, _)) = find_code(target) {
                        let already = obj.sections[sec_idx].relocations.at(operand_va).is_some();
                        // Only symbolicate a call to a target that already has a
                        // Function symbol, and whose scope is *not* local. A static
                        // (local-scope) C function is owned by its translation unit
                        // and cannot satisfy a cross-unit external reference — forcing
                        // a symbolic reloc to one would leave the link undefined.
                        // Such call sites stay as raw fixed-address displacements,
                        // exactly as the original linker resolved them.
                        let emit = obj
                            .symbols
                            .kind_at_section_address(tgt_sec, target, ObjSymbolKind::Function)?
                            .is_some_and(|(_, sym)| !sym.flags.is_local());
                        // Never place a relocation whose 4-byte field starts exactly
                        // on an existing Function symbol: a real CALL/JMP operand is
                        // mid-instruction and never coincides with a function entry,
                        // so this only happens at a spurious mid-instruction symbol
                        // (the operand byte mislabeled as a function). The reloc's
                        // 4-byte field would overrun that tiny symbol, and downstream
                        // tools that scan per-symbol (objdiff) loop forever on it.
                        let on_symbol_start = obj
                            .symbols
                            .kind_at_section_address(sec_idx, operand_va, ObjSymbolKind::Function)?
                            .is_some();
                        if !already && emit && !on_symbol_start {
                            add_rel32(obj, sec_idx, operand_va, tgt_sec, target, &mut sweep_count)?;
                        }
                    }
                }
                pc += ins_len;
            }
        }
        if sweep_count > 0 {
            log::info!(
                "{}: x86 analysis: linear sweep recovered {sweep_count} cross-unit rel32 \
                 relocations",
                obj.name
            );
        }
    }

    // Final validation: downgrade any Function symbol whose address falls
    // strictly inside a decoded instruction span (start < va < end).  These
    // are false-positive entries (e.g. from a previous run's symbols.txt) that
    // point into the operand bytes of an instruction in unreachable or
    // indirect-only code — blocks the recursive disassembler never visited, so
    // the dequeue-time span check couldn't filter them earlier.
    // Downgrading to Unknown prevents create_function_splits from creating a
    // split boundary mid-instruction.
    let stale: Vec<(SymbolIndex, ObjSymbol)> = obj
        .symbols
        .iter()
        .filter_map(|(idx, sym)| {
            if sym.kind != ObjSymbolKind::Function {
                return None;
            }
            let sec = sym.section?;
            let va = sym.address as u32;
            // Search only within this symbol's section to avoid cross-section false positives.
            if let Some((&(_s, start), &end)) = decoded_spans
                .range((std::ops::Bound::Included((sec, 0)), std::ops::Bound::Included((sec, va))))
                .next_back()
            {
                if start < va && va < end {
                    // Its size described a function that never existed; kept, it can
                    // run past the end of the split that now covers it.
                    let mut downgraded = sym.clone();
                    downgraded.kind = ObjSymbolKind::Unknown;
                    downgraded.size = 0;
                    downgraded.size_known = false;
                    return Some((idx, downgraded));
                }
            }
            None
        })
        .collect();
    let removed = stale.len() as u32;
    for (idx, downgraded) in stale {
        obj.symbols.replace(idx, downgraded)?;
    }
    if removed > 0 {
        log::debug!(
            "x86 analysis: downgraded {removed} mid-instruction false-positive function symbols"
        );
    }

    log::info!(
        "{}: x86 analysis: {fn_new_count} functions discovered, {rel_count} rel32 relocations \
         added, {} abs32 candidates collected",
        obj.name,
        abs32_candidates.len(),
    );
    Ok(X86FunctionSizeData {
        fn_raw_ends,
        fn_tables,
        code_snap,
        abs32_candidates,
        abs32_immediates,
        except_list_sites,
    })
}

/// Compute and set `size` / `size_known` on all x86 function symbols.
///
/// Must be called **after** all symbol-discovery passes (including RTTI) have
/// completed, so that size caps account for every function entry point.
/// Pass in the [`X86FunctionSizeData`] returned by [`analyze_x86_functions`].
pub fn compute_x86_function_sizes(obj: &mut ObjInfo, data: X86FunctionSizeData) -> Result<()> {
    let X86FunctionSizeData {
        fn_raw_ends,
        fn_tables,
        code_snap,
        abs32_candidates: _,
        abs32_immediates: _,
        except_list_sites: _,
    } = data;

    let find_code = |va: u32| -> Option<(SectionIndex, usize)> {
        code_snap.iter().find_map(|(idx, base, data)| {
            let off = (va as u64).checked_sub(*base)? as usize;
            if off < data.len() { Some((*idx, off)) } else { None }
        })
    };
    let snap_for_section = |sec_idx: SectionIndex| -> Option<(u64, &[u8])> {
        code_snap
            .iter()
            .find(|(idx, _, _)| *idx == sec_idx)
            .map(|(_, base, data)| (*base, data.as_slice()))
    };

    // Build sorted fn-entry lists per section (includes RTTI-added entries).
    let mut fn_entries_by_sec: BTreeMap<SectionIndex, Vec<u32>> = BTreeMap::new();
    for (_, sym) in obj.symbols.iter() {
        if sym.kind == ObjSymbolKind::Function {
            if let Some(sec) = sym.section {
                fn_entries_by_sec.entry(sec).or_default().push(sym.address as u32);
            }
        }
    }
    for entries in fn_entries_by_sec.values_mut() {
        entries.sort_unstable();
    }

    let mut size_updates: Vec<(SymbolIndex, ObjSymbol)> = Vec::new();

    // fn_raw_ends is now keyed by (section_index, fn_va) so functions in separate
    // sections at the same VA (COFF COMDAT) are handled independently.
    for (&(fn_sec_idx, fn_va), &raw_end) in &fn_raw_ends {
        let (sec_base, sec_data) = match snap_for_section(fn_sec_idx) {
            Some(v) => v,
            None => continue,
        };
        let sec_end = sec_base as u32 + sec_data.len() as u32;

        // Cap at the next known function entry in the same section (after RTTI).
        let next_fn = fn_entries_by_sec
            .get(&fn_sec_idx)
            .and_then(|entries| {
                let pos = entries.partition_point(|&e| e <= fn_va);
                entries.get(pos).copied()
            })
            .unwrap_or(sec_end);
        // Also cap at the end of the translation unit this function belongs to.
        // The padding skip below would otherwise run past the unit's last byte
        // and swallow the alignment gap the linker left between two objects,
        // which makes the symbol overhang its own split (`ends within symbol`).
        let split_end = obj.sections[fn_sec_idx]
            .splits
            .for_range(..=fn_va)
            .next_back()
            .filter(|(_, split)| split.end > fn_va)
            .map(|(_, split)| split.end)
            .unwrap_or(u32::MAX);
        let cap = next_fn.min(sec_end).min(split_end);

        // 1. Skip NOP / INT3 padding.
        let mut fn_end = raw_end.min(cap);
        while fn_end < cap {
            let off = (fn_end as u64 - sec_base) as usize;
            let mut dec =
                Decoder::with_ip(32, &sec_data[off..], fn_end as u64, DecoderOptions::NONE);
            let mut pad = Instruction::default();
            dec.decode_out(&mut pad);
            if pad.is_invalid() {
                break;
            }
            if pad.mnemonic() == Mnemonic::Nop || pad.code() == Code::Int3 {
                fn_end += pad.len() as u32;
            } else {
                break;
            }
        }
        fn_end = fn_end.min(cap);

        // 2. Extend over embedded jump tables (capped).
        if let Some(tables) = fn_tables.get(&(fn_sec_idx, fn_va)) {
            for &table_va in tables {
                if table_va < raw_end || table_va >= cap {
                    continue;
                }
                let mut t = table_va;
                while t + 4 <= cap {
                    let off = (t as u64 - sec_base) as usize;
                    let entry = u32::from_le_bytes(sec_data[off..off + 4].try_into().unwrap());
                    if find_code(entry).is_some() {
                        t += 4;
                    } else {
                        break;
                    }
                }
                if t > fn_end {
                    fn_end = t;
                }
            }
        }
        fn_end = fn_end.min(cap);

        let fn_size = (fn_end - fn_va) as u64;
        if fn_size == 0 {
            continue;
        }

        if let Some((sym_idx, sym)) =
            obj.symbols.kind_at_section_address(fn_sec_idx, fn_va, ObjSymbolKind::Function)?
        {
            if !sym.size_known {
                size_updates
                    .push((sym_idx, ObjSymbol { size: fn_size, size_known: true, ..sym.clone() }));
            }
        }
    }

    let count = size_updates.len();
    for (idx, sym) in size_updates {
        obj.symbols.replace(idx, sym)?;
    }
    log::debug!("x86 analysis: set sizes on {count} function symbol(s)");
    Ok(())
}

/// Upper bound on a recovered switch: a larger `cmp` bound is almost certainly not a
/// jump-table guard.
const MAX_SWITCH_CASES: u32 = 1024;

/// How many unrelated instructions cl.exe may schedule between the steps of a switch
/// dispatch (`cmp eax, 22; push esi; ja ...`, `ja ...; xor ecx, ecx; mov cl, ...`).
/// A fact only crosses straight-line code that leaves its register (and, for a
/// `cmp`, the flags) untouched, so this just bounds the search.
const MAX_SWITCH_GAP: u8 = 8;

/// Per-function switch recovery. cl.exe guards a dispatch `jmp [idx*4 + table]` with
/// `cmp idx, max; ja default`, sometimes through an index table:
/// `cmp reg, max; ja default; movzx idx, byte [reg + index_table]`, or a byte `mov`
/// into the low byte of an idx zeroed beforehand. The table length comes from that
/// bound, never from guessing where the table ends.
#[derive(Default)]
struct SwitchTracker {
    /// pc after `cmp reg, imm` -> (reg, imm, instructions since).
    cmp_after: BTreeMap<u32, (Register, u32, u8)>,
    /// pc after the `ja` following such a `cmp` -> (reg, max, ...): reg <= max there.
    bound_at: BTreeMap<u32, (Register, u32, u8)>,
    /// pc after a bounded index-table load -> (idx, entries in the jump table, ...).
    index_table_at: BTreeMap<u32, (Register, u32, u8)>,
    /// Dispatch pc -> (index register, table VA).
    dispatches: BTreeMap<u32, (Register, u32)>,
    /// Dispatches whose table has been recovered.
    recovered: BTreeSet<u32>,
}

impl SwitchTracker {
    fn observe(&mut self, pc: u32, next_pc: u32, instr: &Instruction, base: u64, data: &[u8]) {
        // Carry each fact over a straight-line instruction that leaves it intact.
        if instr.flow_control() == FlowControl::Next {
            let carry = |facts: &mut BTreeMap<u32, (Register, u32, u8)>, keeps_flags: bool| {
                if let Some(&(reg, n, gap)) = facts.get(&pc) {
                    let intact = !writes_register(instr, reg)
                        && (!keeps_flags || instr.rflags_modified() == 0);
                    if gap < MAX_SWITCH_GAP && intact {
                        facts.insert(next_pc, (reg, n, gap + 1));
                    }
                }
            };
            carry(&mut self.cmp_after, true);
            carry(&mut self.bound_at, false);
            carry(&mut self.index_table_at, false);
        }
        match instr.mnemonic() {
            Mnemonic::Cmp
                if instr.op0_kind() == OpKind::Register
                    && matches!(instr.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32) =>
            {
                self.cmp_after
                    .insert(next_pc, (instr.op0_register(), instr.immediate(1) as u32, 0));
            }
            Mnemonic::Ja => {
                if let Some(&(reg, max, _)) = self.cmp_after.get(&pc) {
                    self.bound_at.insert(next_pc, (reg, max, 0));
                }
            }
            // `movzx idx, byte [...]`, or `mov idx8, byte [...]` after zeroing idx.
            Mnemonic::Movzx | Mnemonic::Mov
                if instr.op0_kind() == OpKind::Register
                    && instr.op1_kind() == OpKind::Memory
                    && instr.memory_size() == MemorySize::UInt8 =>
            {
                let Some(&(reg, max, _)) = self.bound_at.get(&pc) else { return };
                let indexed_by_reg = (instr.memory_base() == reg
                    && instr.memory_index() == Register::None)
                    || (instr.memory_base() == Register::None
                        && instr.memory_index() == reg
                        && instr.memory_index_scale() == 1);
                if !indexed_by_reg || max >= MAX_SWITCH_CASES {
                    return;
                }
                // One jump-table entry per index value the index table can yield.
                let index_table = (instr.memory_displacement32() as u64).checked_sub(base);
                let entries = index_table
                    .and_then(|off| data.get(off as usize..off as usize + max as usize + 1))
                    .and_then(|bytes| bytes.iter().max())
                    .map(|&m| m as u32 + 1);
                if let Some(entries) = entries {
                    let idx = instr.op0_register().full_register32();
                    self.index_table_at.insert(next_pc, (idx, entries, 0));
                }
            }
            Mnemonic::Jmp
                if instr.op0_kind() == OpKind::Memory
                    && instr.memory_base() == Register::None
                    && instr.memory_index() != Register::None
                    && instr.memory_index_scale() == 4 =>
            {
                self.dispatches.insert(pc, (instr.memory_index(), instr.memory_displacement32()));
            }
            _ => {}
        }
    }

    /// Recover the table of every bounded dispatch not yet recovered: relocate each
    /// entry and queue the case blocks, which are reachable only through the table.
    /// Case blocks can hold further dispatches, so this runs each time the flow
    /// runs dry. The table is recorded as a decoded span, so nothing later takes its
    /// words for an instruction or a function entry (a data word that happens to
    /// equal an address inside it, the linear sweep, a stale symbol).
    #[allow(clippy::too_many_arguments)]
    fn recover(
        &mut self,
        base: u64,
        data: &[u8],
        sec_idx: SectionIndex,
        fn_va: u32,
        abs32_candidates: &mut Vec<(SectionIndex, u32, u32)>,
        decoded_spans: &mut BTreeMap<(SectionIndex, u32), u32>,
        flow: &mut VecDeque<u32>,
    ) {
        for (&pc, &(index, table_va)) in &self.dispatches {
            if self.recovered.contains(&pc) {
                continue;
            }
            let entries = match (self.bound_at.get(&pc), self.index_table_at.get(&pc)) {
                (Some(&(reg, max, _)), _) if reg == index => max.checked_add(1),
                (_, Some(&(reg, n, _))) if reg == index => Some(n),
                _ => None,
            };
            let Some(targets) =
                entries.and_then(|n| jump_table_targets(base, data, fn_va, table_va, n))
            else {
                continue;
            };
            self.recovered.insert(pc);
            decoded_spans.insert((sec_idx, table_va), table_va + 4 * targets.len() as u32);
            for (i, target) in targets.into_iter().enumerate() {
                abs32_candidates.push((sec_idx, table_va + 4 * i as u32, target));
                flow.push_back(target);
            }
        }
    }
}

/// Whether `instr` may write any part of `reg`.
fn writes_register(instr: &Instruction, reg: Register) -> bool {
    let full = reg.full_register();
    InstructionInfoFactory::new().info(instr).used_registers().iter().any(|used| {
        used.register().full_register() == full
            && matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
    })
}

/// Read the `count` entries of the jump table at `table_va` in the function at
/// `fn_va`. cl.exe places a switch's tables after the function's code, so every
/// entry must point into the function before the table; anything else means the
/// bound or the table was misidentified, and the whole table is rejected.
fn jump_table_targets(
    base: u64,
    data: &[u8],
    fn_va: u32,
    table_va: u32,
    count: u32,
) -> Option<Vec<u32>> {
    if count == 0 || count > MAX_SWITCH_CASES || table_va <= fn_va {
        return None;
    }
    let off = (table_va as u64).checked_sub(base)? as usize;
    let bytes = data.get(off..off + 4 * count as usize)?;
    let targets: Vec<u32> =
        bytes.chunks_exact(4).map(|e| u32::from_le_bytes(e.try_into().unwrap())).collect();
    targets.iter().all(|&t| fn_va <= t && t < table_va).then_some(targets)
}

/// Returns `true` if `va` in `sec_idx` falls within any span in `decoded_spans`.
/// Spans are stored as (section, start) → exclusive_end.  Searching is scoped to
/// `sec_idx` so that spans from one section never shadow another section's addresses.
fn is_within_decoded_span(
    sec_idx: SectionIndex,
    va: u32,
    decoded_spans: &BTreeMap<(SectionIndex, u32), u32>,
) -> bool {
    if let Some((&(_s, _start), &end)) = decoded_spans
        .range((std::ops::Bound::Included((sec_idx, 0)), std::ops::Bound::Included((sec_idx, va))))
        .next_back()
    {
        va < end
    } else {
        false
    }
}

/// Returns `true` if `va` falls strictly inside the body of a size-known
/// Function symbol (start < va < start+size). Used to avoid minting a spurious
/// sub-function entry at a CALL/JMP target that lands in the middle of an
/// already-known function — which would split that function and conflict with
/// its declared size. The reference itself is still emitted as a relocation
/// against the containing function (with an addend).
fn inside_known_function(obj: &ObjInfo, sec: SectionIndex, va: u32) -> bool {
    obj.symbols.for_section_range(sec, ..=va).any(|(_, s)| {
        s.kind == ObjSymbolKind::Function
            && s.size_known
            && (s.address as u32) < va
            && va < (s.address as u32).wrapping_add(s.size as u32)
    })
}

/// Returns `true` if `va` decodes as a valid (non-invalid) instruction.
fn decode_valid(va: u32, code_snap: &[(SectionIndex, u64, Vec<u8>)]) -> bool {
    let Some((_, base, data)) = code_snap.iter().find(|(_, base, data)| {
        (va as u64).checked_sub(*base).is_some_and(|o| (o as usize) < data.len())
    }) else {
        return false;
    };
    let off = (va as u64 - base) as usize;
    let mut decoder = Decoder::with_ip(32, &data[off..], va as u64, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    !instr.is_invalid()
}

/// Recover abs32 references carried by an instruction's immediate or absolute
/// memory-displacement operand, emitting [`ObjRelocKind::X86Abs32`] relocations.
///
/// Covers `mov reg, imm32` / `push imm32` (32-bit immediate) and `mov reg, [abs]`
/// / `mov [abs], imm` (absolute disp32, no base/index register). The byte offsets
/// of the immediate and displacement fields come from iced's constant offsets, so
/// no per-opcode special-casing is needed.
fn scan_abs32(
    candidates: &mut Vec<(SectionIndex, u32, u32)>,
    immediates: &mut BTreeSet<(SectionIndex, u32)>,
    src_sec: SectionIndex,
    pc: u32,
    instr: &Instruction,
    co: &ConstantOffsets,
    image: std::ops::Range<u32>,
) {
    let in_image = |va: u32| image.contains(&va);
    // 32-bit immediate operand (the value is a candidate absolute address).
    if co.has_immediate() && co.immediate_size() == 4 {
        let target = instr.immediate32();
        if in_image(target) {
            candidates.push((src_sec, pc + co.immediate_offset() as u32, target));
            immediates.insert((src_sec, pc + co.immediate_offset() as u32));
        }
    }
    // 32-bit memory displacement. With no base/index register the displacement
    // *is* the address. With one, an in-image displacement is the base of an
    // array or table indexed by the register (`mov eax, [edx*4 + table]`): no
    // struct is megabytes long. LEA is the exception, being plain arithmetic as
    // often as address computation, so it only counts when scaling an index
    // (`lea edi, [ecx*8 + array]`), never for `lea eax, [ecx + 0x500000]`.
    let absolute = instr.memory_base() == Register::None && instr.memory_index() == Register::None;
    let indexed = instr.mnemonic() != Mnemonic::Lea
        || (instr.memory_index() != Register::None && instr.memory_index_scale() > 1);
    if co.has_displacement() && co.displacement_size() == 4 && (absolute || indexed) {
        let target = instr.memory_displacement32();
        if in_image(target) {
            candidates.push((src_sec, pc + co.displacement_offset() as u32, target));
        }
    }
}

/// Whether `instr` reads or writes the head of the SEH registration chain,
/// `fs:[0]`, through an absolute 32-bit displacement.
fn is_except_list_access(instr: &Instruction, co: &ConstantOffsets) -> bool {
    instr.segment_prefix() == Register::FS
        && instr.memory_base() == Register::None
        && instr.memory_index() == Register::None
        && co.has_displacement()
        && co.displacement_size() == 4
        && instr.memory_displacement32() == 0
}

/// Resolve the abs32 candidates collected during phase-1 into relocations.
///
/// Run this **after** the size passes (`detect_objects`, `compute_x86_function_sizes`,
/// RTTI) *and* after the splits are finalized. Resolution depends on `size_known`
/// and on per-unit ownership; doing it during phase-1 (against the volatile,
/// not-yet-guessed sizes read from the symbols file) makes the emitted reloc set —
/// and through it the surviving auto symbols and their guessed sizes — depend on
/// the previous run's output, so the split never reaches a fixed point.
///
/// A candidate is emitted only if it resolves to an existing symbol (exact, or
/// inside a known-size symbol with an addend); never synthesizes a symbol (an
/// immediate that merely *looks* in-range is usually a plain integer constant).
/// Cross-unit references to file-local or
/// auto-named targets are dropped, mirroring the rel32 reconciliation: such a
/// name can't be resolved across translation units, so the raw fixed-address
/// word is left in place.
pub fn resolve_abs32_candidates(
    obj: &mut ObjInfo,
    candidates: &[(SectionIndex, u32, u32)],
    immediates: &BTreeSet<(SectionIndex, u32)>,
) -> Result<u32> {
    // Unit owning `addr` in `sec`, if any split contains it.
    let unit_at = |obj: &ObjInfo, sec: SectionIndex, addr: u32| -> Option<String> {
        obj.sections[sec]
            .splits
            .for_range(..=addr)
            .next_back()
            .filter(|(_, split)| split.end > addr)
            .map(|(_, split)| split.unit.clone())
    };
    let mut count = 0u32;
    for &(src_sec, operand_va, target_va) in candidates {
        if target_va == 0 || obj.sections[src_sec].relocations.at(operand_va).is_some() {
            continue;
        }
        // Respect `noreloc` symbols (and config block_relocations): data whose
        // contents merely look like in-image pointers must stay raw bytes.
        if obj.blocked_relocation_sources.contains(SectionAddress::new(src_sec, operand_va)) {
            continue;
        }
        let Ok((tgt_sec, _)) = obj.sections.at_address(target_va) else {
            continue;
        };
        let tgt_addr = SectionAddress::new(tgt_sec, target_va);
        let resolved = match obj.symbols.for_relocation(tgt_addr, ObjRelocKind::X86Abs32)? {
            Some((sym_idx, sym)) if sym.size_known => {
                Some((sym_idx, target_va as i64 - sym.address as i64))
            }
            Some(_) => None,
            None => obj
                .symbols
                .for_section_range(tgt_sec, ..=target_va)
                .rfind(|(_, s)| {
                    s.size_known
                        && (s.address as u32) <= target_va
                        && target_va < (s.address as u32).wrapping_add(s.size as u32)
                })
                .map(|(idx, s)| (idx, target_va as i64 - s.address as i64)),
        };
        let Some((target_symbol, addend)) = resolved else {
            continue;
        };
        // An immediate that lands inside a function is a number: code takes a function's
        // address at its start, and reaches a table inside one through a displacement.
        if addend != 0
            && obj.sections[tgt_sec].kind == ObjSectionKind::Code
            && immediates.contains(&(src_sec, operand_va))
        {
            continue;
        }
        // Cross-unit reconciliation: a file-local or auto-named target can't be
        // referenced from another unit, so leave the operand raw.
        let sym = &obj.symbols[target_symbol];
        if (sym.flags.is_local() || crate::util::config::is_auto_symbol(sym))
            && unit_at(obj, src_sec, operand_va) != unit_at(obj, tgt_sec, sym.address as u32)
        {
            continue;
        }
        obj.sections[src_sec]
            .relocations
            .insert(
                operand_va,
                ObjReloc { kind: ObjRelocKind::X86Abs32, target_symbol, addend, module: None },
            )
            .ok();
        count += 1;
    }
    Ok(count)
}

/// Insert a [`ObjRelocKind::X86Rel32`] relocation at `operand_va` pointing at
/// `target_va` in `tgt_sec`, reusing an existing symbol if one is present.
fn add_rel32(
    obj: &mut ObjInfo,
    src_sec: SectionIndex,
    operand_va: u32,
    tgt_sec: SectionIndex,
    target_va: u32,
    count: &mut u32,
) -> Result<()> {
    if obj.sections[src_sec].relocations.at(operand_va).is_some() {
        return Ok(());
    }
    let tgt_addr = SectionAddress::new(tgt_sec, target_va);
    let (target_symbol, addend) =
        match obj.symbols.for_relocation(tgt_addr, ObjRelocKind::X86Rel32)? {
            Some((sym_idx, sym)) => (sym_idx, target_va as i64 - sym.address as i64),
            None => {
                // If the target lands inside the body of a size-known function,
                // reference that function with an addend rather than minting a
                // spurious sub-entry (which would split the function and conflict
                // with its declared size).
                let containing = obj
                    .symbols
                    .for_section_range(tgt_sec, ..=target_va)
                    .rfind(|(_, s)| {
                        s.kind == ObjSymbolKind::Function
                            && s.size_known
                            && (s.address as u32) < target_va
                            && target_va < (s.address as u32).wrapping_add(s.size as u32)
                    })
                    .map(|(idx, s)| (idx, s.address));
                if let Some((sym_idx, sym_addr)) = containing {
                    (sym_idx, target_va as i64 - sym_addr as i64)
                } else {
                    let sym_idx = obj.symbols.add_direct(ObjSymbol {
                        name: format!("fn_{:08X}", target_va),
                        address: target_va as u64,
                        section: Some(tgt_sec),
                        kind: ObjSymbolKind::Function,
                        flags: ObjSymbolFlagSet(ObjSymbolFlags::none()),
                        ..Default::default()
                    })?;
                    (sym_idx, 0)
                }
            }
        };
    obj.sections[src_sec]
        .relocations
        .insert(
            operand_va,
            ObjReloc { kind: ObjRelocKind::X86Rel32, target_symbol, addend, module: None },
        )
        .ok();
    *count += 1;
    Ok(())
}
