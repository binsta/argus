//! Function-level view of a `TacProgram`.
//!
//! Groups `TacBlock`s into logical functions recovered from the CFG's
//! call-graph, and provides per-function iteration over statements and
//! CALL instructions.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use argus_cfg::call_graph::{CallGraph, FunctionId};
use argus_common::error::{ ArgusResult};

use crate::lifter::TacProgram;
use crate::tac::{StmtId, TacBlock, TacStmt};

// ---------------------------------------------------------------------------
// TacFunction
// ---------------------------------------------------------------------------

/// A logical function in TAC form: the subset of `TacBlock`s that belong
/// to one recovered function entry point.
#[derive(Debug, Serialize, Deserialize)]
pub struct TacFunction {
    /// Entry block PC — unique function identifier.
    pub id: FunctionId,

    /// Ordered list of block entry PCs that belong to this function.
    pub block_ids: BTreeSet<usize>,
}

impl TacFunction {
    pub fn new(id: FunctionId) -> Self {
        Self {
            id,
            block_ids: BTreeSet::new(),
        }
    }

    /// Number of blocks in this function.
    pub fn block_count(&self) -> usize {
        self.block_ids.len()
    }

    /// True iff this function contains no blocks.
    pub fn is_empty(&self) -> bool {
        self.block_ids.is_empty()
    }
}

// ---------------------------------------------------------------------------
// TacFunctionMap
// ---------------------------------------------------------------------------

/// The complete set of recovered functions for a contract, each holding
/// references into the `TacProgram`'s block map.
pub struct TacFunctionMap<'a> {
    pub functions: BTreeMap<FunctionId, TacFunction>,
    pub program: &'a TacProgram,
}

impl<'a> TacFunctionMap<'a> {
    // ── Construction ────────────────────────────────────────────────────────

    /// Build a `TacFunctionMap` from a `TacProgram` and the contract's
    /// `CallGraph`.
    ///
    /// Every block that the call-graph assigns to a function is included.
    /// Blocks not present in any call-graph function (e.g. dead code) are
    /// placed into a synthetic `orphan` function with ID `usize::MAX`.
    pub fn build(program: &'a TacProgram, cg: &CallGraph) -> ArgusResult<Self> {
        let mut functions: BTreeMap<FunctionId, TacFunction> = BTreeMap::new();

        // Populate from call-graph assignments.
        for (fid, func) in &cg.functions {
            let mut tf = TacFunction::new(*fid);
            for &bid in &func.blocks {
                if program.blocks.contains_key(&bid) {
                    tf.block_ids.insert(bid);
                }
            }
            functions.insert(*fid, tf);
        }

        // Collect orphaned blocks (present in TacProgram but not in any
        // call-graph function).
        let assigned: BTreeSet<usize> = functions
            .values()
            .flat_map(|f| f.block_ids.iter().copied())
            .collect();

        let orphans: BTreeSet<usize> = program
            .blocks
            .keys()
            .copied()
            .filter(|bid| !assigned.contains(bid))
            .collect();

        if !orphans.is_empty() {
            let mut orphan_func = TacFunction::new(usize::MAX);
            orphan_func.block_ids = orphans;
            functions.insert(usize::MAX, orphan_func);
        }

        Ok(Self { functions, program })
    }

    // ── Lookups ─────────────────────────────────────────────────────────────

    /// Return the `TacFunction` with entry `id`.
    pub fn function(&self, id: FunctionId) -> Option<&TacFunction> {
        self.functions.get(&id)
    }

    /// Number of recovered functions (including the orphan bucket if any).
    pub fn function_count(&self) -> usize {
        self.functions.len()
    }

    /// Iterate over all `TacBlock`s that belong to function `id`.
    pub fn blocks_of(&self, id: FunctionId) -> impl Iterator<Item = &TacBlock> {
        self.functions.get(&id).into_iter().flat_map(|f| {
            f.block_ids
                .iter()
                .filter_map(|bid| self.program.blocks.get(bid))
        })
    }

    /// Iterate over all `TacStmt`s in function `id`.
    pub fn stmts_of(&self, id: FunctionId) -> impl Iterator<Item = &TacStmt> {
        self.blocks_of(id).flat_map(|b| b.stmts.iter())
    }

    /// All CALL statements in function `id`.
    pub fn calls_of(&self, id: FunctionId) -> impl Iterator<Item = &TacStmt> {
        self.stmts_of(id).filter(|s| s.is_call())
    }

    /// All CALL statements across every function.
    pub fn all_calls(&self) -> impl Iterator<Item = &TacStmt> {
        self.program.all_calls()
    }

    /// Look up a statement by its `StmtId` string, searching all blocks.
    pub fn stmt_by_id(&self, id: &StmtId) -> Option<&TacStmt> {
        self.program.all_stmts().find(|s| s.id() == id)
    }

    /// Return the `FunctionId` that owns the block containing statement
    /// `stmt_id`, if found.
    pub fn function_of_stmt(&self, stmt_id: &StmtId) -> Option<FunctionId> {
        for (fid, tf) in &self.functions {
            for &bid in &tf.block_ids {
                if let Some(block) = self.program.blocks.get(&bid) {
                    if block.stmts.iter().any(|s| s.id() == stmt_id) {
                        return Some(*fid);
                    }
                }
            }
        }
        None
    }

    /// All functions that contain at least one CALL statement —
    /// primary targets for vulnerability detection.
    pub fn functions_with_calls(&self) -> Vec<FunctionId> {
        self.functions
            .keys()
            .filter(|&&fid| self.calls_of(fid).next().is_some())
            .copied()
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifter::lift;
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::{builder::build_cfg, call_graph::build_call_graph};

    // Helper: build TacFunctionMap from raw bytecode.
    fn build(raw: &[u8]) -> (TacProgram, CallGraph) {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        let cg = build_call_graph(&cfg).unwrap();
        let prog = lift(&cfg).unwrap();
        (prog, cg)
    }

    // ── single function ──────────────────────────────────────────────────────

    #[test]
    fn single_stop_one_function() {
        let (prog, cg) = build(&[0x00]);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        // At minimum, function at PC 0 must exist.
        assert!(fm.function(0).is_some());
        // Must contain at least one block.
        assert!(!fm.function(0).unwrap().is_empty());
    }

    // ── blocks_of ────────────────────────────────────────────────────────────

    #[test]
    fn blocks_of_returns_correct_blocks() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (prog, cg) = build(raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();

        // Function at PC 0 should have at least one block.
        let count = fm.blocks_of(0).count();
        assert!(count >= 1, "expected ≥1 block in function 0, got {count}");
    }

    // ── stmts_of ─────────────────────────────────────────────────────────────

    #[test]
    fn stmts_of_non_empty() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (prog, cg) = build(raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        let count = fm.stmts_of(0).count();
        assert!(count > 0, "expected statements in function 0");
    }

    // ── calls_of ─────────────────────────────────────────────────────────────

    #[test]
    fn calls_of_detects_call_stmt() {
        // 7x PUSH1 0  CALL  STOP
        let mut raw: Vec<u8> = Vec::new();
        for _ in 0..7 {
            raw.push(0x60);
            raw.push(0x00);
        }
        raw.push(0xf1); // CALL
        raw.push(0x00); // STOP

        let (prog, cg) = build(&raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        let call_count: usize = fm
            .functions
            .keys()
            .map(|&fid| fm.calls_of(fid).count())
            .sum();
        assert_eq!(
            call_count, 1,
            "expected exactly 1 CALL across all functions"
        );
    }

    // ── functions_with_calls ─────────────────────────────────────────────────

    #[test]
    fn functions_with_calls_non_empty_when_call_present() {
        let mut raw: Vec<u8> = Vec::new();
        for _ in 0..7 {
            raw.push(0x60);
            raw.push(0x00);
        }
        raw.push(0xf1);
        raw.push(0x00);
        let (prog, cg) = build(&raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        assert!(!fm.functions_with_calls().is_empty());
    }

    #[test]
    fn functions_with_calls_empty_when_no_call() {
        // PUSH1 1  ADD  STOP — no external call
        let raw = &[0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let (prog, cg) = build(raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        assert!(fm.functions_with_calls().is_empty());
    }

    // ── stmt_by_id ───────────────────────────────────────────────────────────

    #[test]
    fn stmt_by_id_finds_stop() {
        let raw = &[0x00]; // STOP at PC 0
        let (prog, cg) = build(raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        let id = crate::tac::StmtId::from_pc(0);
        let found = fm.stmt_by_id(&id);
        assert!(found.is_some(), "expected to find Stop stmt by id");
    }

    // ── function_of_stmt ─────────────────────────────────────────────────────

    #[test]
    fn function_of_stmt_returns_owner() {
        let raw = &[0x00]; // STOP at PC 0
        let (prog, cg) = build(raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();
        let id = crate::tac::StmtId::from_pc(0);
        let owner = fm.function_of_stmt(&id);
        assert!(owner.is_some(), "expected owner function for Stop at PC 0");
    }

    // ── orphan blocks ─────────────────────────────────────────────────────────

    #[test]
    fn all_program_blocks_accounted_for() {
        // Every block in TacProgram must appear in exactly one function
        // (including the orphan bucket at usize::MAX).
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (prog, cg) = build(raw);
        let fm = TacFunctionMap::build(&prog, &cg).unwrap();

        let total_in_functions: usize = fm.functions.values().map(|f| f.block_count()).sum();

        assert_eq!(
            total_in_functions,
            prog.block_count(),
            "block count mismatch: functions have {total_in_functions}, \
             program has {}",
            prog.block_count()
        );
    }
}
