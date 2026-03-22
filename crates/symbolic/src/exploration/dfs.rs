//! Depth-first search exploration strategy.
//!
//! [`DfsExplorer`] reorders the `active` stash of a [`SimManager`] so that
//! the most recently discovered state is always explored next.  This gives
//! a stack-like (LIFO) traversal of the execution tree, which tends to
//! reach deep paths quickly and works well when the target statement is far
//! from the entry point.
//!
//! # Trade-offs
//!
//! - **Pros**: low memory usage; reaches terminal states quickly; good for
//!   contracts with long linear paths.
//! - **Cons**: may get stuck in deep but irrelevant branches before exploring
//!   paths that lead to a vulnerable CALL.  Combine with [`DirectedSearch`]
//!   for targeted analysis.
//!
//! # Usage
//!
//! ```ignore
//! let mut mgr = SimManager::new(&program, entry_state);
//! let dfs = DfsExplorer::new();
//! dfs.apply(&mut mgr);   // reorder active queue to LIFO
//! mgr.run(find, prune).unwrap();
//! ```

use crate::sim_manager::SimManager;
use crate::state::SymState;

// ---------------------------------------------------------------------------
// DfsExplorer
// ---------------------------------------------------------------------------

/// Depth-first exploration strategy.
///
/// Converts the SimManager's `active` queue from FIFO (default) to LIFO
/// by reversing it in place.  Call [`apply`](DfsExplorer::apply) once
/// before starting the main `run` loop, and again after each fork if you
/// want strict DFS ordering throughout.
pub struct DfsExplorer;

impl DfsExplorer {
    /// Create a new `DfsExplorer`.
    pub fn new() -> Self {
        Self
    }

    /// Reorder `mgr.active` so the most-recently-added state is at the front.
    ///
    /// The SimManager pops states from the front of the `active` deque, so
    /// placing the newest state first gives LIFO (depth-first) behaviour.
    pub fn apply<'ctx>(&self, mgr: &mut SimManager<'ctx>) {
        // Collect, reverse, rebuild.
        let states: Vec<SymState<'ctx>> = mgr.active.drain(..).collect();
        for s in states.into_iter().rev() {
            mgr.active.push_back(s);
        }
    }

    /// Reorder after every step by moving the last-added state to the front.
    ///
    /// This is a lightweight alternative to calling [`apply`](Self::apply)
    /// on the full queue: it only moves the single most-recently-inserted
    /// element, which is sufficient when the SimManager adds at most two
    /// states per step (one JUMPI fork).
    pub fn prioritise_latest<'ctx>(&self, mgr: &mut SimManager<'ctx>) {
        if mgr.active.len() < 2 {
            return;
        }
        if let Some(latest) = mgr.active.pop_back() {
            mgr.active.push_front(latest);
        }
    }
}

impl Default for DfsExplorer {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ExecContext, PartialConcreteStorage, SymState};
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::builder::build_cfg;
    use argus_ir::lifter::lift;
    use ruint::aliases::U256;
    use z3::{Config, Context};

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    fn make_entry<'ctx>(
        ctx: &'ctx Context,
        program: &'ctx argus_ir::lifter::TacProgram,
    ) -> SymState<'ctx> {
        let entry_block = *program.blocks.keys().next().unwrap();
        let exec_ctx = ExecContext::adversary_default(U256::ZERO, 1);
        let storage = PartialConcreteStorage::new(ctx);
        SymState::new_entry(ctx, exec_ctx, 1, entry_block, None, storage)
    }

    fn build(raw: &[u8]) -> argus_ir::lifter::TacProgram {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        lift(&cfg).unwrap()
    }

    // ── apply reverses order ─────────────────────────────────────────────────

    #[test]
    fn apply_reverses_active_queue() {
        let ctx = ctx();
        let program = build(&[0x00]);
        let e1 = make_entry(&ctx, &program);
        let e2 = make_entry(&ctx, &program);
        let e3 = make_entry(&ctx, &program);

        // Record XIDs to verify ordering.
        // We use stmt_idx as a proxy for identity since xid is always 1 here.
        // Instead, we manually assign distinct current_block values.
        let mut e1 = e1;
        e1.current_block = 10;
        let mut e2 = e2;
        e2.current_block = 20;
        let mut e3 = e3;
        e3.current_block = 30;

        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();
        mgr.active.push_back(e1);
        mgr.active.push_back(e2);
        mgr.active.push_back(e3);

        let dfs = DfsExplorer::new();
        dfs.apply(&mut mgr);

        // After reversal the front should be 30, then 20, then 10.
        let blocks: Vec<usize> = mgr.active.iter().map(|s| s.current_block).collect();
        assert_eq!(blocks, vec![30, 20, 10]);
    }

    // ── single state unchanged ───────────────────────────────────────────────

    #[test]
    fn apply_single_state_unchanged() {
        let ctx = ctx();
        let program = build(&[0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        let dfs = DfsExplorer::new();
        dfs.apply(&mut mgr);

        assert_eq!(mgr.active.len(), 1);
    }

    // ── prioritise_latest moves last to front ────────────────────────────────

    #[test]
    fn prioritise_latest_moves_last_to_front() {
        let ctx = ctx();
        let program = build(&[0x00]);

        let mut e1 = make_entry(&ctx, &program);
        e1.current_block = 1;
        let mut e2 = make_entry(&ctx, &program);
        e2.current_block = 2;
        let mut e3 = make_entry(&ctx, &program);
        e3.current_block = 3;

        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();
        mgr.active.push_back(e1);
        mgr.active.push_back(e2);
        mgr.active.push_back(e3);

        DfsExplorer::new().prioritise_latest(&mut mgr);

        assert_eq!(mgr.active.front().map(|s| s.current_block), Some(3));
        assert_eq!(mgr.active.back().map(|s| s.current_block), Some(2));
    }

    // ── empty queue does not panic ───────────────────────────────────────────

    #[test]
    fn apply_empty_queue_no_panic() {
        let ctx = ctx();
        let program = build(&[0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();

        DfsExplorer::new().apply(&mut mgr);
        assert!(mgr.active.is_empty());
    }

    // ── prioritise_latest on one state does nothing ──────────────────────────

    #[test]
    fn prioritise_latest_single_state_no_panic() {
        let ctx = ctx();
        let program = build(&[0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        DfsExplorer::new().prioritise_latest(&mut mgr);
        assert_eq!(mgr.active.len(), 1);
    }
}
