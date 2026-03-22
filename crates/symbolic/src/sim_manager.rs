//! Simulation Manager — orchestrates symbolic execution across all paths.
//!
//! ## Design (mirrors Greed's `sim_manager.py`)
//!
//! The `SimManager` maintains five stash queues:
//!
//! | Stash      | Meaning                                          |
//! |------------|--------------------------------------------------|
//! | `active`   | States currently being stepped                  |
//! | `found`    | States that matched the `find` predicate         |
//! | `pruned`   | States discarded by the `prune` predicate        |
//! | `deadended`| States that reached STOP / RETURN normally       |
//! | `errored`  | States that hit REVERT / INVALID                 |
//!
//! Each call to `step_all()` advances every active state by one TAC
//! statement, applying `find` / `prune` predicates and moving states
//! between stashes accordingly.
//!
//! `run()` loops until `active` is empty or a termination condition fires.

use std::collections::VecDeque;

use argus_common::constants::MAX_ACTIVE_STATES;
use argus_common::error::{ArgusError, ArgusResult};
use argus_ir::lifter::TacProgram;
use argus_ir::tac::TacStmt;

use crate::executor::{step, StepResult};
use crate::state::{Stash, SymState};
use z3::ast::Ast;

// ---------------------------------------------------------------------------
// SimManager
// ---------------------------------------------------------------------------

pub struct SimManager<'ctx> {
    // ── Stashes ──────────────────────────────────────────────────────────────
    pub active: VecDeque<SymState<'ctx>>,
    pub found: Vec<SymState<'ctx>>,
    pub pruned: Vec<SymState<'ctx>>,
    pub deadended: Vec<SymState<'ctx>>,
    pub errored: Vec<SymState<'ctx>>,

    // ── TAC program ──────────────────────────────────────────────────────────
    program: &'ctx TacProgram,

    // ── Step counter (for logging) ───────────────────────────────────────────
    pub steps: u64,
}

impl<'ctx> SimManager<'ctx> {
    /// Create a new `SimManager` with one entry state.
    pub fn new(program: &'ctx TacProgram, entry: SymState<'ctx>) -> Self {
        let mut active = VecDeque::new();
        active.push_back(entry);
        Self {
            active,
            found: Vec::new(),
            pruned: Vec::new(),
            deadended: Vec::new(),
            errored: Vec::new(),
            program,
            steps: 0,
        }
    }

    // ── Convenience accessors ────────────────────────────────────────────────

    /// True iff there are no more active states to explore.
    pub fn is_done(&self) -> bool {
        self.active.is_empty()
    }

    /// Number of states across all stashes.
    pub fn total_states(&self) -> usize {
        self.active.len()
            + self.found.len()
            + self.pruned.len()
            + self.deadended.len()
            + self.errored.len()
    }

    /// Move the first found state out of the `found` stash.
    pub fn take_found(&mut self) -> Option<SymState<'ctx>> {
        if self.found.is_empty() {
            None
        } else {
            Some(self.found.remove(0))
        }
    }

    // ── Main exploration loop ────────────────────────────────────────────────

    /// Run until `active` is empty or a termination predicate fires.
    ///
    /// * `find`  — move a state to `found` when this returns `true`.
    /// * `prune` — discard a state when this returns `true`.
    ///
    /// Returns `Ok(())` when exploration completes normally.
    /// Returns `Err(ArgusError::StateExplosion)` if the active queue
    /// exceeds `MAX_ACTIVE_STATES`.
    pub fn run<F, P>(&mut self, find: F, prune: P) -> ArgusResult<()>
    where
        F: Fn(&SymState<'ctx>) -> bool,
        P: Fn(&SymState<'ctx>) -> bool,
    {
        while !self.active.is_empty() {
            if self.active.len() > MAX_ACTIVE_STATES {
                return Err(ArgusError::StateExplosion {
                    count: self.active.len(),
                });
            }

            self.step_all(&find, &prune)?;

            // Stop as soon as we have at least one found state.
            if !self.found.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Advance every active state by one statement.
    ///
    /// States that match `find` → moved to `found`.
    /// States that match `prune` → moved to `pruned`.
    /// States that terminate → moved to `deadended` / `errored`.
    /// States that fork (JUMPI) → both children pushed to `active`.
    fn step_all<F, P>(&mut self, find: &F, prune: &P) -> ArgusResult<()>
    where
        F: Fn(&SymState<'ctx>) -> bool,
        P: Fn(&SymState<'ctx>) -> bool,
    {
        // Drain the current active queue into a temporary vec so we can
        // push new states (forks) back into `active` without borrow issues.
        let current: Vec<SymState<'ctx>> = self.active.drain(..).collect();

        for mut state in current {
            self.steps += 1;

            // ── Pruning check (before stepping) ──────────────────────────────
            if prune(&state) || state.branch_table_exceeded() {
                state.stash = Stash::Pruned;
                self.pruned.push(state);
                continue;
            }

            // ── Find check (before stepping) ─────────────────────────────────
            if find(&state) {
                state.stash = Stash::Found;
                self.found.push(state);
                continue;
            }

            // ── Fetch current statement ───────────────────────────────────────
            let stmt = match self.current_stmt(&state) {
                Some(s) => s.clone(),
                None => {
                    // No more statements in this block — deadend.
                    state.stash = Stash::Deadended;
                    self.deadended.push(state);
                    continue;
                }
            };

            // ── Step ─────────────────────────────────────────────────────────
            let result = match step(&mut state, &stmt) {
                Ok(r) => r,
                Err(_) => {
                    state.stash = Stash::Errored;
                    self.errored.push(state);
                    continue;
                }
            };

            // ── Dispatch step result ──────────────────────────────────────────
            match result {
                StepResult::Continue => {
                    advance_stmt(&mut state);
                    self.active.push_back(state);
                }

                StepResult::Stopped => {
                    state.stash = Stash::Deadended;
                    self.deadended.push(state);
                }

                StepResult::Reverted => {
                    state.stash = Stash::Errored;
                    self.errored.push(state);
                }

                StepResult::CallReached => {
                    // Check find predicate — a CALL statement is the typical
                    // target for vulnerability detection.
                    if find(&state) {
                        state.stash = Stash::Found;
                        self.found.push(state);
                    } else {
                        // Continue past the CALL.
                        advance_stmt(&mut state);
                        self.active.push_back(state);
                    }
                }

                StepResult::Jump { target } => match self.resolve_block(target) {
                    Some(_) => {
                        state.current_block = target;
                        state.stmt_idx = 0;
                        state.record_block(target);
                        self.active.push_back(state);
                    }
                    None => {
                        state.stash = Stash::Errored;
                        self.errored.push(state);
                    }
                },

                StepResult::ConditionalJump {
                    true_target,
                    false_target: _placeholder,
                    concrete_taken,
                } => {
                    // Resolve the actual fall-through block from the CFG.
                    let fall_through = self.next_block_after(&state);

                    match concrete_taken {
                        Some(true) => {
                            // Concrete: always take true branch.
                            if self.resolve_block(true_target).is_some() {
                                state.current_block = true_target;
                                state.stmt_idx = 0;
                                state.record_block(true_target);
                                self.active.push_back(state);
                            } else {
                                state.stash = Stash::Errored;
                                self.errored.push(state);
                            }
                        }

                        Some(false) => {
                            // Concrete: always take false branch.
                            if let Some(ft) = fall_through {
                                state.current_block = ft;
                                state.stmt_idx = 0;
                                state.record_block(ft);
                                self.active.push_back(state);
                            } else {
                                state.stash = Stash::Deadended;
                                self.deadended.push(state);
                            }
                        }

                        None => {
                            // Symbolic condition — fork into two paths.
                            self.fork_jumpi(state, &stmt, true_target, fall_through);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    // ── Fork helpers ─────────────────────────────────────────────────────────

    /// Fork `state` at a symbolic JUMPI into true and false branches.
    fn fork_jumpi(
        &mut self,
        state: SymState<'ctx>,
        stmt: &TacStmt,
        true_target: usize,
        false_target: Option<usize>,
    ) {
        // Extract the condition operand from the JumpI statement.
        let condition_bv = match stmt {
            TacStmt::JumpI { condition, .. } => state.eval_operand(condition),
            _ => return,
        };

        let zero = crate::bitvec::Bv256::zero(state.ctx);
        let ctx = state.ctx;

        // True branch: condition != 0
        let true_cond = z3::ast::Bool::not(&condition_bv.as_z3()._eq(zero.as_z3()));
        // False branch: condition == 0
        let false_cond = condition_bv.as_z3()._eq(zero.as_z3());

        // Clone state for true branch.
        let (mut tb, mut fb) = state.fork(&true_cond);

        // True branch: check SAT before enqueuing.
        if tb.is_sat() {
            if self.resolve_block(true_target).is_some() {
                tb.current_block = true_target;
                tb.stmt_idx = 0;
                tb.record_block(true_target);
                self.active.push_back(tb);
            }
        }

        // False branch.
        if fb.is_sat() {
            if let Some(ft) = false_target {
                fb.current_block = ft;
                fb.stmt_idx = 0;
                fb.record_block(ft);
                self.active.push_back(fb);
            }
        }
    }

    // ── Block / statement resolution ─────────────────────────────────────────

    /// Return the `TacStmt` at the current (block, stmt_idx) in `state`.
    fn current_stmt(&self, state: &SymState<'ctx>) -> Option<&TacStmt> {
        self.program
            .blocks
            .get(&state.current_block)
            .and_then(|b| b.stmts.get(state.stmt_idx))
    }

    /// True iff `block_id` exists in the program.
    fn resolve_block(&self, block_id: usize) -> Option<()> {
        self.program.blocks.get(&block_id).map(|_| ())
    }

    /// Return the block that follows `state.current_block` in program order
    /// (used as the JUMPI fall-through target).
    fn next_block_after(&self, state: &SymState<'ctx>) -> Option<usize> {
        let mut iter = self.program.blocks.keys();
        // Advance until we find the current block, then return the next key.
        while let Some(&k) = iter.next() {
            if k == state.current_block {
                return iter.next().copied();
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// State advancement helper
// ---------------------------------------------------------------------------

/// Advance `state` to the next statement within the current block, or
/// mark as deadended if the block is exhausted.
fn advance_stmt(state: &mut SymState) {
    state.stmt_idx += 1;
    // If we have stepped past the end of the block the SimManager will
    // detect `current_stmt() == None` on the next iteration and deadend.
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

    fn make_entry<'ctx>(ctx: &'ctx Context, program: &'ctx TacProgram) -> SymState<'ctx> {
        let entry_block = *program.blocks.keys().next().unwrap();
        let exec_ctx = ExecContext::adversary_default(U256::ZERO, 1);
        let storage = PartialConcreteStorage::new(ctx);
        SymState::new_entry(ctx, exec_ctx, 1, entry_block, None, storage)
    }

    fn build_program(raw: &[u8]) -> TacProgram {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        lift(&cfg).unwrap()
    }

    // ── single STOP deadends ─────────────────────────────────────────────────

    #[test]
    fn single_stop_deadends() {
        let ctx = ctx();
        let program = build_program(&[0x00]); // STOP
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        mgr.run(|_| false, |_| false).unwrap();

        assert!(mgr.active.is_empty());
        assert_eq!(mgr.deadended.len(), 1);
        assert_eq!(mgr.found.len(), 0);
    }

    // ── find predicate fires ─────────────────────────────────────────────────

    #[test]
    fn find_predicate_moves_to_found() {
        let ctx = ctx();
        // PUSH1 0x00  STOP
        let program = build_program(&[0x60, 0x00, 0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        // Fire find immediately on the first state.
        mgr.run(|_| true, |_| false).unwrap();

        assert_eq!(mgr.found.len(), 1);
        assert!(mgr.active.is_empty());
    }

    // ── prune predicate fires ────────────────────────────────────────────────

    #[test]
    fn prune_predicate_moves_to_pruned() {
        let ctx = ctx();
        let program = build_program(&[0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        mgr.run(|_| false, |_| true).unwrap();

        assert_eq!(mgr.pruned.len(), 1);
        assert!(mgr.active.is_empty());
        assert!(mgr.found.is_empty());
    }

    // ── REVERT moves to errored ──────────────────────────────────────────────

    #[test]
    fn revert_moves_to_errored() {
        let ctx = ctx();
        // PUSH1 0x00  PUSH1 0x00  REVERT
        let program = build_program(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        mgr.run(|_| false, |_| false).unwrap();

        assert!(mgr.active.is_empty());
        assert_eq!(mgr.errored.len(), 1);
    }

    // ── total_states count ───────────────────────────────────────────────────

    #[test]
    fn total_states_counts_all_stashes() {
        let ctx = ctx();
        let program = build_program(&[0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        assert_eq!(mgr.total_states(), 1);
        mgr.run(|_| false, |_| false).unwrap();
        assert_eq!(mgr.total_states(), 1); // moved to deadended
    }

    // ── take_found ───────────────────────────────────────────────────────────

    #[test]
    fn take_found_removes_from_found() {
        let ctx = ctx();
        let program = build_program(&[0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        mgr.run(|_| true, |_| false).unwrap();
        assert_eq!(mgr.found.len(), 1);

        let taken = mgr.take_found();
        assert!(taken.is_some());
        assert_eq!(mgr.found.len(), 0);
    }

    // ── step counter increments ──────────────────────────────────────────────

    #[test]
    fn step_counter_increments() {
        let ctx = ctx();
        // PUSH1 0x01  STOP — two statements
        let program = build_program(&[0x60, 0x01, 0x00]);
        let entry = make_entry(&ctx, &program);
        let mut mgr = SimManager::new(&program, entry);

        mgr.run(|_| false, |_| false).unwrap();
        assert!(mgr.steps >= 1, "step counter must increment");
    }
}
