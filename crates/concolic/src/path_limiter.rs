//! Branch-table path limiter.
//!
//! [`PathLimiter`] enforces the paper's pruning heuristic: any execution
//! path that visits the branch table (injected at `0xe000` by the
//! deobfuscation pass) more than [`MAX_BRANCH_TABLE_VISITS`] times is
//! pruned.
//!
//! # Rationale
//!
//! The branch table is a dispatch hub — every indirect jump passes through
//! it.  A single execution path should enter the table once per logical
//! dispatch, not cycle through it repeatedly.  Capping visits at two
//! prevents cyclic exploration while preserving the contract's core logic
//! paths, matching SKANF's `path_limiter.py` behaviour.
//!
//! # Usage
//!
//! Pass [`PathLimiter::should_prune`] as the `prune` closure to
//! [`SimManager::run`]:
//!
//! ```ignore
//! let limiter = PathLimiter::new();
//! mgr.run(find_fn, |s| limiter.should_prune(s)).unwrap();
//! ```

use argus_common::constants::{BRANCH_TABLE_OFFSET, MAX_BRANCH_TABLE_VISITS};
use argus_symbolic::state::SymState;

// ---------------------------------------------------------------------------
// PathLimiter
// ---------------------------------------------------------------------------

/// Enforces the branch-table visit cap on active execution states.
///
/// Stateless — all per-path visit counts live inside [`SymState::branch_table_visits`].
pub struct PathLimiter {
    /// Maximum number of branch-table visits allowed per path.
    max_visits: usize,
}

impl PathLimiter {
    /// Create a `PathLimiter` with the default cap from
    /// [`MAX_BRANCH_TABLE_VISITS`].
    pub fn new() -> Self {
        Self {
            max_visits: MAX_BRANCH_TABLE_VISITS,
        }
    }

    /// Create a `PathLimiter` with a custom visit cap.
    ///
    /// Useful for testing or tuning analysis aggressiveness.
    pub fn with_cap(max_visits: usize) -> Self {
        Self { max_visits }
    }

    /// Return `true` iff `state` should be pruned.
    ///
    /// A state is pruned when its branch-table visit count exceeds
    /// `max_visits`.  The count is maintained by
    /// [`SymState::record_block`] which increments it each time the
    /// state enters [`BRANCH_TABLE_OFFSET`].
    pub fn should_prune(&self, state: &SymState<'_>) -> bool {
        state.branch_table_visits > self.max_visits
    }

    /// Return the configured visit cap.
    pub fn max_visits(&self) -> usize {
        self.max_visits
    }
}

impl Default for PathLimiter {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// visit_count_for — test helper
// ---------------------------------------------------------------------------

/// Count how many times `BRANCH_TABLE_OFFSET` appears in `state.trace`.
///
/// Used in tests to verify that [`SymState::record_block`] tracks visits
/// correctly independently of the `branch_table_visits` field.
pub fn visit_count_for(state: &SymState<'_>, block_id: usize) -> usize {
    state.trace.iter().filter(|&&b| b == block_id).count()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::builder::build_cfg;
    use argus_ir::lifter::lift;
    use argus_symbolic::state::{ExecContext, PartialConcreteStorage, SymState};
    use ruint::aliases::U256;
    use z3::{Config, Context};

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    fn make_state<'ctx>(ctx: &'ctx Context) -> SymState<'ctx> {
        let insns = disassemble(&[0x00]).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        let prog = lift(&cfg).unwrap();
        let entry = *prog.blocks.keys().next().unwrap();
        let exec_ctx = ExecContext::adversary_default(U256::ZERO, 1);
        let storage = PartialConcreteStorage::new(ctx);
        SymState::new_entry(ctx, exec_ctx, 1, entry, None, storage)
    }

    // ── default cap ─────────────────────────────────────────────────────────

    #[test]
    fn default_cap_matches_constant() {
        let limiter = PathLimiter::new();
        assert_eq!(limiter.max_visits(), MAX_BRANCH_TABLE_VISITS);
    }

    // ── no visits — not pruned ────────────────────────────────────────────────

    #[test]
    fn zero_visits_not_pruned() {
        let ctx = ctx();
        let state = make_state(&ctx);
        let limiter = PathLimiter::new();
        assert!(!limiter.should_prune(&state));
    }

    // ── within limit — not pruned ─────────────────────────────────────────────

    #[test]
    fn within_limit_not_pruned() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::new();

        // Record exactly MAX_BRANCH_TABLE_VISITS visits.
        for _ in 0..MAX_BRANCH_TABLE_VISITS {
            state.record_block(BRANCH_TABLE_OFFSET);
        }
        assert_eq!(state.branch_table_visits, MAX_BRANCH_TABLE_VISITS);
        assert!(!limiter.should_prune(&state));
    }

    // ── exceeds limit — pruned ────────────────────────────────────────────────

    #[test]
    fn exceeds_limit_is_pruned() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::new();

        // One visit beyond the cap.
        for _ in 0..=MAX_BRANCH_TABLE_VISITS {
            state.record_block(BRANCH_TABLE_OFFSET);
        }
        assert!(limiter.should_prune(&state));
    }

    // ── custom cap ───────────────────────────────────────────────────────────

    #[test]
    fn custom_cap_respected() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::with_cap(5);

        for _ in 0..=5 {
            state.record_block(BRANCH_TABLE_OFFSET);
        }
        assert!(limiter.should_prune(&state));
    }

    #[test]
    fn custom_cap_not_pruned_at_limit() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::with_cap(5);

        for _ in 0..5 {
            state.record_block(BRANCH_TABLE_OFFSET);
        }
        assert!(!limiter.should_prune(&state));
    }

    // ── non-table blocks do not increment counter ─────────────────────────────

    #[test]
    fn non_table_blocks_do_not_count() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::new();

        // Visit many non-table blocks.
        for i in 0..100 {
            state.record_block(i);
        }
        assert_eq!(state.branch_table_visits, 0);
        assert!(!limiter.should_prune(&state));
    }

    // ── visit_count_for helper ────────────────────────────────────────────────

    #[test]
    fn visit_count_for_counts_correctly() {
        let ctx = ctx();
        let mut state = make_state(&ctx);

        state.record_block(BRANCH_TABLE_OFFSET);
        state.record_block(0x10);
        state.record_block(BRANCH_TABLE_OFFSET);

        assert_eq!(visit_count_for(&state, BRANCH_TABLE_OFFSET), 2);
        assert_eq!(visit_count_for(&state, 0x10), 1);
        assert_eq!(visit_count_for(&state, 0x99), 0);
    }

    // ── state.branch_table_exceeded mirrors limiter ───────────────────────────

    #[test]
    fn state_branch_table_exceeded_mirrors_limiter() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::new();

        for _ in 0..=MAX_BRANCH_TABLE_VISITS {
            state.record_block(BRANCH_TABLE_OFFSET);
        }

        assert_eq!(
            limiter.should_prune(&state),
            state.branch_table_exceeded(),
            "PathLimiter and SymState must agree on pruning decision"
        );
    }

    // ── zero cap prunes immediately on first visit ────────────────────────────

    #[test]
    fn zero_cap_prunes_on_first_visit() {
        let ctx = ctx();
        let mut state = make_state(&ctx);
        let limiter = PathLimiter::with_cap(0);

        assert!(!limiter.should_prune(&state)); // no visits yet

        state.record_block(BRANCH_TABLE_OFFSET);
        assert!(limiter.should_prune(&state)); // first visit → pruned
    }
}
