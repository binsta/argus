//! Priority-queue exploration strategy.
//!
//! [`Prioritizer`] reorders the `active` stash of a [`SimManager`] by a
//! caller-supplied scoring function.  States with the **lowest** score are
//! explored first (min-heap semantics).
//!
//! # Typical usage
//!
//! Pair with [`DirectedSearch`] to always explore the state closest to a
//! target CALL instruction:
//!
//! ```ignore
//! let ds = DirectedSearch::from_target_block(&cfg, target_block);
//! let p  = Prioritizer::new(|state| ds.score(state.current_block));
//! p.apply(&mut mgr);
//! mgr.run(find, prune).unwrap();
//! ```
//!
//! # Re-application
//!
//! Call [`apply`](Prioritizer::apply) after each `step_all` iteration if
//! the score landscape changes as new states are forked.  For most analyses
//! one call before `run` is sufficient because distances are static.
//!
//! [`DirectedSearch`]: super::directed::DirectedSearch

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::collections::VecDeque;

use crate::sim_manager::SimManager;
use crate::state::SymState;

// ---------------------------------------------------------------------------
// ScoredState — wrapper for BinaryHeap ordering
// ---------------------------------------------------------------------------

/// A [`SymState`] paired with its computed score.
///
/// [`BinaryHeap`] is a max-heap; we wrap scores in [`Reverse`] to obtain
/// min-heap behaviour (lowest score = highest priority).
struct ScoredState<'ctx> {
    score: Reverse<i64>,
    state: SymState<'ctx>,
}

impl<'ctx> PartialEq for ScoredState<'ctx> {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score
    }
}

impl<'ctx> Eq for ScoredState<'ctx> {}

impl<'ctx> PartialOrd for ScoredState<'ctx> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<'ctx> Ord for ScoredState<'ctx> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse so that the BinaryHeap pops the *lowest* score first.
        self.score.cmp(&other.score)
    }
}

// ---------------------------------------------------------------------------
// Prioritizer
// ---------------------------------------------------------------------------

/// Reorders active states by a caller-supplied scoring function.
///
/// The scoring function receives a reference to a [`SymState`] and returns
/// an `i64`.  **Lower scores are explored first.**
pub struct Prioritizer<F>
where
    F: Fn(&SymState<'_>) -> i64,
{
    score_fn: F,
}

impl<F> Prioritizer<F>
where
    F: Fn(&SymState<'_>) -> i64,
{
    /// Create a new `Prioritizer` with `score_fn` as the scoring function.
    pub fn new(score_fn: F) -> Self {
        Self { score_fn }
    }

    /// Reorder `mgr.active` so that the lowest-scored state is at the front.
    ///
    /// All states in `active` are extracted, scored, sorted via a
    /// [`BinaryHeap`], then reinserted in ascending score order.
    pub fn apply<'ctx>(&self, mgr: &mut SimManager<'ctx>) {
        let states: Vec<SymState<'ctx>> = mgr.active.drain(..).collect();

        let mut heap: BinaryHeap<ScoredState<'ctx>> = BinaryHeap::with_capacity(states.len());
        for s in states {
            let score = Reverse((self.score_fn)(&s));
            heap.push(ScoredState { score, state: s });
        }

        // Pop from heap in min-score order and push to the back of active.
        // The front of active is explored first, so the lowest-scored state
        // ends up being processed first.
        let mut ordered: VecDeque<SymState<'ctx>> = VecDeque::with_capacity(heap.len());
        while let Some(scored) = heap.pop() {
            ordered.push_back(scored.state);
        }
        mgr.active = ordered;
    }
}

// ---------------------------------------------------------------------------
// Convenience constructor — distance-based scoring
// ---------------------------------------------------------------------------

/// Build a [`Prioritizer`] that scores states by their shortest-path
/// distance to `target_block` in the CFG.
///
/// This is the standard pairing used throughout the paper's directed search:
/// states closer to the target CALL block are explored first.
pub fn distance_prioritizer(
    distances: std::sync::Arc<std::collections::HashMap<usize, u64>>,
) -> Prioritizer<impl Fn(&SymState<'_>) -> i64> {
    use super::directed::UNREACHABLE;
    Prioritizer::new(move |state: &SymState<'_>| {
        let d = distances
            .get(&state.current_block)
            .copied()
            .unwrap_or(UNREACHABLE);
        if d >= UNREACHABLE {
            i64::MAX
        } else {
            d as i64
        }
    })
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

    fn build_program(raw: &[u8]) -> argus_ir::lifter::TacProgram {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        lift(&cfg).unwrap()
    }

    fn make_state<'ctx>(
        ctx: &'ctx Context,
        program: &'ctx argus_ir::lifter::TacProgram,
        block_id: usize,
    ) -> SymState<'ctx> {
        let exec_ctx = ExecContext::adversary_default(U256::ZERO, 1);
        let storage = PartialConcreteStorage::new(ctx);
        let mut s = SymState::new_entry(ctx, exec_ctx, 1, 0, None, storage);
        s.current_block = block_id;
        s
    }

    // ── lowest score comes first ─────────────────────────────────────────────

    #[test]
    fn lowest_score_state_is_at_front() {
        let ctx = ctx();
        let program = build_program(&[0x00]);

        let mut s_low = make_state(&ctx, &program, 10);
        let mut s_mid = make_state(&ctx, &program, 20);
        let mut s_high = make_state(&ctx, &program, 30);

        // Assign distinct current_block values as score proxy.
        // Score function: current_block value as score.
        let entry = make_state(&ctx, &program, 0);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();
        mgr.active.push_back(s_high); // score 30
        mgr.active.push_back(s_low); // score 10
        mgr.active.push_back(s_mid); // score 20

        let p = Prioritizer::new(|s: &SymState<'_>| s.current_block as i64);
        p.apply(&mut mgr);

        let order: Vec<usize> = mgr.active.iter().map(|s| s.current_block).collect();
        assert_eq!(
            order,
            vec![10, 20, 30],
            "states must be in ascending score order"
        );
    }

    // ── equal scores preserve all states ─────────────────────────────────────

    #[test]
    fn equal_score_preserves_count() {
        let ctx = ctx();
        let program = build_program(&[0x00]);

        let entry = make_state(&ctx, &program, 0);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();

        for _ in 0..5 {
            mgr.active.push_back(make_state(&ctx, &program, 0));
        }

        let p = Prioritizer::new(|_: &SymState<'_>| 0i64);
        p.apply(&mut mgr);

        assert_eq!(mgr.active.len(), 5, "no states should be dropped");
    }

    // ── empty queue does not panic ───────────────────────────────────────────

    #[test]
    fn apply_empty_queue_no_panic() {
        let ctx = ctx();
        let program = build_program(&[0x00]);
        let entry = make_state(&ctx, &program, 0);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();

        let p = Prioritizer::new(|_: &SymState<'_>| 0i64);
        p.apply(&mut mgr);

        assert!(mgr.active.is_empty());
    }

    // ── single state unchanged ───────────────────────────────────────────────

    #[test]
    fn single_state_remains_at_front() {
        let ctx = ctx();
        let program = build_program(&[0x00]);
        let mut s = make_state(&ctx, &program, 42);
        s.current_block = 42;

        let entry = make_state(&ctx, &program, 0);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();
        mgr.active.push_back(s);

        let p = Prioritizer::new(|s: &SymState<'_>| s.current_block as i64);
        p.apply(&mut mgr);

        assert_eq!(mgr.active.front().map(|s| s.current_block), Some(42));
    }

    // ── distance_prioritizer compiles and runs ────────────────────────────────

    #[test]
    fn distance_prioritizer_applies_without_panic() {
        let ctx = ctx();
        let program = build_program(&[0x00]);

        let mut distances = std::collections::HashMap::new();
        distances.insert(0usize, 0u64);
        let arc = std::sync::Arc::new(distances);

        let entry = make_state(&ctx, &program, 0);
        let mut mgr = SimManager::new(&program, entry);

        let p = distance_prioritizer(arc);
        p.apply(&mut mgr);

        assert_eq!(mgr.active.len(), 1);
    }

    // ── negative scores handled correctly ────────────────────────────────────

    #[test]
    fn negative_scores_sorted_correctly() {
        let ctx = ctx();
        let program = build_program(&[0x00]);

        let entry = make_state(&ctx, &program, 0);
        let mut mgr = SimManager::new(&program, entry);
        mgr.active.clear();

        let mut s1 = make_state(&ctx, &program, 1);
        s1.current_block = 1;
        let mut s2 = make_state(&ctx, &program, 2);
        s2.current_block = 2;
        let mut s3 = make_state(&ctx, &program, 3);
        s3.current_block = 3;

        mgr.active.push_back(s3);
        mgr.active.push_back(s1);
        mgr.active.push_back(s2);

        // Score: negate block_id so block 3 has score -3 (lowest = first).
        let p = Prioritizer::new(|s: &SymState<'_>| -(s.current_block as i64));
        p.apply(&mut mgr);

        let order: Vec<usize> = mgr.active.iter().map(|s| s.current_block).collect();
        assert_eq!(
            order,
            vec![3, 2, 1],
            "highest block_id (most negative score) first"
        );
    }
}
