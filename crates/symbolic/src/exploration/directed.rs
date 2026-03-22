//! Directed search exploration strategy.
//!
//! [`DirectedSearch`] guides symbolic execution toward a specific target
//! statement by scoring each active state with its shortest-path distance
//! to the target in the CFG.  States closer to the target are explored
//! first, dramatically reducing the number of steps needed to reach a
//! vulnerable CALL instruction.
//!
//! # Algorithm
//!
//! 1. At construction, run Dijkstra's algorithm backwards from the target
//!    block to every other block in the CFG, computing the minimum number
//!    of block-to-block hops to reach the target.
//! 2. Each active state is scored by looking up `distance[state.current_block]`.
//!    A distance of zero means the state is already in the target block.
//!    Unknown blocks (unreachable) receive distance [`UNREACHABLE`].
//! 3. The [`Prioritizer`] uses these scores to keep the active queue sorted.
//!
//! # Integration
//!
//! [`DirectedSearch`] only computes distances — it does not reorder the
//! queue itself.  Pass its scores to [`Prioritizer`] which owns the
//! ordering logic.

use std::collections::{BTreeMap, HashMap};

use petgraph::algo::dijkstra;
use petgraph::graph::NodeIndex;

use argus_cfg::builder::Cfg;
use argus_ir::tac::StmtId;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Distance assigned to blocks that cannot reach the target.
pub const UNREACHABLE: u64 = u64::MAX / 2;

// ---------------------------------------------------------------------------
// DirectedSearch
// ---------------------------------------------------------------------------

/// Computes shortest-path distances from every CFG block to a target block.
///
/// Distances are expressed in *block hops* (each CFG edge has weight 1).
/// The target block itself has distance 0.
pub struct DirectedSearch {
    /// Maps `BlockId` → minimum hop distance to the target block.
    pub distances: HashMap<usize, u64>,
    /// The target block PC.
    pub target_block: usize,
}

impl DirectedSearch {
    /// Build a `DirectedSearch` that guides execution toward the block
    /// containing `target_stmt_id`.
    ///
    /// `stmt_to_block` maps every `StmtId` string to its containing block's
    /// entry PC.  If the target statement is not found every block receives
    /// [`UNREACHABLE`].
    pub fn new(cfg: &Cfg, target_stmt_id: &StmtId, stmt_to_block: &HashMap<String, usize>) -> Self {
        let target_block = match stmt_to_block.get(&target_stmt_id.0) {
            Some(&bid) => bid,
            None => {
                // Target not found — all distances are UNREACHABLE.
                let distances = cfg.blocks.keys().map(|&bid| (bid, UNREACHABLE)).collect();
                return Self {
                    distances,
                    target_block: 0,
                };
            }
        };

        Self {
            distances: compute_distances(cfg, target_block),
            target_block,
        }
    }

    /// Build a `DirectedSearch` directly from a target block PC.
    ///
    /// Useful when the caller already knows which block contains the target
    /// statement (e.g. the vulnerability oracle resolved it earlier).
    pub fn from_target_block(cfg: &Cfg, target_block: usize) -> Self {
        Self {
            distances: compute_distances(cfg, target_block),
            target_block,
        }
    }

    /// Return the distance from `block_id` to the target block.
    ///
    /// Returns [`UNREACHABLE`] if the block cannot reach the target.
    pub fn distance(&self, block_id: usize) -> u64 {
        self.distances
            .get(&block_id)
            .copied()
            .unwrap_or(UNREACHABLE)
    }

    /// Score a state for the [`Prioritizer`].
    ///
    /// Lower score = closer to target = explored first.
    /// We negate so that a min-heap (lowest score first) works correctly
    /// when wrapped in `std::cmp::Reverse`.
    pub fn score(&self, block_id: usize) -> i64 {
        let d = self.distance(block_id);
        if d >= UNREACHABLE {
            i64::MAX
        } else {
            d as i64
        }
    }
}

// ---------------------------------------------------------------------------
// Distance computation
// ---------------------------------------------------------------------------

/// Run Dijkstra on the **reversed** CFG to compute, for every block,
/// the shortest distance to `target_block`.
///
/// Reversing the graph lets us run a single Dijkstra from the target and
/// obtain all-sources shortest paths in one pass.
fn compute_distances(cfg: &Cfg, target_block: usize) -> HashMap<usize, u64> {
    // Build a reversed petgraph from the CFG's edge list.
    let mut rev: petgraph::graph::DiGraph<usize, ()> = petgraph::graph::DiGraph::new();
    let mut node_map: HashMap<usize, NodeIndex> = HashMap::new();

    // Add all nodes.
    for &bid in cfg.blocks.keys() {
        let ni = rev.add_node(bid);
        node_map.insert(bid, ni);
    }

    // Add reversed edges: for every forward edge A → B, add B → A.
    for (bid, block) in &cfg.blocks {
        let from = node_map[bid];
        for succ in block.exit.successors() {
            if let Some(&to) = node_map.get(&succ) {
                // Reversed: `to` → `from`
                rev.add_edge(to, from, ());
            }
        }
    }

    // Dijkstra from `target_block` on the reversed graph.
    let start = match node_map.get(&target_block) {
        Some(&ni) => ni,
        None => {
            // Target block not in CFG.
            return cfg.blocks.keys().map(|&b| (b, UNREACHABLE)).collect();
        }
    };

    let raw: HashMap<NodeIndex, u64> = dijkstra(&rev, start, None, |_| 1u64);

    // Translate NodeIndex → BlockId.
    cfg.blocks
        .keys()
        .map(|&bid| {
            let ni = node_map[&bid];
            let dist = raw.get(&ni).copied().unwrap_or(UNREACHABLE);
            (bid, dist)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Helper: build a stmt_id → block map from a TacProgram
// ---------------------------------------------------------------------------

/// Build a mapping from `StmtId` string → containing block PC for all
/// statements in `program`.
///
/// Used when constructing a [`DirectedSearch`] from a `StmtId`.
pub fn build_stmt_to_block(program: &argus_ir::lifter::TacProgram) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (&bid, block) in &program.blocks {
        for stmt in &block.stmts {
            map.insert(stmt.id().0.clone(), bid);
        }
    }
    map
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
    use argus_ir::tac::StmtId;

    fn build(raw: &[u8]) -> (Cfg, argus_ir::lifter::TacProgram) {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        let prog = lift(&cfg).unwrap();
        (cfg, prog)
    }

    // ── target block distance is zero ────────────────────────────────────────

    #[test]
    fn target_block_has_distance_zero() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (cfg, _) = build(raw);
        let ds = DirectedSearch::from_target_block(&cfg, 4);
        assert_eq!(ds.distance(4), 0, "target block must have distance 0");
    }

    // ── predecessor has distance one ─────────────────────────────────────────

    #[test]
    fn predecessor_block_has_distance_one() {
        // Block 0 → Block 4 (direct jump)
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (cfg, _) = build(raw);
        let ds = DirectedSearch::from_target_block(&cfg, 4);
        assert_eq!(ds.distance(0), 1, "block 0 is one hop from block 4");
    }

    // ── unreachable block gets UNREACHABLE distance ───────────────────────────

    #[test]
    fn unreachable_block_gets_max_distance() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (cfg, _) = build(raw);
        // Target block 0 — block 3 (INVALID) has no path to block 0.
        let ds = DirectedSearch::from_target_block(&cfg, 0);
        let d = ds.distance(3);
        assert_eq!(d, UNREACHABLE, "isolated block should be UNREACHABLE");
    }

    // ── score negative for reachable, MAX for unreachable ────────────────────

    #[test]
    fn score_reachable_is_non_negative() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (cfg, _) = build(raw);
        let ds = DirectedSearch::from_target_block(&cfg, 4);
        assert!(ds.score(0) >= 0);
        assert!(ds.score(4) == 0);
    }

    #[test]
    fn score_unreachable_is_i64_max() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (cfg, _) = build(raw);
        let ds = DirectedSearch::from_target_block(&cfg, 0);
        assert_eq!(ds.score(3), i64::MAX);
    }

    // ── build_stmt_to_block covers all statements ─────────────────────────────

    #[test]
    fn stmt_to_block_covers_all_stmts() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (_, prog) = build(raw);
        let map = build_stmt_to_block(&prog);
        let total_stmts: usize = prog.blocks.values().map(|b| b.stmts.len()).sum();
        assert_eq!(
            map.len(),
            total_stmts,
            "every statement must appear in the map"
        );
    }

    // ── unknown target stmt returns UNREACHABLE for all blocks ────────────────

    #[test]
    fn unknown_target_stmt_all_unreachable() {
        let raw = &[0x00];
        let (cfg, prog) = build(raw);
        let map = build_stmt_to_block(&prog);
        let unknown_id = StmtId::from_pc(0xdead);
        let ds = DirectedSearch::new(&cfg, &unknown_id, &map);
        for &bid in cfg.blocks.keys() {
            assert_eq!(
                ds.distance(bid),
                UNREACHABLE,
                "unknown target must yield UNREACHABLE for block {bid}"
            );
        }
    }

    // ── known target stmt resolves correctly ──────────────────────────────────

    #[test]
    fn known_target_stmt_resolves_to_correct_block() {
        // STOP at PC 0 — the Stop stmt is in block 0.
        let raw = &[0x00];
        let (cfg, prog) = build(raw);
        let map = build_stmt_to_block(&prog);
        let stop_id = StmtId::from_pc(0);
        let ds = DirectedSearch::new(&cfg, &stop_id, &map);
        assert_eq!(ds.target_block, 0);
        assert_eq!(ds.distance(0), 0);
    }

    // ── single block program ─────────────────────────────────────────────────

    #[test]
    fn single_block_target_is_itself() {
        let raw = &[0x00];
        let (cfg, _) = build(raw);
        let ds = DirectedSearch::from_target_block(&cfg, 0);
        assert_eq!(ds.distance(0), 0);
    }
}
