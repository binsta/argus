use std::collections::{BTreeMap, BTreeSet, HashMap};

use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};

use argus_common::error::{ArgusError, ArgusResult};

use crate::basic_block::BlockId;
use crate::builder::Cfg;

// ---------------------------------------------------------------------------
// Function
// ---------------------------------------------------------------------------

/// A unique identifier for a function — the `BlockId` of its entry block.
pub type FunctionId = BlockId;

/// A recovered function within the contract.
///
/// In EVM bytecode there are no explicit function boundaries.  We recover
/// functions heuristically: each `JUMPDEST` that is the target of a
/// dispatcher-style `JUMPI` (comparing calldata[0..4] against a selector)
/// is treated as a function entry point.  The entry point at PC 0 is
/// always included as the dispatcher / fallback function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    /// Entry block PC — also the function's unique identifier.
    pub id: FunctionId,

    /// All block IDs reachable from this function's entry block
    /// without crossing into another function's entry (i.e., the
    /// function's "body").
    pub blocks: BTreeSet<BlockId>,
}

impl Function {
    pub fn new(id: FunctionId) -> Self {
        Self {
            id,
            blocks: BTreeSet::new(),
        }
    }

    /// True iff `block_id` belongs to this function.
    pub fn contains(&self, block_id: BlockId) -> bool {
        self.blocks.contains(&block_id)
    }
}

// ---------------------------------------------------------------------------
// Call graph
// ---------------------------------------------------------------------------

/// The call graph of a contract: one node per recovered function, directed
/// edges representing potential calls (JUMP/JUMPI into another function's
/// entry block).
#[derive(Debug)]
pub struct CallGraph {
    /// Recovered functions keyed by their entry `BlockId`.
    pub functions: BTreeMap<FunctionId, Function>,

    /// Directed petgraph; node weight is `FunctionId`.
    pub graph: DiGraph<FunctionId, ()>,

    /// `FunctionId` → petgraph `NodeIndex`.
    pub node_index: HashMap<FunctionId, NodeIndex>,
}

impl CallGraph {
    // ── Lookups ─────────────────────────────────────────────────────────────

    /// Return the function whose entry PC is `id`.
    pub fn function(&self, id: FunctionId) -> Option<&Function> {
        self.functions.get(&id)
    }

    /// Return the `FunctionId` that owns `block_id`, if any.
    pub fn function_of(&self, block_id: BlockId) -> Option<FunctionId> {
        self.functions
            .values()
            .find(|f| f.contains(block_id))
            .map(|f| f.id)
    }

    /// Callees of function `id` (direct successors in the call graph).
    pub fn callees(&self, id: FunctionId) -> Vec<FunctionId> {
        match self.node_index.get(&id) {
            Some(&ni) => self.graph.neighbors(ni).map(|n| self.graph[n]).collect(),
            None => vec![],
        }
    }

    /// Callers of function `id`.
    pub fn callers(&self, id: FunctionId) -> Vec<FunctionId> {
        use petgraph::Direction;
        match self.node_index.get(&id) {
            Some(&ni) => self
                .graph
                .neighbors_directed(ni, Direction::Incoming)
                .map(|n| self.graph[n])
                .collect(),
            None => vec![],
        }
    }

    /// Number of recovered functions.
    pub fn function_count(&self) -> usize {
        self.functions.len()
    }
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Build a `CallGraph` from an existing `Cfg`.
///
/// ## Heuristic function recovery
///
/// We treat every `JUMPDEST` block as a potential function entry.
/// We then compute the set of blocks reachable from each entry using a
/// simple DFS that stops at blocks already claimed by an earlier entry
/// (earlier = lower PC).
///
/// This is a conservative over-approximation: some "functions" may really
/// be internal code snippets jumped to from multiple callers.  The
/// symbolic execution engine handles this correctly because it tracks
/// the full execution path, not just function boundaries.
///
/// The call-graph edge `A → B` is added whenever function A contains a
/// `DirectJump` or `ConditionalJump` whose target is the entry block of
/// function B.
pub fn build_call_graph(cfg: &Cfg) -> ArgusResult<CallGraph> {
    if cfg.block_count() == 0 {
        return Err(ArgusError::CfgError(
            "Cannot build call graph from empty CFG".into(),
        ));
    }

    // ── Step 1: collect all function entry points ────────────────────────────
    // Entry point 0 is always a function (dispatcher / fallback).
    let mut entries: BTreeSet<FunctionId> = BTreeSet::new();
    entries.insert(*cfg.blocks.keys().next().unwrap()); // first block

    for block in cfg.blocks.values() {
        if block.starts_with_jumpdest() {
            entries.insert(block.id);
        }
    }

    // ── Step 2: assign blocks to functions via DFS ───────────────────────────
    // Process entries in ascending PC order so lower-PC functions get
    // priority when blocks are reachable from multiple entries.
    let mut claimed: HashMap<BlockId, FunctionId> = HashMap::new();
    let mut functions: BTreeMap<FunctionId, Function> = BTreeMap::new();

    for &entry in &entries {
        let mut func = Function::new(entry);
        let mut stack = vec![entry];

        while let Some(bid) = stack.pop() {
            if claimed.contains_key(&bid) {
                continue;
            }
            claimed.insert(bid, entry);
            func.blocks.insert(bid);

            if let Some(block) = cfg.block(bid) {
                for succ in block.exit.successors() {
                    // Do not cross into another function's entry point —
                    // that is a *call*, not a fall-through.
                    if entries.contains(&succ) && succ != entry {
                        continue;
                    }
                    if !claimed.contains_key(&succ) {
                        stack.push(succ);
                    }
                }
            }
        }

        functions.insert(entry, func);
    }

    // ── Step 3: build petgraph ───────────────────────────────────────────────
    let mut graph: DiGraph<FunctionId, ()> = DiGraph::new();
    let mut node_index: HashMap<FunctionId, NodeIndex> = HashMap::new();

    for &fid in functions.keys() {
        let ni = graph.add_node(fid);
        node_index.insert(fid, ni);
    }

    // Add edges: if a block in function A jumps to the entry of function B
    // → edge A → B.
    for (fid, func) in &functions {
        for &bid in &func.blocks {
            if let Some(block) = cfg.block(bid) {
                for succ in block.exit.successors() {
                    if entries.contains(&succ) && succ != *fid {
                        let from = node_index[fid];
                        let to = node_index[&succ];
                        if !graph.contains_edge(from, to) {
                            graph.add_edge(from, to, ());
                        }
                    }
                }
            }
        }
    }

    Ok(CallGraph {
        functions,
        graph,
        node_index,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::build_cfg;
    use argus_bytecode::disassembler::disassemble;

    fn make(raw: &[u8]) -> (Cfg, CallGraph) {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        let cg = build_call_graph(&cfg).unwrap();
        (cfg, cg)
    }

    // ── single block — one function ──────────────────────────────────────────

    #[test]
    fn single_stop_one_function() {
        let (_, cg) = make(&[0x00]);
        assert_eq!(cg.function_count(), 1);
        let f = cg.function(0).unwrap();
        assert!(f.contains(0));
    }

    // ── two functions separated by JUMPDEST ───────────────────────────────────

    #[test]
    fn two_functions_detected() {
        // Block 0: PUSH1 0x04  JUMP   → DirectJump { target: 4 }
        // Block 3: INVALID             → Terminal
        // Block 4: JUMPDEST  STOP      → Terminal  (function entry)
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (_, cg) = make(raw);
        // Should find two function entries: 0 and 4
        assert!(cg.function(0).is_some(), "function at PC 0 missing");
        assert!(cg.function(4).is_some(), "function at PC 4 missing");
    }

    // ── call graph edge ───────────────────────────────────────────────────────

    #[test]
    fn call_graph_edge_from_jump() {
        // Block 0 jumps to block 4 (a JUMPDEST) → edge 0 → 4
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (_, cg) = make(raw);
        let callees = cg.callees(0);
        assert!(
            callees.contains(&4),
            "expected call-graph edge 0→4, got {callees:?}"
        );
    }

    // ── function_of lookup ────────────────────────────────────────────────────

    #[test]
    fn function_of_returns_correct_owner() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (_, cg) = make(raw);
        // Block 4 is the entry of function 4, so it should own itself.
        assert_eq!(cg.function_of(4), Some(4));
    }

    // ── callers ───────────────────────────────────────────────────────────────

    #[test]
    fn callers_of_target_function() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let (_, cg) = make(raw);
        let callers = cg.callers(4);
        assert!(
            callers.contains(&0),
            "expected function 0 as caller of 4, got {callers:?}"
        );
    }

    // ── empty CFG errors ──────────────────────────────────────────────────────

    #[test]
    fn empty_cfg_errors() {
        // Build a minimal valid CFG then manually clear it to simulate empty.
        // We cannot pass empty &[] to build_cfg (it errors), so we test the
        // call_graph builder guard directly with a hand-crafted empty Cfg.
        let empty_cfg = Cfg {
            blocks: BTreeMap::new(),
            graph: DiGraph::new(),
            node_index: HashMap::new(),
        };
        assert!(matches!(
            build_call_graph(&empty_cfg),
            Err(ArgusError::CfgError(_))
        ));
    }
}
