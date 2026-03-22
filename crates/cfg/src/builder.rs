use std::collections::{BTreeMap, BTreeSet, HashMap};

use argus_bytecode::opcode::{Instruction, Opcode};
use argus_common::error::{ArgusError, ArgusResult};
use petgraph::graph::{DiGraph, NodeIndex};

use crate::basic_block::{BasicBlock, BlockExit, BlockId};

// ---------------------------------------------------------------------------
// CFG
// ---------------------------------------------------------------------------

/// The complete control flow graph for one contract.
#[derive(Debug, Clone)]
pub struct Cfg {
    /// All basic blocks keyed by their entry PC (`BlockId`).
    pub blocks: BTreeMap<BlockId, BasicBlock>,

    /// Directed petgraph; node weight is the `BlockId`.
    pub graph: DiGraph<BlockId, ()>,

    /// Map from `BlockId` → petgraph `NodeIndex` for fast graph queries.
    pub node_index: HashMap<BlockId, NodeIndex>,
}

impl Cfg {
    // ── Lookups ─────────────────────────────────────────────────────────────

    /// Return the block whose entry PC is `id`.
    pub fn block(&self, id: BlockId) -> Option<&BasicBlock> {
        self.blocks.get(&id)
    }

    /// Mutable reference to a block.
    pub fn block_mut(&mut self, id: BlockId) -> Option<&mut BasicBlock> {
        self.blocks.get_mut(&id)
    }

    /// All `BlockId`s that have a `JUMPDEST` as their first instruction.
    /// These are the only legal jump targets per the EVM spec.
    pub fn jumpdest_ids(&self) -> Vec<BlockId> {
        self.blocks
            .values()
            .filter(|b| b.starts_with_jumpdest())
            .map(|b| b.id)
            .collect()
    }

    /// Successor `BlockId`s of block `id` in the CFG.
    pub fn successors(&self, id: BlockId) -> Vec<BlockId> {
        match self.node_index.get(&id) {
            Some(&ni) => self.graph.neighbors(ni).map(|n| self.graph[n]).collect(),
            None => vec![],
        }
    }

    /// Predecessor `BlockId`s of block `id`.
    pub fn predecessors(&self, id: BlockId) -> Vec<BlockId> {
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

    /// Number of basic blocks.
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Blocks that contain indirect jumps (candidates for deobfuscation).
    pub fn indirect_jump_blocks(&self) -> Vec<&BasicBlock> {
        self.blocks
            .values()
            .filter(|b| b.has_indirect_jump())
            .collect()
    }

    // ── Graph helpers ────────────────────────────────────────────────────────

    /// Add a directed edge `from → to` if both blocks exist and the edge
    /// does not already exist.
    pub fn add_edge(&mut self, from: BlockId, to: BlockId) {
        if let (Some(&f), Some(&t)) = (self.node_index.get(&from), self.node_index.get(&to)) {
            if !self.graph.contains_edge(f, t) {
                self.graph.add_edge(f, t, ());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Build a `Cfg` from a flat `&[Instruction]` produced by the disassembler.
///
/// ## Algorithm
///
/// **Pass 1 — identify leaders.**
/// A *leader* is the first instruction of a basic block:
/// * The very first instruction (PC 0, or wherever the code starts).
/// * Any `JUMPDEST` instruction.
/// * Any instruction immediately following a terminator or a JUMP/JUMPI.
///
/// **Pass 2 — partition into blocks.**
/// Instructions between two consecutive leaders form one block.
///
/// **Pass 3 — resolve exits.**
/// For each block inspect its last instruction:
/// * `STOP / RETURN / REVERT / INVALID / SELFDESTRUCT` → `Terminal`.
/// * `JUMP` preceded by a static PUSH → `DirectJump`.
/// * `JUMP` with a dynamic destination → `IndirectJump`.
/// * `JUMPI` with a static destination PUSH → `ConditionalJump`.
/// * `JUMPI` with a dynamic destination → `IndirectJump`
///   (we still record the fall-through as `false_target` when known).
/// * Anything else → `FallThrough` to the next leader.
///
/// **Pass 4 — build petgraph.**
/// One node per block; edges from exit successors.
pub fn build_cfg(insns: &[Instruction]) -> ArgusResult<Cfg> {
    if insns.is_empty() {
        return Err(ArgusError::CfgError(
            "Cannot build CFG from empty instruction list".into(),
        ));
    }

    // ── Pass 1: leaders ──────────────────────────────────────────────────────
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(insns[0].pc);

    for (idx, ins) in insns.iter().enumerate() {
        if ins.opcode.is_jumpdest() {
            leaders.insert(ins.pc);
        }
        if ins.opcode.is_terminator() || ins.opcode.is_jump() {
            if let Some(next) = insns.get(idx + 1) {
                leaders.insert(next.pc);
            }
        }
    }

    let leader_vec: Vec<usize> = leaders.iter().copied().collect();

    // pc → instruction index for O(1) lookup
    let pc_to_idx: HashMap<usize, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.pc, i))
        .collect();

    // ── Pass 2: partition ────────────────────────────────────────────────────
    let mut blocks: BTreeMap<BlockId, BasicBlock> = BTreeMap::new();

    for (li, &leader_pc) in leader_vec.iter().enumerate() {
        let start_idx = match pc_to_idx.get(&leader_pc) {
            Some(&i) => i,
            None => continue,
        };

        // The block ends just before the next leader's PC.
        let next_leader_pc = leader_vec.get(li + 1).copied().unwrap_or(usize::MAX);

        let mut block = BasicBlock::new(leader_pc);

        for ins in insns[start_idx..].iter() {
            if ins.pc >= next_leader_pc {
                break;
            }
            block.instructions.push(ins.clone());
            // A terminator or JUMP ends the block even if the next leader is
            // further away (shouldn't happen in well-formed bytecode, but
            // be defensive).
            if ins.opcode.is_terminator() || ins.opcode.is_jump() {
                break;
            }
        }

        blocks.insert(leader_pc, block);
    }

    // ── Pass 3: resolve exits ────────────────────────────────────────────────
    let block_ids: Vec<BlockId> = blocks.keys().copied().collect();

    for &bid in &block_ids {
        let exit = resolve_exit(&blocks[&bid], &block_ids);
        blocks.get_mut(&bid).unwrap().exit = exit;
    }

    // ── Pass 4: petgraph ─────────────────────────────────────────────────────
    let mut graph: DiGraph<BlockId, ()> = DiGraph::new();
    let mut node_index: HashMap<BlockId, NodeIndex> = HashMap::new();

    for &bid in blocks.keys() {
        let ni = graph.add_node(bid);
        node_index.insert(bid, ni);
    }

    for (bid, block) in &blocks {
        let from = node_index[bid];
        for succ in block.exit.successors() {
            if let Some(&to) = node_index.get(&succ) {
                if !graph.contains_edge(from, to) {
                    graph.add_edge(from, to, ());
                }
            }
        }
    }

    Ok(Cfg {
        blocks,
        graph,
        node_index,
    })
}

// ---------------------------------------------------------------------------
// Exit resolution helper
// ---------------------------------------------------------------------------

fn resolve_exit(block: &BasicBlock, all_block_ids: &[BlockId]) -> BlockExit {
    let last = match block.instructions.last() {
        Some(i) => i,
        None => return BlockExit::Terminal,
    };

    // Next block by sequential PC order
    let next_block = all_block_ids.iter().find(|&&b| b > block.id).copied();

    match last.opcode {
        // ── Terminators ─────────────────────────────────────────────────────
        Opcode::STOP | Opcode::RETURN | Opcode::REVERT | Opcode::INVALID | Opcode::SELFDESTRUCT => {
            BlockExit::Terminal
        }

        // ── Unconditional jump ───────────────────────────────────────────────
        Opcode::JUMP => {
            if let Some(dest) = static_jump_dest(block) {
                BlockExit::DirectJump { target: dest }
            } else {
                BlockExit::IndirectJump
            }
        }

        // ── Conditional jump ─────────────────────────────────────────────────
        Opcode::JUMPI => {
            let false_target = match next_block {
                Some(nb) => nb,
                // No fall-through block — treat as indirect.
                None => return BlockExit::IndirectJump,
            };

            if let Some(dest) = static_jump_dest(block) {
                BlockExit::ConditionalJump {
                    true_target: dest,
                    false_target,
                }
            } else {
                // Dynamic destination but static fall-through.
                // We model this as IndirectJump; the deobfuscator will
                // refine it once the branch table is inserted.
                BlockExit::IndirectJump
            }
        }

        // ── Fall-through ─────────────────────────────────────────────────────
        _ => match next_block {
            Some(next) => BlockExit::FallThrough { next },
            None => BlockExit::Terminal,
        },
    }
}

/// Attempt to resolve the jump destination of the last JUMP/JUMPI in a block
/// by looking for a PUSH immediately before the jump instruction.
///
/// Returns `Some(dest_pc)` iff the preceding instruction is a PUSH with a
/// statically known immediate.
fn static_jump_dest(block: &BasicBlock) -> Option<usize> {
    let insns = &block.instructions;
    let n = insns.len();
    if n < 2 {
        return None;
    }
    let prev = &insns[n - 2];
    if prev.opcode.is_push() && !prev.immediate.is_empty() {
        Some(prev.immediate_as_usize())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_bytecode::disassembler::disassemble;

    // Helper: disassemble raw bytes and build CFG
    fn cfg_from_raw(raw: &[u8]) -> Cfg {
        let insns = disassemble(raw).expect("disassembly failed");
        build_cfg(&insns).expect("cfg build failed")
    }

    // ── minimal contracts ────────────────────────────────────────────────────

    #[test]
    fn single_stop_produces_one_terminal_block() {
        let cfg = cfg_from_raw(&[0x00]);
        assert_eq!(cfg.block_count(), 1);
        let b = cfg.block(0).unwrap();
        assert!(b.is_terminal());
    }

    #[test]
    fn push_jump_produces_two_blocks() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        // Block 0: PUSH1, JUMP  (exit = DirectJump { target: 4 })
        // Block 3: INVALID      (exit = Terminal)
        // Block 4: JUMPDEST, STOP (exit = Terminal)
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let cfg = cfg_from_raw(raw);

        // Should have blocks at PC 0, 3, 4
        assert!(cfg.block(0).is_some());
        assert!(cfg.block(3).is_some());
        assert!(cfg.block(4).is_some());

        let b0 = cfg.block(0).unwrap();
        assert_eq!(b0.exit, BlockExit::DirectJump { target: 4 });
    }

    #[test]
    fn jumpi_produces_conditional_exit() {
        // PUSH1 0x07  PUSH1 0x01  JUMPI  STOP  JUMPDEST  STOP
        // PC:  0              2          4      5    6         7
        let raw = &[
            0x60, 0x07, // PUSH1 0x07
            0x60, 0x01, // PUSH1 0x01
            0x57, // JUMPI
            0x00, // STOP   (fall-through)
            0x5b, // JUMPDEST (PC 6)
            0x00, // STOP
        ];
        let cfg = cfg_from_raw(raw);
        let b0 = cfg.block(0).unwrap();
        match &b0.exit {
            BlockExit::ConditionalJump {
                true_target,
                false_target,
            } => {
                assert_eq!(*true_target, 6);
                assert_eq!(*false_target, 5);
            }
            other => panic!("expected ConditionalJump, got {other:?}"),
        }
    }

    #[test]
    fn indirect_jump_detected() {
        // CALLDATALOAD  JUMP — destination comes from calldata
        // PC 0: CALLDATALOAD, PC 1: JUMP
        let raw = &[0x35, 0x56];
        let cfg = cfg_from_raw(raw);
        let b = cfg.block(0).unwrap();
        assert_eq!(b.exit, BlockExit::IndirectJump);
    }

    // ── graph edges ──────────────────────────────────────────────────────────

    #[test]
    fn direct_jump_edge_exists() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let cfg = cfg_from_raw(raw);
        let succs = cfg.successors(0);
        assert!(succs.contains(&4), "expected edge 0 → 4, got {succs:?}");
    }

    #[test]
    fn fall_through_edge_exists() {
        // ADD  STOP — two-block: block 0 falls through to block 1?
        // Actually ADD + STOP are in the same block (no JUMPDEST).
        // Use JUMPDEST to force a second block.
        // PUSH1 0x01  ADD  JUMPDEST  STOP
        let raw = &[0x60, 0x01, 0x01, 0x5b, 0x00];
        let cfg = cfg_from_raw(raw);
        // Block 0: PUSH1, ADD — falls through to block 3 (JUMPDEST)
        let succs = cfg.successors(0);
        assert!(succs.contains(&3), "expected edge 0→3, got {succs:?}");
    }

    // ── predecessors ─────────────────────────────────────────────────────────

    #[test]
    fn predecessors_correct() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let cfg = cfg_from_raw(raw);
        let preds = cfg.predecessors(4);
        assert!(preds.contains(&0), "expected block 0 as predecessor of 4");
    }

    // ── jumpdests ────────────────────────────────────────────────────────────

    #[test]
    fn jumpdest_ids_returned() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let cfg = cfg_from_raw(raw);
        let dests = cfg.jumpdest_ids();
        assert!(dests.contains(&4));
    }

    // ── empty input ──────────────────────────────────────────────────────────

    #[test]
    fn empty_instruction_list_errors() {
        assert!(matches!(build_cfg(&[]), Err(ArgusError::CfgError(_))));
    }
}
