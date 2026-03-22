use argus_bytecode::opcode::Instruction;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Block ID
// ---------------------------------------------------------------------------

/// Unique identifier for a basic block — the program counter of its
/// first instruction.  Using the entry PC as ID means we never need a
/// separate allocation and it is stable across re-analysis passes.
pub type BlockId = usize;

// ---------------------------------------------------------------------------
// Block exit kind
// ---------------------------------------------------------------------------

/// Describes how control leaves a basic block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockExit {
    /// The block falls through to the immediately following block.
    FallThrough { next: BlockId },

    /// Unconditional jump to a statically known destination.
    /// The destination was the immediate operand of a preceding PUSH.
    DirectJump { target: BlockId },

    /// Conditional jump (JUMPI).
    /// `true_target`  — taken when condition != 0.
    /// `false_target` — fall-through when condition == 0.
    ConditionalJump {
        true_target: BlockId,
        false_target: BlockId,
    },

    /// Jump whose destination is a runtime-computed value
    /// (CALLDATA, MLOAD, SLOAD, CALLVALUE, …).
    /// The deobfuscation stage converts these to `DirectJump` /
    /// `ConditionalJump` by inserting a branch table.
    IndirectJump,

    /// Execution terminates here:
    /// STOP, RETURN, REVERT, INVALID, SELFDESTRUCT.
    Terminal,
}

impl BlockExit {
    /// Return all statically known successor `BlockId`s.
    /// `IndirectJump` and `Terminal` return an empty slice.
    pub fn successors(&self) -> Vec<BlockId> {
        match self {
            Self::FallThrough { next } => vec![*next],
            Self::DirectJump { target } => vec![*target],
            Self::ConditionalJump {
                true_target,
                false_target,
            } => {
                vec![*true_target, *false_target]
            }
            Self::IndirectJump | Self::Terminal => vec![],
        }
    }

    /// True iff this exit is an indirect (runtime-computed) jump.
    pub fn is_indirect(&self) -> bool {
        matches!(self, Self::IndirectJump)
    }

    /// True iff this exit terminates execution.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal)
    }
}

// ---------------------------------------------------------------------------
// Basic block
// ---------------------------------------------------------------------------

/// A maximal straight-line sequence of instructions with a single entry
/// point and a single exit.
///
/// A block is "maximal" in the sense that:
/// * It starts either at the contract entry point or at a `JUMPDEST`.
/// * It ends at the last instruction before the next leader, or at a
///   terminator / jump instruction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    /// First instruction PC — also used as the block's unique identifier.
    pub id: BlockId,

    /// All instructions in this block, in order.
    pub instructions: Vec<Instruction>,

    /// How control leaves this block.
    pub exit: BlockExit,
}

impl BasicBlock {
    /// Create a new empty block starting at `id`.
    pub fn new(id: BlockId) -> Self {
        Self {
            id,
            instructions: Vec::new(),
            exit: BlockExit::Terminal,
        }
    }

    /// PC of the first instruction in the block (same as `id`).
    pub fn entry_pc(&self) -> usize {
        self.id
    }

    /// PC of the last instruction in the block, if any.
    pub fn last_pc(&self) -> Option<usize> {
        self.instructions.last().map(|i| i.pc)
    }

    /// True iff this block's first instruction is a `JUMPDEST`.
    pub fn starts_with_jumpdest(&self) -> bool {
        self.instructions
            .first()
            .map_or(false, |i| i.opcode.is_jumpdest())
    }

    /// True iff this block ends with an indirect jump.
    pub fn has_indirect_jump(&self) -> bool {
        self.exit.is_indirect()
    }

    /// True iff this block ends with a terminal instruction.
    pub fn is_terminal(&self) -> bool {
        self.exit.is_terminal()
    }

    /// Number of instructions in the block.
    pub fn len(&self) -> usize {
        self.instructions.len()
    }

    /// True iff the block contains no instructions.
    pub fn is_empty(&self) -> bool {
        self.instructions.is_empty()
    }

    /// Iterate over instructions.
    pub fn iter(&self) -> impl Iterator<Item = &Instruction> {
        self.instructions.iter()
    }
}

impl std::fmt::Display for BasicBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Block(0x{:04x}, {} insns, exit={:?})",
            self.id,
            self.instructions.len(),
            self.exit
        )
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_bytecode::opcode::{Instruction, Opcode};

    fn make_insn(pc: usize, opcode: Opcode) -> Instruction {
        Instruction {
            pc,
            opcode,
            immediate: vec![],
        }
    }

    #[test]
    fn new_block_is_empty_and_terminal() {
        let b = BasicBlock::new(0x100);
        assert_eq!(b.id, 0x100);
        assert!(b.is_empty());
        assert!(b.is_terminal());
        assert!(b.last_pc().is_none());
    }

    #[test]
    fn starts_with_jumpdest() {
        let mut b = BasicBlock::new(0x00);
        b.instructions.push(make_insn(0x00, Opcode::JUMPDEST));
        b.instructions.push(make_insn(0x01, Opcode::STOP));
        assert!(b.starts_with_jumpdest());
    }

    #[test]
    fn does_not_start_with_jumpdest() {
        let mut b = BasicBlock::new(0x00);
        b.instructions.push(make_insn(0x00, Opcode::PUSH1));
        assert!(!b.starts_with_jumpdest());
    }

    #[test]
    fn last_pc_correct() {
        let mut b = BasicBlock::new(0x10);
        b.instructions.push(make_insn(0x10, Opcode::PUSH1));
        b.instructions.push(make_insn(0x12, Opcode::JUMP));
        assert_eq!(b.last_pc(), Some(0x12));
    }

    #[test]
    fn successors_fall_through() {
        let exit = BlockExit::FallThrough { next: 0x20 };
        assert_eq!(exit.successors(), vec![0x20]);
    }

    #[test]
    fn successors_conditional_jump() {
        let exit = BlockExit::ConditionalJump {
            true_target: 0x50,
            false_target: 0x30,
        };
        let s = exit.successors();
        assert_eq!(s.len(), 2);
        assert!(s.contains(&0x50));
        assert!(s.contains(&0x30));
    }

    #[test]
    fn successors_indirect_and_terminal_empty() {
        assert!(BlockExit::IndirectJump.successors().is_empty());
        assert!(BlockExit::Terminal.successors().is_empty());
    }

    #[test]
    fn is_indirect_flag() {
        assert!(BlockExit::IndirectJump.is_indirect());
        assert!(!BlockExit::Terminal.is_indirect());
        assert!(!BlockExit::FallThrough { next: 0 }.is_indirect());
    }

    #[test]
    fn block_len_and_iter() {
        let mut b = BasicBlock::new(0x00);
        b.instructions.push(make_insn(0x00, Opcode::ADD));
        b.instructions.push(make_insn(0x01, Opcode::STOP));
        assert_eq!(b.len(), 2);
        let pcs: Vec<usize> = b.iter().map(|i| i.pc).collect();
        assert_eq!(pcs, vec![0x00, 0x01]);
    }
}
