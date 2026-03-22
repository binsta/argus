//! Indirect jump detector — Stage A of the SKANF pipeline.
//!
//! Mirrors the Soufflé rules in Gigahorse's `jump_table_analysis.dl`:
//!   - `JTA_JUMP_To_Calldata`
//!   - `JTA_JUMP_To_MLOAD`
//!   - `JTA_JUMP_To_SLOAD`
//!   - `JTA_JUMP_To_CallValue`
//!
//! ## Algorithm
//!
//! For every JUMP / JUMPI instruction we walk backwards through the
//! instruction list of its basic block (and one level of predecessors)
//! tracing the def-use chain of the top-of-stack value that feeds the
//! jump destination.  If that chain reaches a CALLDATALOAD, CALLDATACOPY,
//! MLOAD, SLOAD, or CALLVALUE source we classify the jump as *indirect*.
//!
//! We do **not** need a full data-flow framework here — a linear backwards
//! slice within the block is sufficient because:
//! * The EVM stack is LIFO and instruction order within a block is fixed.
//! * The paper's branch-table technique only requires knowing *which* jumps
//!   are indirect, not the exact expression tree.

use argus_bytecode::opcode::{Instruction, Opcode};
use argus_cfg::basic_block::BlockId;
use argus_cfg::builder::Cfg;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// IndirectJump
// ---------------------------------------------------------------------------

/// The source kind that makes a jump indirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndirectSource {
    /// Destination derived from CALLDATALOAD / CALLDATACOPY.
    Calldata,
    /// Destination derived from MLOAD.
    MLoad,
    /// Destination derived from SLOAD.
    SLoad,
    /// Destination derived from CALLVALUE.
    CallValue,
}

/// One detected indirect jump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndirectJump {
    /// PC of the JUMP or JUMPI instruction.
    pub jump_pc: usize,
    /// Block that contains the jump.
    pub block_id: BlockId,
    /// True if this is a JUMPI (conditional), false for unconditional JUMP.
    pub is_conditional: bool,
    /// The runtime-value source that drives the jump destination.
    pub source: IndirectSource,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Scan a `Cfg` and return all detected indirect jumps.
///
/// Returns an empty `Vec` if the contract has no indirect jumps —
/// i.e., the contract is not obfuscated at the control-flow level.
pub fn detect_indirect_jumps(cfg: &Cfg) -> Vec<IndirectJump> {
    let mut result = Vec::new();

    for block in cfg.blocks.values() {
        if !block.has_indirect_jump() {
            continue;
        }

        // Find the JUMP / JUMPI instruction at the end of this block.
        let jump_ins = match block.instructions.last() {
            Some(i) if i.opcode.is_jump() => i,
            _ => continue,
        };

        let is_conditional = jump_ins.opcode == Opcode::JUMPI;

        // Perform a backwards slice on this block's instruction list to find
        // what feeds the top-of-stack at the jump.
        if let Some(source) = backwards_slice_source(&block.instructions, jump_ins.pc) {
            result.push(IndirectJump {
                jump_pc: jump_ins.pc,
                block_id: block.id,
                is_conditional,
                source,
            });
        } else {
            // Could not resolve within this block — try predecessor blocks.
            if let Some(source) = resolve_from_predecessors(cfg, block.id) {
                result.push(IndirectJump {
                    jump_pc: jump_ins.pc,
                    block_id: block.id,
                    is_conditional,
                    source,
                });
            }
        }
    }

    result
}

/// Return `true` iff the contract has any indirect jumps.
pub fn has_indirect_jumps(cfg: &Cfg) -> bool {
    cfg.blocks.values().any(|b| b.has_indirect_jump())
}

// ---------------------------------------------------------------------------
// Backwards slice within one block
// ---------------------------------------------------------------------------

/// Walk backwards through `insns` starting from (but not including) the
/// JUMP/JUMPI at `jump_pc` and look for a taint source.
///
/// We maintain a simple stack-depth counter to track which instruction
/// produced the value currently at the top of the stack at the jump.
fn backwards_slice_source(insns: &[Instruction], jump_pc: usize) -> Option<IndirectSource> {
    // Find the index of the jump instruction.
    let jump_idx = insns.iter().position(|i| i.pc == jump_pc)?;

    // We want the operand that is on top of the stack when JUMP executes.
    // Walk backwards: we need to find the instruction that *last pushed*
    // the value consumed by JUMP (i.e. net stack depth from JUMP backwards
    // is +1 when we hit the producing instruction).
    //
    // Stack accounting: start at depth 0 (= the slot consumed by JUMP).
    // Going backwards:
    //   - An instruction that pushes N and pops M changes depth by -(N-M)
    //     from our perspective (we are going backwards).
    // When depth reaches 0 and we are at a "push" instruction, that is our
    // producer.

    let mut needed_depth: i32 = 1; // we need 1 value (the jump destination)

    for ins in insns[..jump_idx].iter().rev() {
        let pushed = push_count(ins.opcode) as i32;
        let popped = pop_count(ins.opcode) as i32;
        let net = pushed - popped; // net stack effect (forward direction)

        if pushed > 0 && needed_depth <= pushed {
            // This instruction is (one of) the producer(s) of the value we
            // are tracking.
            if let Some(src) = opcode_to_indirect_source(ins.opcode) {
                return Some(src);
            }
            // The producer itself is not a taint source — it means the jump
            // target is statically known (a PUSH with a literal), so this
            // block is NOT an indirect jump after all.  Return None.
            return None;
        }

        // Adjust tracking depth going backwards.
        needed_depth -= net; // undo the forward net effect
        if needed_depth <= 0 {
            // Lost track — can't determine source within this block.
            return None;
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Predecessor search (BFS over one hop)
// ---------------------------------------------------------------------------

/// Try to resolve the indirect jump source by looking at the last
/// instruction of immediate predecessor blocks.
///
/// We only go one hop back; deeper analysis is not needed for the paper's
/// use case since the common obfuscation pattern pushes the destination
/// from calldata in the directly preceding block.
fn resolve_from_predecessors(cfg: &Cfg, block_id: BlockId) -> Option<IndirectSource> {
    for pred_id in cfg.predecessors(block_id) {
        if let Some(pred) = cfg.block(pred_id) {
            // Check the last few instructions of the predecessor for a
            // taint-producing opcode.
            for ins in pred.instructions.iter().rev().take(8) {
                if let Some(src) = opcode_to_indirect_source(ins.opcode) {
                    return Some(src);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Opcode helpers
// ---------------------------------------------------------------------------

/// Map opcodes that are runtime-value sources to their `IndirectSource` kind.
fn opcode_to_indirect_source(op: Opcode) -> Option<IndirectSource> {
    match op {
        Opcode::CALLDATALOAD | Opcode::CALLDATACOPY => Some(IndirectSource::Calldata),
        Opcode::MLOAD => Some(IndirectSource::MLoad),
        Opcode::SLOAD => Some(IndirectSource::SLoad),
        Opcode::CALLVALUE => Some(IndirectSource::CallValue),
        _ => None,
    }
}

/// Number of values an opcode pops from the stack (forward execution).
fn pop_count(op: Opcode) -> usize {
    match op {
        Opcode::STOP | Opcode::JUMPDEST => 0,
        Opcode::ADD
        | Opcode::MUL
        | Opcode::SUB
        | Opcode::DIV
        | Opcode::SDIV
        | Opcode::MOD
        | Opcode::SMOD
        | Opcode::EXP
        | Opcode::SIGNEXTEND
        | Opcode::LT
        | Opcode::GT
        | Opcode::SLT
        | Opcode::SGT
        | Opcode::EQ
        | Opcode::AND
        | Opcode::OR
        | Opcode::XOR
        | Opcode::BYTE
        | Opcode::SHL
        | Opcode::SHR
        | Opcode::SAR
        | Opcode::SHA3 => 2,
        Opcode::ISZERO
        | Opcode::NOT
        | Opcode::BALANCE
        | Opcode::CALLDATALOAD
        | Opcode::EXTCODESIZE
        | Opcode::EXTCODEHASH
        | Opcode::BLOCKHASH
        | Opcode::MLOAD
        | Opcode::SLOAD
        | Opcode::TLOAD
        | Opcode::JUMP
        | Opcode::SELFDESTRUCT => 1,
        Opcode::MSTORE
        | Opcode::MSTORE8
        | Opcode::SSTORE
        | Opcode::TSTORE
        | Opcode::JUMPI
        | Opcode::RETURN
        | Opcode::REVERT => 2,
        Opcode::CALLDATACOPY
        | Opcode::CODECOPY
        | Opcode::RETURNDATACOPY
        | Opcode::MCOPY
        | Opcode::ADDMOD
        | Opcode::MULMOD => 3,
        Opcode::EXTCODECOPY => 4,
        Opcode::LOG0 => 2,
        Opcode::LOG1 => 3,
        Opcode::LOG2 => 4,
        Opcode::LOG3 => 5,
        Opcode::LOG4 => 6,
        Opcode::CREATE => 3,
        Opcode::CALL | Opcode::CALLCODE => 7,
        Opcode::DELEGATECALL | Opcode::STATICCALL => 6,
        Opcode::CREATE2 => 4,
        Opcode::POP => 1,
        // DUP / SWAP / PUSH / env opcodes pop 0
        _ => 0,
    }
}

/// Number of values an opcode pushes onto the stack (forward execution).
fn push_count(op: Opcode) -> usize {
    match op {
        // Terminators / void
        Opcode::STOP
        | Opcode::RETURN
        | Opcode::REVERT
        | Opcode::INVALID
        | Opcode::SELFDESTRUCT
        | Opcode::JUMP
        | Opcode::JUMPDEST
        | Opcode::MSTORE
        | Opcode::MSTORE8
        | Opcode::SSTORE
        | Opcode::TSTORE
        | Opcode::CALLDATACOPY
        | Opcode::CODECOPY
        | Opcode::RETURNDATACOPY
        | Opcode::MCOPY
        | Opcode::EXTCODECOPY
        | Opcode::LOG0
        | Opcode::LOG1
        | Opcode::LOG2
        | Opcode::LOG3
        | Opcode::LOG4
        | Opcode::JUMPI
        | Opcode::POP => 0,

        // Everything that produces one value
        Opcode::ADD
        | Opcode::MUL
        | Opcode::SUB
        | Opcode::DIV
        | Opcode::SDIV
        | Opcode::MOD
        | Opcode::SMOD
        | Opcode::ADDMOD
        | Opcode::MULMOD
        | Opcode::EXP
        | Opcode::SIGNEXTEND
        | Opcode::LT
        | Opcode::GT
        | Opcode::SLT
        | Opcode::SGT
        | Opcode::EQ
        | Opcode::ISZERO
        | Opcode::AND
        | Opcode::OR
        | Opcode::XOR
        | Opcode::NOT
        | Opcode::BYTE
        | Opcode::SHL
        | Opcode::SHR
        | Opcode::SAR
        | Opcode::SHA3
        | Opcode::ADDRESS
        | Opcode::BALANCE
        | Opcode::ORIGIN
        | Opcode::CALLER
        | Opcode::CALLVALUE
        | Opcode::CALLDATALOAD
        | Opcode::CALLDATASIZE
        | Opcode::CODESIZE
        | Opcode::GASPRICE
        | Opcode::EXTCODESIZE
        | Opcode::EXTCODEHASH
        | Opcode::RETURNDATASIZE
        | Opcode::BLOCKHASH
        | Opcode::COINBASE
        | Opcode::TIMESTAMP
        | Opcode::NUMBER
        | Opcode::DIFFICULTY
        | Opcode::GASLIMIT
        | Opcode::CHAINID
        | Opcode::SELFBALANCE
        | Opcode::BASEFEE
        | Opcode::BLOBHASH
        | Opcode::BLOBBASEFEE
        | Opcode::MLOAD
        | Opcode::SLOAD
        | Opcode::TLOAD
        | Opcode::PC
        | Opcode::MSIZE
        | Opcode::GAS
        | Opcode::CREATE
        | Opcode::CREATE2
        | Opcode::CALL
        | Opcode::CALLCODE
        | Opcode::DELEGATECALL
        | Opcode::STATICCALL
        | Opcode::PUSH0
        | Opcode::CODESIZE => 1,

        // PUSH1–PUSH32
        op if op.immediate_size() > 0 => 1,

        // DUP1–DUP16 push one extra copy
        Opcode::DUP1
        | Opcode::DUP2
        | Opcode::DUP3
        | Opcode::DUP4
        | Opcode::DUP5
        | Opcode::DUP6
        | Opcode::DUP7
        | Opcode::DUP8
        | Opcode::DUP9
        | Opcode::DUP10
        | Opcode::DUP11
        | Opcode::DUP12
        | Opcode::DUP13
        | Opcode::DUP14
        | Opcode::DUP15
        | Opcode::DUP16 => 1,

        // SWAP — net 0
        Opcode::SWAP1
        | Opcode::SWAP2
        | Opcode::SWAP3
        | Opcode::SWAP4
        | Opcode::SWAP5
        | Opcode::SWAP6
        | Opcode::SWAP7
        | Opcode::SWAP8
        | Opcode::SWAP9
        | Opcode::SWAP10
        | Opcode::SWAP11
        | Opcode::SWAP12
        | Opcode::SWAP13
        | Opcode::SWAP14
        | Opcode::SWAP15
        | Opcode::SWAP16 => 0,

        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::builder::build_cfg;

    fn detect(raw: &[u8]) -> Vec<IndirectJump> {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        detect_indirect_jumps(&cfg)
    }

    // ── no indirect jumps ────────────────────────────────────────────────────

    #[test]
    fn static_jump_not_indirect() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let found = detect(raw);
        assert!(
            found.is_empty(),
            "static jump should not be reported as indirect: {found:?}"
        );
    }

    #[test]
    fn stop_only_no_jumps() {
        let found = detect(&[0x00]);
        assert!(found.is_empty());
    }

    // ── calldata-driven jump ─────────────────────────────────────────────────

    #[test]
    fn calldataload_jump_detected() {
        // CALLDATALOAD  JUMP
        // PC 0: CALLDATALOAD (1 byte), PC 1: JUMP
        let raw = &[0x35, 0x56];
        let found = detect(raw);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, IndirectSource::Calldata);
        assert_eq!(found[0].jump_pc, 1);
        assert!(!found[0].is_conditional);
    }

    #[test]
    fn calldataload_shr_jump_detected() {
        // CALLDATALOAD  PUSH1 0xf0  SHR  JUMP
        // Mirrors the obfuscation pattern in the paper (Fig. 2):
        //   calldataload → shr 0xf0 → jump
        let raw = &[
            0x35, // CALLDATALOAD
            0x60, 0xf0, // PUSH1 0xf0
            0x1c, // SHR
            0x56, // JUMP
        ];
        let found = detect(raw);
        assert_eq!(found.len(), 1, "expected 1 indirect jump, got {found:?}");
        assert_eq!(found[0].source, IndirectSource::Calldata);
    }

    // ── MLOAD-driven jump ────────────────────────────────────────────────────

    #[test]
    fn mload_jump_detected() {
        // PUSH1 0x00  MLOAD  JUMP
        let raw = &[0x60, 0x00, 0x51, 0x56];
        let found = detect(raw);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, IndirectSource::MLoad);
    }

    // ── SLOAD-driven jump ────────────────────────────────────────────────────

    #[test]
    fn sload_jump_detected() {
        // PUSH1 0x00  SLOAD  JUMP
        let raw = &[0x60, 0x00, 0x54, 0x56];
        let found = detect(raw);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, IndirectSource::SLoad);
    }

    // ── CALLVALUE-driven jump ─────────────────────────────────────────────────

    #[test]
    fn callvalue_jump_detected() {
        // CALLVALUE  JUMP
        let raw = &[0x34, 0x56];
        let found = detect(raw);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, IndirectSource::CallValue);
    }

    // ── conditional indirect jump ─────────────────────────────────────────────

    #[test]
    fn calldataload_jumpi_detected_as_conditional() {
        // CALLDATALOAD  PUSH1 0x01  JUMPI
        let raw = &[0x35, 0x60, 0x01, 0x57];
        let found = detect(raw);
        // The JUMPI destination is from CALLDATALOAD — indirect.
        // (condition is PUSH1 0x01 — static, but destination is dynamic)
        assert_eq!(found.len(), 1);
        assert!(found[0].is_conditional);
        assert_eq!(found[0].source, IndirectSource::Calldata);
    }

    // ── has_indirect_jumps helper ─────────────────────────────────────────────

    #[test]
    fn has_indirect_jumps_true_and_false() {
        let indirect_raw = &[0x35, 0x56]; // CALLDATALOAD JUMP
        let static_raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];

        let insns1 = disassemble(indirect_raw).unwrap();
        let cfg1 = build_cfg(&insns1).unwrap();
        assert!(has_indirect_jumps(&cfg1));

        let insns2 = disassemble(static_raw).unwrap();
        let cfg2 = build_cfg(&insns2).unwrap();
        assert!(!has_indirect_jumps(&cfg2));
    }
}
