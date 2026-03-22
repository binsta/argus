use argus_common::constants::MAX_BYTECODE_SIZE;
use argus_common::error::{ArgusError, ArgusResult};

use crate::metadata::strip_metadata;
use crate::opcode::{Instruction, Opcode};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Disassemble raw EVM bytecode into a flat list of `Instruction`s.
///
/// Steps:
/// 1. Reject empty or oversized input.
/// 2. Strip CBOR metadata suffix.
/// 3. Walk bytes left-to-right; for each opcode consume its immediate payload.
///
/// The returned list is ordered by ascending `pc`.  Every byte in the
/// stripped bytecode is accounted for — PUSH immediates appear inside
/// `Instruction::immediate`, not as separate instructions.
pub fn disassemble(raw: &[u8]) -> ArgusResult<Vec<Instruction>> {
    if raw.is_empty() {
        return Err(ArgusError::EmptyBytecode);
    }
    if raw.len() > MAX_BYTECODE_SIZE {
        return Err(ArgusError::BytecodeTooLarge { size: raw.len() });
    }

    let code = strip_metadata(raw);
    let mut instructions = Vec::with_capacity(code.len());
    let mut pc = 0usize;

    while pc < code.len() {
        let byte = code[pc];
        let opcode = Opcode::from_byte(byte);
        let imm_size = opcode.immediate_size();

        // Collect immediate bytes; clamp if bytecode is truncated.
        let imm_end = (pc + 1 + imm_size).min(code.len());
        let immediate = code[pc + 1..imm_end].to_vec();

        // Warn (via debug) when we had to clamp — truncated PUSH is valid
        // on-chain but unusual.
        if immediate.len() < imm_size {
            // Not a hard error: the EVM pads missing bytes with zeros.
            // We record what we have and move on.
        }

        instructions.push(Instruction {
            pc,
            opcode,
            immediate,
        });
        pc += 1 + imm_size;
    }

    Ok(instructions)
}

/// Build a `pc → index` lookup table from a disassembled instruction list.
///
/// Allows O(1) lookup of "which instruction index has program counter X".
pub fn build_pc_index(insns: &[Instruction]) -> std::collections::HashMap<usize, usize> {
    insns
        .iter()
        .enumerate()
        .map(|(idx, ins)| (ins.pc, idx))
        .collect()
}

/// Collect all `JUMPDEST` program counters from a disassembled program.
///
/// These are exactly the legal jump targets according to the EVM spec.
/// The deobfuscation stage uses this set to build the branch table.
pub fn collect_jumpdests(insns: &[Instruction]) -> Vec<usize> {
    insns
        .iter()
        .filter(|i| i.opcode.is_jumpdest())
        .map(|i| i.pc)
        .collect()
}

/// Return the instruction whose `pc` equals `target`, if any.
pub fn instruction_at(insns: &[Instruction], target: usize) -> Option<&Instruction> {
    insns.iter().find(|i| i.pc == target)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::Opcode;

    // ── helpers ─────────────────────────────────────────────────────────────

    fn insns(raw: &[u8]) -> Vec<Instruction> {
        disassemble(raw).expect("disassembly failed")
    }

    // ── basic decoding ───────────────────────────────────────────────────────

    #[test]
    fn single_stop() {
        let v = insns(&[0x00]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].opcode, Opcode::STOP);
        assert_eq!(v[0].pc, 0);
        assert!(v[0].immediate.is_empty());
    }

    #[test]
    fn push1_followed_by_jump() {
        // PUSH1 0x05  JUMP
        let v = insns(&[0x60, 0x05, 0x56]);
        assert_eq!(v.len(), 2);

        assert_eq!(v[0].opcode, Opcode::PUSH1);
        assert_eq!(v[0].pc, 0);
        assert_eq!(v[0].immediate, vec![0x05]);

        assert_eq!(v[1].opcode, Opcode::JUMP);
        assert_eq!(v[1].pc, 2);
        assert!(v[1].immediate.is_empty());
    }

    #[test]
    fn push2_correct_pc_advance() {
        // PUSH2 0x0a 0x00  JUMPDEST  STOP
        let v = insns(&[0x61, 0x0a, 0x00, 0x5b, 0x00]);
        assert_eq!(v.len(), 3);

        assert_eq!(v[0].opcode, Opcode::PUSH2);
        assert_eq!(v[0].pc, 0);
        assert_eq!(v[0].immediate, vec![0x0a, 0x00]);
        assert_eq!(v[0].immediate_as_usize(), 0x0a00);

        assert_eq!(v[1].opcode, Opcode::JUMPDEST);
        assert_eq!(v[1].pc, 3);

        assert_eq!(v[2].opcode, Opcode::STOP);
        assert_eq!(v[2].pc, 4);
    }

    #[test]
    fn push32_consumes_32_bytes() {
        // PUSH32 followed by 32 data bytes, then STOP
        let mut raw = vec![0x7f_u8];
        raw.extend_from_slice(&[0xab; 32]);
        raw.push(0x00); // STOP
        let v = insns(&raw);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].opcode, Opcode::PUSH32);
        assert_eq!(v[0].immediate.len(), 32);
        assert_eq!(v[1].opcode, Opcode::STOP);
        assert_eq!(v[1].pc, 33);
    }

    #[test]
    fn push0_has_no_immediate() {
        // PUSH0 (EIP-3855)  STOP
        let v = insns(&[0x5f, 0x00]);
        assert_eq!(v[0].opcode, Opcode::PUSH0);
        assert!(v[0].immediate.is_empty());
        assert_eq!(v[1].pc, 1);
    }

    // ── JUMPDEST collection ─────────────────────────────────────────────────

    #[test]
    fn collect_jumpdests_correct() {
        // JUMPDEST  ADD  JUMPDEST  STOP
        let v = insns(&[0x5b, 0x01, 0x5b, 0x00]);
        let dests = collect_jumpdests(&v);
        assert_eq!(dests, vec![0, 2]);
    }

    #[test]
    fn no_jumpdests_returns_empty() {
        let v = insns(&[0x60, 0x01, 0x00]);
        assert!(collect_jumpdests(&v).is_empty());
    }

    // ── pc index ────────────────────────────────────────────────────────────

    #[test]
    fn pc_index_maps_correctly() {
        // PUSH1 0x05  JUMP  JUMPDEST  STOP
        // PCs:  0           2         3
        let v = insns(&[0x60, 0x05, 0x56, 0x5b, 0x00]);
        let idx = build_pc_index(&v);
        assert_eq!(idx[&0], 0); // PUSH1 at index 0
        assert_eq!(idx[&2], 1); // JUMP  at index 1
        assert_eq!(idx[&3], 2); // JUMPDEST at index 2
        assert_eq!(idx[&4], 3); // STOP  at index 3
    }

    // ── instruction_at ───────────────────────────────────────────────────────

    #[test]
    fn instruction_at_hit_and_miss() {
        let v = insns(&[0x60, 0x05, 0x56]);
        assert!(instruction_at(&v, 0).is_some());
        assert!(instruction_at(&v, 2).is_some());
        assert!(instruction_at(&v, 1).is_none()); // inside PUSH1 immediate
        assert!(instruction_at(&v, 99).is_none());
    }

    // ── error cases ─────────────────────────────────────────────────────────

    #[test]
    fn empty_bytecode_errors() {
        assert!(matches!(disassemble(&[]), Err(ArgusError::EmptyBytecode)));
    }

    #[test]
    fn truncated_push_does_not_panic() {
        // PUSH4 with only 2 bytes of immediate — EVM pads with zeros.
        let raw = vec![0x63_u8, 0xde, 0xad]; // PUSH4 but only 2 imm bytes
        let v = disassemble(&raw).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].opcode, Opcode::PUSH4);
        assert_eq!(v[0].immediate, vec![0xde, 0xad]); // only what was available
    }

    // ── immediate_as_u256 ────────────────────────────────────────────────────

    #[test]
    fn immediate_as_u256_zero_padded() {
        let ins = Instruction {
            pc: 0,
            opcode: Opcode::PUSH2,
            immediate: vec![0xca, 0xfe],
        };
        let word = ins.immediate_as_u256();
        // Should be zero-padded to 32 bytes with 0xcafe at the end.
        assert_eq!(&word[30..], &[0xca, 0xfe]);
        assert!(word[..30].iter().all(|&b| b == 0));
    }
}
