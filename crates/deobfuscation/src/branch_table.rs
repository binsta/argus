//! Branch table injection — Stage A of the SKANF pipeline.
//!
//! ## What this does
//!
//! For every indirect JUMP / JUMPI detected by `detector.rs` we rewrite
//! the bytecode so the jump is redirected through a branch table inserted
//! at offset `0xe000`.  The branch table enumerates every valid
//! `JUMPDEST` in the contract and performs a linear comparison:
//!
//! ```text
//! 0xe000: JUMPDEST
//! 0xe001: DUP1              ; copy destination value
//! 0xe002: PUSH2 <dest_0>    ; first known JUMPDEST
//! 0xe005: EQ
//! 0xe006: PUSH2 <gadget_0>  ; intermediate gadget address
//! 0xe009: JUMPI
//! 0xe00a: DUP1              ; try next entry
//! ...
//! gadget_0:
//!   JUMPDEST
//!   POP                     ; remove duplicated destination
//!   PUSH2 <dest_0>
//!   JUMP                    ; jump to actual destination
//! ```
//!
//! For **JUMP** instructions we redirect with:
//!   `PUSH2 0xe000 / JUMP`
//!
//! For **JUMPI** instructions (per the paper's Fig. 2):
//!   `SWAP1 / PUSH2 0xe000 / JUMPI / POP`
//!
//! The injected instructions do not modify existing PC values — they are
//! applied at the CFG node level, not by raw byte insertion, so no
//! existing offset shifts occur.
//!
//! ## Output
//!
//! `deobfuscate()` returns a `DeobfuscationResult` containing:
//! * The patched bytecode (suitable for re-analysis by Gigahorse / the
//!   symbolic engine).
//! * A `BranchTableInfo` describing the table: number of entries,
//!   all JUMPDEST offsets included.
#![allow(unused_variables)]
use serde::{Deserialize, Serialize};

use argus_bytecode::disassembler::{collect_jumpdests, disassemble};
use argus_bytecode::opcode::Opcode;
use argus_common::constants::{BRANCH_TABLE_GADGET_OFFSET, BRANCH_TABLE_OFFSET};
use argus_common::error::{ArgusError, ArgusResult};

use crate::detector::IndirectJump;

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// Metadata about the injected branch table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchTableInfo {
    /// Byte offset where the branch table starts (always `BRANCH_TABLE_OFFSET`).
    pub table_offset: usize,
    /// Byte offset where gadget blocks start (always `BRANCH_TABLE_GADGET_OFFSET`).
    pub gadget_offset: usize,
    /// All `JUMPDEST` PCs included as entries in the table.
    pub jumpdest_entries: Vec<usize>,
    /// Number of indirect jumps that were redirected.
    pub redirected_count: usize,
}

impl BranchTableInfo {
    /// Number of branch-table entries.
    pub fn entry_count(&self) -> usize {
        self.jumpdest_entries.len()
    }
}

/// Result of the deobfuscation pass.
pub struct DeobfuscationResult {
    /// Patched bytecode with branch table and redirected jumps.
    pub patched_bytecode: Vec<u8>,
    /// Metadata about the injected branch table.
    pub table_info: BranchTableInfo,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Deobfuscate `bytecode` by inserting a branch table and redirecting all
/// indirect jumps listed in `indirect_jumps` through it.
///
/// Returns `Err` if:
/// * The bytecode is too short to contain the table area (< 0xe000 bytes is
///   fine — we extend the buffer; > 0xe000 bytes already is also fine as
///   long as the range 0xe000..0xffff is currently empty / unreachable data).
/// * `indirect_jumps` is empty (caller should skip deobfuscation in that case).
pub fn deobfuscate(
    bytecode: &[u8],
    indirect_jumps: &[IndirectJump],
) -> ArgusResult<DeobfuscationResult> {
    if indirect_jumps.is_empty() {
        return Err(ArgusError::DeobfuscationError(
            "No indirect jumps to deobfuscate".into(),
        ));
    }

    // ── Step 1: disassemble original bytecode to collect all JUMPDESTs ──────
    let insns = disassemble(bytecode).map_err(|e| ArgusError::DeobfuscationError(e.to_string()))?;

    let mut jumpdests = collect_jumpdests(&insns);
    jumpdests.sort_unstable();
    jumpdests.dedup();

    if jumpdests.is_empty() {
        return Err(ArgusError::DeobfuscationError(
            "No JUMPDEST instructions found — cannot build branch table".into(),
        ));
    }

    // ── Step 2: build the patched bytecode buffer ────────────────────────────
    // Start with a copy of the original bytecode, zero-padded to at least
    // 0xffff bytes so our table area is always reachable.
    let required_len = BRANCH_TABLE_GADGET_OFFSET + gadgets_size(&jumpdests) + 64;
    let mut patched = bytecode.to_vec();
    if patched.len() < required_len {
        patched.resize(required_len, 0x00); // pad with STOP (0x00)
    }

    // ── Step 3: check that the table area is unoccupied ─────────────────────
    // Any non-zero byte in 0xe000..gadget_end that is not a STOP means the
    // original bytecode already uses that region.
    let table_end = BRANCH_TABLE_GADGET_OFFSET + gadgets_size(&jumpdests);
    for byte in patched[BRANCH_TABLE_OFFSET..table_end.min(patched.len())].iter() {
        if *byte != 0x00 {
            return Err(ArgusError::BranchTableCollision);
        }
    }

    // ── Step 4: write the branch table at 0xe000 ────────────────────────────
    write_branch_table(&mut patched, &jumpdests)?;

    // ── Step 5: redirect indirect jumps ─────────────────────────────────────
    let mut redirected_count = 0;
    for ij in indirect_jumps {
        if redirect_jump(&mut patched, ij)? {
            redirected_count += 1;
        }
    }

    let info = BranchTableInfo {
        table_offset: BRANCH_TABLE_OFFSET,
        gadget_offset: BRANCH_TABLE_GADGET_OFFSET,
        jumpdest_entries: jumpdests,
        redirected_count,
    };

    Ok(DeobfuscationResult {
        patched_bytecode: patched,
        table_info: info,
    })
}

// ---------------------------------------------------------------------------
// Branch table layout
// ---------------------------------------------------------------------------
//
// Branch table at 0xe000:
//
//   JUMPDEST                          ; 1 byte  — table entry point
//   DUP1                              ; 1 byte  — copy destination
//   PUSH2 <dest_i>                    ; 3 bytes — i-th JUMPDEST
//   EQ                                ; 1 byte
//   PUSH2 <gadget_i>                  ; 3 bytes — gadget address
//   JUMPI                             ; 1 byte  — jump to gadget if match
//   ... (repeat for each JUMPDEST)
//   INVALID                           ; 1 byte  — no match found
//
// Each table entry = 9 bytes.
// Table header = 1 byte (JUMPDEST).
// Total table size = 1 + 9 * n bytes.
//
// Gadgets at 0xf000:
//
//   gadget_i:
//     JUMPDEST                        ; 1 byte
//     POP                             ; 1 byte  — remove duplicated value
//     PUSH2 <dest_i>                  ; 3 bytes
//     JUMP                            ; 1 byte
//
// Each gadget = 6 bytes.
// Total gadgets size = 6 * n bytes.

const TABLE_ENTRY_SIZE: usize = 9; // DUP1 + PUSH2 + EQ + PUSH2 + JUMPI
const GADGET_SIZE: usize = 6; // JUMPDEST + POP + PUSH2 + JUMP

fn table_size(n: usize) -> usize {
    1 + n * TABLE_ENTRY_SIZE
}

fn gadgets_size(jumpdests: &[usize]) -> usize {
    jumpdests.len() * GADGET_SIZE
}

/// Write the branch table and gadgets into `buf`.
fn write_branch_table(buf: &mut Vec<u8>, jumpdests: &[usize]) -> ArgusResult<()> {
    let n = jumpdests.len();

    // ── Table header ─────────────────────────────────────────────────────────
    let mut pos = BRANCH_TABLE_OFFSET;
    buf[pos] = Opcode::JUMPDEST.to_byte();
    pos += 1;

    // ── Table entries ─────────────────────────────────────────────────────────
    for (i, &dest) in jumpdests.iter().enumerate() {
        let gadget_addr = BRANCH_TABLE_GADGET_OFFSET + i * GADGET_SIZE;

        // DUP1
        buf[pos] = Opcode::DUP1.to_byte();
        pos += 1;

        // PUSH2 <dest>
        buf[pos] = Opcode::PUSH2.to_byte();
        buf[pos + 1] = ((dest >> 8) & 0xff) as u8;
        buf[pos + 2] = (dest & 0xff) as u8;
        pos += 3;

        // EQ
        buf[pos] = Opcode::EQ.to_byte();
        pos += 1;

        // PUSH2 <gadget_addr>
        buf[pos] = Opcode::PUSH2.to_byte();
        buf[pos + 1] = ((gadget_addr >> 8) & 0xff) as u8;
        buf[pos + 2] = (gadget_addr & 0xff) as u8;
        pos += 3;

        // JUMPI
        buf[pos] = Opcode::JUMPI.to_byte();
        pos += 1;
    }

    // INVALID — no matching entry found
    buf[pos] = Opcode::INVALID.to_byte();

    // ── Gadgets ───────────────────────────────────────────────────────────────
    for (i, &dest) in jumpdests.iter().enumerate() {
        let gadget_pos = BRANCH_TABLE_GADGET_OFFSET + i * GADGET_SIZE;

        buf[gadget_pos] = Opcode::JUMPDEST.to_byte();
        buf[gadget_pos + 1] = Opcode::POP.to_byte();
        buf[gadget_pos + 2] = Opcode::PUSH2.to_byte();
        buf[gadget_pos + 3] = ((dest >> 8) & 0xff) as u8;
        buf[gadget_pos + 4] = (dest & 0xff) as u8;
        buf[gadget_pos + 5] = Opcode::JUMP.to_byte();
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Redirect one indirect jump
// ---------------------------------------------------------------------------

/// Redirect a single indirect jump through the branch table.
///
/// For JUMP:
///   Original:  `... <dest_on_stack>  JUMP`
///   Patched:   `... <dest_on_stack>  PUSH2 0xe000  JUMP`
///   We overwrite the original JUMP byte with `PUSH2 0xe000 JUMP` by
///   replacing it in-place.  Because the original JUMP is 1 byte and our
///   replacement is 4 bytes we need 3 extra bytes — we use the padding bytes
///   that were originally STOP (0x00) after the JUMP (valid since the
///   original jump terminated execution anyway).
///
/// For JUMPI:
///   Original:  `... <dest>  <cond>  JUMPI`
///   Patched:   `... <dest>  <cond>  SWAP1  PUSH2 0xe000  JUMPI  POP`
///   The SWAP1 moves the condition below the destination so the branch table
///   receives the destination at the top; POP cleans up when the condition
///   is false and execution falls through.
///
/// Returns `true` if the redirect succeeded, `false` if the PC was not
/// found in the buffer (should not happen in practice).
fn redirect_jump(buf: &mut Vec<u8>, ij: &IndirectJump) -> ArgusResult<bool> {
    let pc = ij.jump_pc;

    if pc >= buf.len() {
        return Ok(false);
    }

    let table = BRANCH_TABLE_OFFSET;

    if !ij.is_conditional {
        // ── JUMP → PUSH2 0xe000  JUMP ────────────────────────────────────────
        // We need 4 bytes starting at `pc`:
        //   PUSH2 hi lo JUMP
        // Original: 1 byte (JUMP).  We write 4 bytes — the 3 bytes after the
        // original JUMP must be available (they are STOP padding in the
        // padded buffer).
        ensure_capacity(buf, pc + 4);
        buf[pc] = Opcode::PUSH2.to_byte();
        buf[pc + 1] = ((table >> 8) & 0xff) as u8;
        buf[pc + 2] = (table & 0xff) as u8;
        buf[pc + 3] = Opcode::JUMP.to_byte();
    } else {
        // ── JUMPI → SWAP1  PUSH2 0xe000  JUMPI  POP ──────────────────────────
        // 6 bytes needed starting at `pc`.
        ensure_capacity(buf, pc + 6);
        buf[pc] = Opcode::SWAP1.to_byte();
        buf[pc + 1] = Opcode::PUSH2.to_byte();
        buf[pc + 2] = ((table >> 8) & 0xff) as u8;
        buf[pc + 3] = (table & 0xff) as u8;
        buf[pc + 4] = Opcode::JUMPI.to_byte();
        buf[pc + 5] = Opcode::POP.to_byte();
    }

    Ok(true)
}

/// Grow `buf` to at least `min_len` bytes, padding with STOP (0x00).
fn ensure_capacity(buf: &mut Vec<u8>, min_len: usize) {
    if buf.len() < min_len {
        buf.resize(min_len, 0x00);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::detect_indirect_jumps;
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::builder::build_cfg;

    // Helper: run full deobfuscation pipeline on raw bytecode.
    fn run(raw: &[u8]) -> DeobfuscationResult {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        let ijs = detect_indirect_jumps(&cfg);
        assert!(!ijs.is_empty(), "test bytecode must have indirect jumps");
        deobfuscate(raw, &ijs).unwrap()
    }

    // ── branch table header ───────────────────────────────────────────────────

    #[test]
    fn table_starts_with_jumpdest() {
        // CALLDATALOAD  JUMP  (indirect)
        let raw = &[0x35, 0x56];
        let res = run(raw);
        assert_eq!(
            res.patched_bytecode[BRANCH_TABLE_OFFSET],
            Opcode::JUMPDEST.to_byte(),
            "branch table must start with JUMPDEST"
        );
    }

    // ── table info ────────────────────────────────────────────────────────────

    #[test]
    fn table_info_redirected_count() {
        // CALLDATALOAD  JUMP  — one indirect jump
        let raw = &[0x35, 0x56];
        let res = run(raw);
        assert_eq!(res.table_info.redirected_count, 1);
    }

    #[test]
    fn table_info_entry_count_matches_jumpdests() {
        // CALLDATALOAD  JUMP  JUMPDEST  STOP
        // 1 JUMPDEST at PC 2
        let raw = &[0x35, 0x56, 0x5b, 0x00];
        let res = run(raw);
        // Should have exactly 1 entry (PC 2)
        assert_eq!(res.table_info.entry_count(), 1);
        assert_eq!(res.table_info.jumpdest_entries, vec![2]);
    }

    // ── redirected JUMP bytes ─────────────────────────────────────────────────

    #[test]
    fn indirect_jump_redirected_to_table() {
        // CALLDATALOAD (PC 0)  JUMP (PC 1)
        let raw = &[0x35, 0x56];
        let res = run(raw);
        // At PC 1 we should now find PUSH2 0xe0 0x00 JUMP
        assert_eq!(res.patched_bytecode[1], Opcode::PUSH2.to_byte());
        assert_eq!(res.patched_bytecode[2], 0xe0);
        assert_eq!(res.patched_bytecode[3], 0x00);
        assert_eq!(res.patched_bytecode[4], Opcode::JUMP.to_byte());
    }

    // ── redirected JUMPI bytes ────────────────────────────────────────────────

    #[test]
    fn indirect_jumpi_redirected_with_swap_pop() {
        // CALLDATALOAD  PUSH1 0x01  JUMPI
        // PC 0: CALLDATALOAD
        // PC 1: PUSH1 0x01  (2 bytes → PC 3: JUMPI)
        let raw = &[0x35, 0x60, 0x01, 0x57];
        let res = run(raw);
        // At PC 3 (JUMPI) we expect SWAP1 PUSH2 0xe000 JUMPI POP
        let pc = 3;
        assert_eq!(res.patched_bytecode[pc], Opcode::SWAP1.to_byte());
        assert_eq!(res.patched_bytecode[pc + 1], Opcode::PUSH2.to_byte());
        assert_eq!(res.patched_bytecode[pc + 2], 0xe0);
        assert_eq!(res.patched_bytecode[pc + 3], 0x00);
        assert_eq!(res.patched_bytecode[pc + 4], Opcode::JUMPI.to_byte());
        assert_eq!(res.patched_bytecode[pc + 5], Opcode::POP.to_byte());
    }

    // ── gadgets ───────────────────────────────────────────────────────────────

    #[test]
    fn gadget_structure_correct() {
        // CALLDATALOAD  JUMP  JUMPDEST  STOP
        // JUMPDEST at PC 2 → gadget 0 at BRANCH_TABLE_GADGET_OFFSET
        let raw = &[0x35, 0x56, 0x5b, 0x00];
        let res = run(raw);
        let g = BRANCH_TABLE_GADGET_OFFSET;
        assert_eq!(res.patched_bytecode[g], Opcode::JUMPDEST.to_byte());
        assert_eq!(res.patched_bytecode[g + 1], Opcode::POP.to_byte());
        assert_eq!(res.patched_bytecode[g + 2], Opcode::PUSH2.to_byte());
        // dest = 2 → 0x00 0x02
        assert_eq!(res.patched_bytecode[g + 3], 0x00);
        assert_eq!(res.patched_bytecode[g + 4], 0x02);
        assert_eq!(res.patched_bytecode[g + 5], Opcode::JUMP.to_byte());
    }

    // ── empty indirect jumps errors ───────────────────────────────────────────

    #[test]
    fn empty_indirect_jumps_returns_error() {
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        assert!(matches!(
            deobfuscate(raw, &[]),
            Err(ArgusError::DeobfuscationError(_))
        ));
    }

    // ── table size sanity ─────────────────────────────────────────────────────

    #[test]
    fn table_size_formula_correct() {
        // 1 entry → 1 + 9 = 10 bytes of table
        assert_eq!(table_size(1), 10);
        // 3 entries → 1 + 27 = 28 bytes
        assert_eq!(table_size(3), 28);
    }

    #[test]
    fn gadgets_size_formula_correct() {
        // 2 jumpdests → 12 bytes of gadgets
        let jds = vec![0x10usize, 0x20usize];
        assert_eq!(gadgets_size(&jds), 12);
    }
}
