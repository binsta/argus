//! Symbolic byte-array memory — models the EVM's linear memory.
//!
//! ## Design
//!
//! We use a **lambda-style sparse array** model, matching Greed's
//! `lambda_memory.py`.  The memory is represented as a Z3 array:
//!
//!   `Array(BitVec(256), BitVec(8))`
//!
//! Reads and writes are Z3 `select` / `store` operations.  The symbolic
//! engine never needs to materialise the full 2^256-byte address space —
//! Z3 handles everything lazily.
//!
//! ## Word operations
//!
//! EVM MLOAD / MSTORE operate on 32-byte (256-bit) words.  We provide
//! `read_word` and `write_word` helpers that decompose into 32 individual
//! byte-level array operations and then concatenate / split the result.
//! This matches the byte-granularity taint tracking in the paper.
use z3::{
    ast::{Array, Ast, BV},
    Context, Sort,
};

use crate::bitvec::Bv256;

// ---------------------------------------------------------------------------
// SymMemory
// ---------------------------------------------------------------------------

/// Symbolic EVM linear memory.
///
/// Backed by a Z3 `Array(BV(256), BV(8))` — each slot maps a 256-bit
/// byte address to an 8-bit byte value.
#[derive(Clone, Debug)]
pub struct SymMemory<'ctx> {
    /// The underlying Z3 array expression.
    pub array: Array<'ctx>,
    ctx: &'ctx Context,
}

impl<'ctx> SymMemory<'ctx> {
    // ── Constructors ─────────────────────────────────────────────────────────

    /// Create a fresh memory where every byte is a distinct symbolic
    /// variable (fully unconstrained — used for fresh execution states).
    pub fn new_symbolic(ctx: &'ctx Context, name: &str) -> Self {
        let idx_sort = Sort::bitvector(ctx, 256);
        let byte_sort = Sort::bitvector(ctx, 8);
        let array = Array::new_const(ctx, name, &idx_sort, &byte_sort);
        Self { array, ctx }
    }

    /// Create a memory where every byte reads as zero (concrete initial
    /// memory, matching the EVM's memory-zero guarantee before any MSTORE).
    pub fn new_zero(ctx: &'ctx Context) -> Self {
        let idx_sort = Sort::bitvector(ctx, 256);
        let byte_sort = Sort::bitvector(ctx, 8);
        let zero_byte = BV::from_u64(ctx, 0, 8);
        let array = Array::const_array(ctx, &idx_sort, &zero_byte);
        Self { array, ctx }
    }

    // ── Byte-level read / write ───────────────────────────────────────────────

    /// Read one byte from address `offset`.
    /// Returns a `Bv256` (zero-extended from 8 bits to 256 bits).
    pub fn read_byte(&self, offset: &Bv256<'ctx>) -> Bv256<'ctx> {
        let byte = self.array.select(offset.as_z3());
        // Zero-extend 8-bit byte to 256 bits.
        let zeros = BV::from_u64(self.ctx, 0, 248);
        let extended = zeros.concat(&byte.as_bv().unwrap());
        Bv256::from_z3(extended)
    }

    /// Write one byte `val` (low 8 bits used) to address `offset`.
    pub fn write_byte(&mut self, offset: &Bv256<'ctx>, val: &Bv256<'ctx>) {
        // Extract the low 8 bits of the 256-bit value.
        let byte = val.as_z3().extract(7, 0);
        self.array = self.array.store(offset.as_z3(), &byte);
    }

    // ── Word-level read / write (32 bytes) ────────────────────────────────────

    /// Read a 256-bit word starting at `offset` (big-endian, matching EVM
    /// MLOAD semantics: `memory[offset]` is the most-significant byte).
    pub fn read_word(&self, offset: &Bv256<'ctx>) -> Bv256<'ctx> {
        // Concatenate bytes from offset..offset+31, big-endian.
        // byte at `offset` is MSB.
        let first_byte = self.read_byte_raw(offset);
        let mut result = first_byte;

        for i in 1u64..32 {
            let off = offset.add(&Bv256::from_u64(self.ctx, i));
            let byte = self.read_byte_raw(&off);
            result = result.concat(&byte);
        }

        Bv256::from_z3(result)
    }

    /// Write a 256-bit word `val` to `offset` (big-endian).
    pub fn write_word(&mut self, offset: &Bv256<'ctx>, val: &Bv256<'ctx>) {
        // Write byte 0 (MSB) first, byte 31 (LSB) last.
        for i in 0u64..32 {
            let byte_index = 31 - i; // MSB first in memory
            let byte = val
                .as_z3()
                .extract((byte_index * 8 + 7) as u32, (byte_index * 8) as u32);
            let off = offset.add(&Bv256::from_u64(self.ctx, 31 - byte_index));
            self.array = self.array.store(off.as_z3(), &byte);
        }
    }

    /// Write a single byte (low 8 bits of `val`) — MSTORE8.
    pub fn write_byte_mstore8(&mut self, offset: &Bv256<'ctx>, val: &Bv256<'ctx>) {
        self.write_byte(offset, val);
    }

    // ── Multi-byte read ───────────────────────────────────────────────────────

    /// Read `size` bytes starting at `offset` and return them as a
    /// right-padded (big-endian) `Bv256`.
    ///
    /// Used for reading calldata-size function arguments and return data.
    pub fn read_n(&self, offset: &Bv256<'ctx>, size: usize) -> Bv256<'ctx> {
        if size == 0 {
            return Bv256::zero(self.ctx);
        }
        let size = size.min(32); // clamp to 256 bits

        let first = self.read_byte_raw(offset);
        let mut result = first;

        for i in 1..size {
            let off = offset.add(&Bv256::from_u64(self.ctx, i as u64));
            let byte = self.read_byte_raw(&off);
            result = result.concat(&byte);
        }

        // Zero-pad to 256 bits if needed.
        let bits = (size * 8) as u32;
        if bits < 256 {
            let pad = BV::from_u64(self.ctx, 0, 256 - bits);
            Bv256::from_z3(result.concat(&pad))
        } else {
            Bv256::from_z3(result)
        }
    }

    // ── Internal helpers ──────────────────────────────────────────────────────

    /// Read one raw 8-bit byte from the Z3 array (not extended).
    fn read_byte_raw(&self, offset: &Bv256<'ctx>) -> BV<'ctx> {
        self.array
            .select(offset.as_z3())
            .as_bv()
            .expect("memory array must map to BV(8)")
            .clone()
    }

    /// Snapshot / clone the current memory state.
    pub fn snapshot(&self) -> Self {
        self.clone()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ruint::aliases::U256;
    use z3::{Config, Context, Solver};

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    fn bv(ctx: &Context, v: u64) -> Bv256 {
        Bv256::from_u64(ctx, v)
    }

    // ── zero memory ──────────────────────────────────────────────────────────

    #[test]
    fn zero_memory_reads_zero_byte() {
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let offset = bv(&ctx, 0x40);
        let byte = mem.read_byte(&offset);
        assert_eq!(byte.as_u64(), Some(0));
    }

    #[test]
    fn zero_memory_reads_zero_word() {
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let offset = bv(&ctx, 0x00);
        let word = mem.read_word(&offset);
        assert_eq!(word.as_u256(), Some(U256::ZERO));
    }

    // ── write / read byte ────────────────────────────────────────────────────

    #[test]
    fn write_read_byte_roundtrip() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        let offset = bv(&ctx, 0x20);
        let val = bv(&ctx, 0xab);
        mem.write_byte(&offset, &val);
        let read = mem.read_byte(&offset);
        assert_eq!(read.as_u64(), Some(0xab));
    }

    #[test]
    fn write_byte_only_affects_target_slot() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        mem.write_byte(&bv(&ctx, 0x10), &bv(&ctx, 0xff));
        // Adjacent byte should still be zero.
        assert_eq!(mem.read_byte(&bv(&ctx, 0x11)).as_u64(), Some(0));
    }

    // ── write / read word ────────────────────────────────────────────────────

    #[test]
    fn write_read_word_roundtrip() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        let offset = bv(&ctx, 0x40);
        let val = Bv256::from_u256(&ctx, U256::from(0xdeadbeef_u64));
        mem.write_word(&offset, &val);
        let read = mem.read_word(&offset);
        assert_eq!(read.as_u256(), Some(U256::from(0xdeadbeef_u64)));
    }

    #[test]
    fn write_word_big_endian_layout() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        // Write 0x0102 (= 258) as a word at offset 0.
        // MSB (byte 0) should be 0x00, byte 30 = 0x01, byte 31 = 0x02.
        let val = Bv256::from_u256(&ctx, U256::from(0x0102u64));
        mem.write_word(&bv(&ctx, 0), &val);
        // Read back MSB byte (offset 0).
        let msb = mem.read_byte(&bv(&ctx, 0));
        assert_eq!(msb.as_u64(), Some(0x00), "MSB should be 0");
        // Byte at offset 30 = 0x01.
        let b30 = mem.read_byte(&bv(&ctx, 30));
        assert_eq!(b30.as_u64(), Some(0x01));
        // Byte at offset 31 = 0x02.
        let b31 = mem.read_byte(&bv(&ctx, 31));
        assert_eq!(b31.as_u64(), Some(0x02));
    }

    // ── mstore8 ──────────────────────────────────────────────────────────────

    #[test]
    fn mstore8_writes_low_byte_only() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        // Write 0x1234 with MSTORE8 — only 0x34 should land at offset 0x40.
        let val = bv(&ctx, 0x1234);
        mem.write_byte_mstore8(&bv(&ctx, 0x40), &val);
        let read = mem.read_byte(&bv(&ctx, 0x40));
        assert_eq!(read.as_u64(), Some(0x34));
        // Byte before must be zero.
        assert_eq!(mem.read_byte(&bv(&ctx, 0x3f)).as_u64(), Some(0));
    }

    // ── read_n ────────────────────────────────────────────────────────────────

    #[test]
    fn read_n_4_bytes_reads_selector() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        // Store selector 0xa9059cbb at offset 0.
        let selector: u64 = 0xa9059cbb;
        // Write each byte manually.
        for (i, byte) in selector.to_be_bytes().iter().enumerate().take(4) {
            mem.write_byte(&bv(&ctx, i as u64), &bv(&ctx, *byte as u64));
        }
        let word = mem.read_n(&bv(&ctx, 0), 4);
        // Result: 0xa9059cbb padded to 256 bits.
        assert_eq!(
            word.as_u256(),
            Some(U256::from(selector << (256 - 32))),
            "4-byte read should return selector in high bits"
        );
    }

    #[test]
    fn read_n_zero_size_returns_zero() {
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let result = mem.read_n(&bv(&ctx, 0), 0);
        assert_eq!(result.as_u256(), Some(U256::ZERO));
    }

    // ── symbolic memory read is satisfiable ───────────────────────────────────

    #[test]
    fn symbolic_memory_read_satisfiable() {
        let ctx = ctx();
        let mem = SymMemory::new_symbolic(&ctx, "mem0");
        let offset = bv(&ctx, 0x80);
        let byte = mem.read_byte(&offset);

        // The result should be symbolic but a solver can find a model.
        let solver = Solver::new(&ctx);
        // Assert the byte equals 0x42.
        let target = bv(&ctx, 0x42);
        solver.assert(&byte.as_z3()._eq(target.as_z3()));
        assert_eq!(
            solver.check(),
            z3::SatResult::Sat,
            "symbolic memory read should be satisfiable"
        );
    }

    // ── snapshot independence ────────────────────────────────────────────────

    #[test]
    fn snapshot_is_independent() {
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        let snap = mem.snapshot();

        // Write to original — snapshot should not see it.
        mem.write_byte(&bv(&ctx, 0x10), &bv(&ctx, 0xff));
        assert_eq!(snap.read_byte(&bv(&ctx, 0x10)).as_u64(), Some(0));
        assert_eq!(mem.read_byte(&bv(&ctx, 0x10)).as_u64(), Some(0xff));
    }
}
