//! SHA3 / KECCAK256 concretisation for symbolic execution.
//!
//! ## Problem
//!
//! The EVM's SHA3 opcode hashes `size` bytes of memory starting at `offset`.
//! During symbolic execution the input may be partially or fully symbolic,
//! making it impossible to compute the hash concretely.
//!
//! ## Strategy (mirrors Greed's `sha3.py`)
//!
//! We use a **lazy / greedy** two-phase approach:
//!
//! 1. **Greedy phase** — if the entire input is concrete we compute the
//!    real Keccak-256 hash and return it as a concrete `Bv256`.
//!
//! 2. **Lazy phase** — if any input byte is symbolic we return a fresh
//!    named symbolic variable `SHA3_<id>`.  The name encodes the input
//!    offset and size so taint analysis can later identify which SHA3
//!    results are influenced by calldata.
//!
//! When the solver later needs to reason about two SHA3 calls with the
//! same input, the `Sha3Cache` maps `(offset, size)` pairs to their
//! previously assigned symbolic results, ensuring consistency:
//! equal inputs → equal outputs.

use std::collections::HashMap;

use ruint::aliases::U256;
use sha3::{Digest, Keccak256};
use z3::Context;

use crate::bitvec::Bv256;
use crate::memory::SymMemory;

// ---------------------------------------------------------------------------
// Sha3Cache
// ---------------------------------------------------------------------------

/// Maps concrete `(offset, size)` pairs to their Keccak-256 results so
/// that repeated SHA3 calls with the same concrete input are idempotent.
#[derive(Default)]
pub struct Sha3Cache {
    /// Concrete input hash → concrete output.
    concrete: HashMap<Vec<u8>, [u8; 32]>,
    /// Symbolic call counter (for unique variable naming).
    sym_counter: u64,
}

impl Sha3Cache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up or compute the concrete Keccak-256 of `input`.
    pub fn hash_concrete(&mut self, input: &[u8]) -> [u8; 32] {
        if let Some(&cached) = self.concrete.get(input) {
            return cached;
        }
        let mut hasher = Keccak256::new();
        hasher.update(input);
        let result: [u8; 32] = hasher.finalize().into();
        self.concrete.insert(input.to_vec(), result);
        result
    }

    /// Allocate a unique symbolic SHA3 result name.
    pub fn next_sym_name(&mut self, offset: u64, size: u64) -> String {
        let id = self.sym_counter;
        self.sym_counter += 1;
        format!("SHA3_{id}_off{offset}_sz{size}")
    }
}

// ---------------------------------------------------------------------------
// Main concretisation function
// ---------------------------------------------------------------------------

/// Compute or approximate `keccak256(memory[offset..offset+size])`.
///
/// * If both `offset` and `size` are concrete **and** all input bytes are
///   concrete → compute the real hash and return a concrete `Bv256`.
/// * Otherwise → return a fresh symbolic `Bv256` with a descriptive name.
pub fn concretise_sha3<'ctx>(
    ctx: &'ctx Context,
    memory: &SymMemory<'ctx>,
    offset: &Bv256<'ctx>,
    size: &Bv256<'ctx>,
) -> Bv256<'ctx> {
    // Fast path: both offset and size are concrete.
    if let (Some(off), Some(sz)) = (offset.as_u64(), size.as_u64()) {
        let sz_usize = sz as usize;

        // Clamp to a reasonable maximum to avoid degenerate cases.
        if sz_usize <= 1024 {
            // Try to read all input bytes concretely.
            let mut input = Vec::with_capacity(sz_usize);
            let mut all_concrete = true;

            for i in 0..sz_usize {
                let byte_off = Bv256::from_u64(ctx, off + i as u64);
                let byte = memory.read_byte(&byte_off);
                match byte.as_u64() {
                    Some(b) => input.push(b as u8),
                    None => {
                        all_concrete = false;
                        break;
                    }
                }
            }

            if all_concrete {
                // Compute real Keccak-256.
                let mut hasher = Keccak256::new();
                hasher.update(&input);
                let hash: [u8; 32] = hasher.finalize().into();
                let val = U256::from_be_bytes(hash);
                return Bv256::from_u256(ctx, val);
            }
        }

        // At least one byte is symbolic — use a named symbolic variable.
        let name = format!("SHA3_off{off}_sz{sz}");
        return Bv256::fresh(ctx, &name);
    }

    // Symbolic offset or size — fully symbolic result.
    Bv256::fresh(ctx, "SHA3_SYMBOLIC")
}

/// Variant that uses a `Sha3Cache` for concrete-input memoisation.
pub fn concretise_sha3_cached<'ctx>(
    ctx: &'ctx Context,
    memory: &SymMemory<'ctx>,
    offset: &Bv256<'ctx>,
    size: &Bv256<'ctx>,
    cache: &mut Sha3Cache,
) -> Bv256<'ctx> {
    if let (Some(off), Some(sz)) = (offset.as_u64(), size.as_u64()) {
        let sz_usize = sz as usize;
        if sz_usize <= 1024 {
            let mut input = Vec::with_capacity(sz_usize);
            let mut all_concrete = true;
            for i in 0..sz_usize {
                let byte_off = Bv256::from_u64(ctx, off + i as u64);
                let byte = memory.read_byte(&byte_off);
                match byte.as_u64() {
                    Some(b) => input.push(b as u8),
                    None => {
                        all_concrete = false;
                        break;
                    }
                }
            }
            if all_concrete {
                let hash = cache.hash_concrete(&input);
                let val = U256::from_be_bytes(hash);
                return Bv256::from_u256(ctx, val);
            }
        }
        let name = cache.next_sym_name(off, sz);
        return Bv256::fresh(ctx, &name);
    }
    let name = cache.next_sym_name(u64::MAX, u64::MAX);
    Bv256::fresh(ctx, &name)
}

// ---------------------------------------------------------------------------
// Known selector hashes (used by taint / vulnerability oracle)
// ---------------------------------------------------------------------------

/// Compute the 4-byte ABI function selector for a signature string.
///
/// `sig` example: `"transfer(address,uint256)"`
pub fn selector_of(sig: &str) -> [u8; 4] {
    let mut hasher = Keccak256::new();
    hasher.update(sig.as_bytes());
    let full: [u8; 32] = hasher.finalize().into();
    [full[0], full[1], full[2], full[3]]
}

/// Compute a full 32-byte event topic hash for a signature string.
pub fn topic_of(sig: &str) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(sig.as_bytes());
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use z3::{Config, Context};

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    fn bv(ctx: &Context, v: u64) -> Bv256 {
        Bv256::from_u64(ctx, v)
    }

    // ── empty input ──────────────────────────────────────────────────────────

    #[test]
    fn sha3_empty_input_is_keccak_of_empty() {
        // keccak256("") =
        // 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let result = concretise_sha3(&ctx, &mem, &bv(&ctx, 0), &bv(&ctx, 0));
        let expected = U256::from_str_radix(
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            16,
        )
        .unwrap();
        assert_eq!(
            result.as_u256(),
            Some(expected),
            "keccak256 of empty input mismatch"
        );
    }

    // ── concrete single byte ─────────────────────────────────────────────────

    #[test]
    fn sha3_single_byte_concrete() {
        // keccak256([0x00]) = known value
        let ctx = ctx();
        let mut mem = SymMemory::new_zero(&ctx);
        mem.write_byte(&bv(&ctx, 0), &bv(&ctx, 0x00));
        let result = concretise_sha3(&ctx, &mem, &bv(&ctx, 0), &bv(&ctx, 1));
        // Result should be concrete.
        assert!(
            result.is_concrete(),
            "single concrete byte should yield concrete hash"
        );
    }

    // ── symbolic offset returns symbolic ────────────────────────────────────

    #[test]
    fn sha3_symbolic_offset_returns_symbolic() {
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let sym_offset = Bv256::fresh(&ctx, "off");
        let result = concretise_sha3(&ctx, &mem, &sym_offset, &bv(&ctx, 32));
        assert!(!result.is_concrete());
    }

    // ── symbolic size returns symbolic ───────────────────────────────────────

    #[test]
    fn sha3_symbolic_size_returns_symbolic() {
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let sym_size = Bv256::fresh(&ctx, "sz");
        let result = concretise_sha3(&ctx, &mem, &bv(&ctx, 0), &sym_size);
        assert!(!result.is_concrete());
    }

    // ── symbolic memory byte returns symbolic ────────────────────────────────

    #[test]
    fn sha3_symbolic_byte_in_memory_returns_symbolic() {
        let ctx = ctx();
        let mem = SymMemory::new_symbolic(&ctx, "M");
        // Memory is fully symbolic so any byte read is symbolic.
        let result = concretise_sha3(&ctx, &mem, &bv(&ctx, 0), &bv(&ctx, 4));
        assert!(!result.is_concrete());
    }

    // ── cached variant memoises correctly ────────────────────────────────────

    #[test]
    fn cached_sha3_same_input_same_output() {
        let ctx = ctx();
        let mem = SymMemory::new_zero(&ctx);
        let mut cache = Sha3Cache::new();
        let r1 = concretise_sha3_cached(&ctx, &mem, &bv(&ctx, 0), &bv(&ctx, 0), &mut cache);
        let r2 = concretise_sha3_cached(&ctx, &mem, &bv(&ctx, 0), &bv(&ctx, 0), &mut cache);
        assert_eq!(
            r1.as_u256(),
            r2.as_u256(),
            "same input must yield same hash"
        );
    }

    // ── selector_of ──────────────────────────────────────────────────────────

    #[test]
    fn selector_transfer_correct() {
        // keccak256("transfer(address,uint256)")[0..4] = 0xa9059cbb
        let sel = selector_of("transfer(address,uint256)");
        assert_eq!(sel, [0xa9, 0x05, 0x9c, 0xbb]);
    }

    #[test]
    fn selector_transfer_from_correct() {
        // keccak256("transferFrom(address,address,uint256)")[0..4] = 0x23b872dd
        let sel = selector_of("transferFrom(address,address,uint256)");
        assert_eq!(sel, [0x23, 0xb8, 0x72, 0xdd]);
    }

    #[test]
    fn selector_approve_correct() {
        // keccak256("approve(address,uint256)")[0..4] = 0x095ea7b3
        let sel = selector_of("approve(address,uint256)");
        assert_eq!(sel, [0x09, 0x5e, 0xa7, 0xb3]);
    }

    // ── topic_of ─────────────────────────────────────────────────────────────

    #[test]
    fn topic_transfer_event_correct() {
        // keccak256("Transfer(address,address,uint256)") =
        // 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
        let topic = topic_of("Transfer(address,address,uint256)");
        let expected = [
            0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37,
            0x8d, 0xaa, 0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d,
            0xf5, 0x23, 0xb3, 0xef,
        ];
        assert_eq!(topic, expected);
    }

    #[test]
    fn topic_approval_event_correct() {
        // keccak256("Approval(address,address,uint256)") =
        // 0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925
        let topic = topic_of("Approval(address,address,uint256)");
        let expected = [
            0x8c, 0x5b, 0xe1, 0xe5, 0xeb, 0xec, 0x7d, 0x5b, 0xd1, 0x4f, 0x71, 0x42, 0x7d, 0x1e,
            0x84, 0xf3, 0xdd, 0x03, 0x14, 0xc0, 0xf7, 0xb2, 0x29, 0x1e, 0x5b, 0x20, 0x0a, 0xc8,
            0xc7, 0xc3, 0xb9, 0x25,
        ];
        assert_eq!(topic, expected);
    }

    // ── Sha3Cache unique names ────────────────────────────────────────────────

    #[test]
    fn sha3_cache_unique_names() {
        let mut cache = Sha3Cache::new();
        let name1 = cache.next_sym_name(0, 32);
        let name2 = cache.next_sym_name(0, 32);
        assert_ne!(name1, name2, "each call must produce a unique name");
    }
}
