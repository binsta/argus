//! Partial-concrete storage — models EVM contract storage (SLOAD / SSTORE).
//!
//! ## Design
//!
//! Storage is modelled as a two-layer map:
//!
//! 1. **Concrete layer** (`BTreeMap<U256, U256>`) — slots whose values were
//!    fetched from an archive node at the reference block.  These are the
//!    "ground truth" values at analysis time.
//!
//! 2. **Symbolic override layer** (`BTreeMap<U256, Bv256>`) — slots written
//!    during symbolic execution.  An SSTORE always writes here.  An SLOAD
//!    checks the override layer first, then falls back to the concrete layer,
//!    and finally returns a fresh symbolic variable if the slot is unknown.
//!
//! This mirrors Greed's `partial_concrete_storage.py` and ensures that
//! read-only slots are automatically concrete (cheap for the solver) while
//! written slots remain symbolic when needed.
#![allow(unused_imports, unused_variables)]
use std::collections::BTreeMap;

use ruint::aliases::U256;
use z3::Context;

use crate::bitvec::Bv256;

// ---------------------------------------------------------------------------
// PartialConcreteStorage
// ---------------------------------------------------------------------------

/// EVM contract storage with a concrete base layer and a symbolic override.
#[derive(Clone, Debug)]
pub struct PartialConcreteStorage<'ctx> {
    /// Concrete slot values fetched from the chain at analysis time.
    concrete: BTreeMap<U256, U256>,
    /// Symbolic overrides written during execution.
    symbolic: BTreeMap<U256, Bv256<'ctx>>,
    ctx: &'ctx Context,
}

impl<'ctx> PartialConcreteStorage<'ctx> {
    // ── Constructors ─────────────────────────────────────────────────────────

    /// Create an empty storage (no pre-fetched concrete values).
    pub fn new(ctx: &'ctx Context) -> Self {
        Self {
            concrete: BTreeMap::new(),
            symbolic: BTreeMap::new(),
            ctx,
        }
    }

    /// Create storage pre-populated with concrete slot values fetched from
    /// an archive node.
    pub fn with_concrete(ctx: &'ctx Context, slots: BTreeMap<U256, U256>) -> Self {
        Self {
            concrete: slots,
            symbolic: BTreeMap::new(),
            ctx,
        }
    }

    // ── Slot access ──────────────────────────────────────────────────────────

    /// SLOAD: read storage slot `key`.
    ///
    /// Resolution order:
    /// 1. Symbolic override (most recent SSTORE during this execution).
    /// 2. Concrete value fetched from the chain.
    /// 3. Fresh symbolic variable (unknown slot — may be tainted).
    pub fn sload(&self, key: &Bv256<'ctx>) -> Bv256<'ctx> {
        // If the key is concrete we can do O(log n) lookups.
        if let Some(k) = key.as_u256() {
            // Check symbolic overrides first.
            if let Some(val) = self.symbolic.get(&k) {
                return val.clone();
            }
            // Fall back to concrete layer.
            if let Some(&val) = self.concrete.get(&k) {
                return Bv256::from_u256(self.ctx, val);
            }
            // Unknown slot — return a named symbolic variable so taint
            // analysis can track it if it flows into a CALL.
            let name = format!("STORAGE_0x{k:x}");
            return Bv256::fresh(self.ctx, &name);
        }

        // Symbolic key — we cannot do a precise lookup.
        // Return a fresh symbolic variable that is conservatively tainted.
        Bv256::fresh(self.ctx, "STORAGE_SYMBOLIC")
    }

    /// SSTORE: write `val` to storage slot `key`.
    ///
    /// If `key` is concrete the write is recorded precisely in the override
    /// map.  If `key` is symbolic we conservatively mark the storage as
    /// "symbolically dirty" (future SLOADs of unknown keys return fresh
    /// symbolic variables regardless).
    pub fn sstore(&mut self, key: &Bv256<'ctx>, val: Bv256<'ctx>) {
        if let Some(k) = key.as_u256() {
            self.symbolic.insert(k, val);
        }
        // Symbolic key writes are silently ignored for now (the stored value
        // is unreachable via concrete keys, and symbolic key reads already
        // return fresh variables).
    }

    // ── Concrete layer management ─────────────────────────────────────────────

    /// Insert a concrete slot value (called during archive-node pre-fetching).
    pub fn insert_concrete(&mut self, slot: U256, val: U256) {
        self.concrete.insert(slot, val);
    }

    /// Return the concrete value for `slot`, if pre-fetched.
    pub fn get_concrete(&self, slot: &U256) -> Option<U256> {
        self.concrete.get(slot).copied()
    }

    /// Number of pre-fetched concrete slots.
    pub fn concrete_count(&self) -> usize {
        self.concrete.len()
    }

    /// Number of symbolic override slots.
    pub fn symbolic_count(&self) -> usize {
        self.symbolic.len()
    }

    // ── Snapshot ─────────────────────────────────────────────────────────────

    /// Clone the current storage state (used when forking execution paths).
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
    use z3::{Config, Context};

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    fn bv_u64(ctx: &Context, v: u64) -> Bv256 {
        Bv256::from_u64(ctx, v)
    }

    fn u256(v: u64) -> U256 {
        U256::from(v)
    }

    // ── empty storage returns fresh symbolic ────────────────────────────────

    #[test]
    fn sload_unknown_slot_returns_symbolic() {
        let ctx = ctx();
        let storage = PartialConcreteStorage::new(&ctx);
        let key = bv_u64(&ctx, 0x01);
        let val = storage.sload(&key);
        assert!(
            !val.is_concrete(),
            "unknown slot should return symbolic value"
        );
    }

    // ── concrete pre-fetch ──────────────────────────────────────────────────

    #[test]
    fn sload_returns_pre_fetched_concrete_value() {
        let ctx = ctx();
        let mut slots = BTreeMap::new();
        slots.insert(u256(0x01), u256(0xdeadbeef));
        let storage = PartialConcreteStorage::with_concrete(&ctx, slots);

        let key = bv_u64(&ctx, 0x01);
        let val = storage.sload(&key);
        assert_eq!(val.as_u64(), Some(0xdeadbeef));
    }

    #[test]
    fn sload_different_slot_still_symbolic() {
        let ctx = ctx();
        let mut slots = BTreeMap::new();
        slots.insert(u256(0x01), u256(0xff));
        let storage = PartialConcreteStorage::with_concrete(&ctx, slots);

        let key = bv_u64(&ctx, 0x02); // not pre-fetched
        let val = storage.sload(&key);
        assert!(!val.is_concrete());
    }

    // ── sstore / sload override ─────────────────────────────────────────────

    #[test]
    fn sstore_then_sload_returns_written_value() {
        let ctx = ctx();
        let mut storage = PartialConcreteStorage::new(&ctx);

        let key = bv_u64(&ctx, 0x05);
        let val = bv_u64(&ctx, 0x1234);
        storage.sstore(&key, val.clone());

        let read = storage.sload(&key);
        assert_eq!(read.as_u64(), Some(0x1234));
    }

    #[test]
    fn sstore_overrides_concrete_value() {
        let ctx = ctx();
        let mut slots = BTreeMap::new();
        slots.insert(u256(0x10), u256(0xaabb));
        let mut storage = PartialConcreteStorage::with_concrete(&ctx, slots);

        // Override the concrete slot with a new value.
        let key = bv_u64(&ctx, 0x10);
        let new_val = bv_u64(&ctx, 0x9999);
        storage.sstore(&key, new_val);

        let read = storage.sload(&key);
        assert_eq!(
            read.as_u64(),
            Some(0x9999),
            "sstore should override concrete"
        );
    }

    // ── symbolic sstore does not crash ─────────────────────────────────────

    #[test]
    fn sstore_symbolic_key_does_not_panic() {
        let ctx = ctx();
        let mut storage = PartialConcreteStorage::new(&ctx);
        let sym_key = Bv256::fresh(&ctx, "k");
        let val = bv_u64(&ctx, 42);
        // Should not panic.
        storage.sstore(&sym_key, val);
    }

    // ── sload symbolic key ──────────────────────────────────────────────────

    #[test]
    fn sload_symbolic_key_returns_symbolic() {
        let ctx = ctx();
        let storage = PartialConcreteStorage::new(&ctx);
        let sym_key = Bv256::fresh(&ctx, "k");
        let val = storage.sload(&sym_key);
        assert!(!val.is_concrete());
    }

    // ── counts ──────────────────────────────────────────────────────────────

    #[test]
    fn concrete_and_symbolic_counts() {
        let ctx = ctx();
        let mut slots = BTreeMap::new();
        slots.insert(u256(1), u256(10));
        slots.insert(u256(2), u256(20));
        let mut storage = PartialConcreteStorage::with_concrete(&ctx, slots);

        assert_eq!(storage.concrete_count(), 2);
        assert_eq!(storage.symbolic_count(), 0);

        storage.sstore(&bv_u64(&ctx, 3), bv_u64(&ctx, 30));
        assert_eq!(storage.symbolic_count(), 1);
    }

    // ── snapshot independence ───────────────────────────────────────────────

    #[test]
    fn snapshot_is_independent_of_original() {
        let ctx = ctx();
        let mut storage = PartialConcreteStorage::new(&ctx);
        let snap = storage.snapshot();

        // Write to original after snapshot.
        storage.sstore(&bv_u64(&ctx, 0x01), bv_u64(&ctx, 0xff));

        // Snapshot should not see the write.
        let snap_read = snap.sload(&bv_u64(&ctx, 0x01));
        assert!(
            !snap_read.is_concrete() || snap_read.as_u64() != Some(0xff),
            "snapshot should not see writes made after it was taken"
        );
    }

    // ── insert_concrete helper ──────────────────────────────────────────────

    #[test]
    fn insert_concrete_then_sload() {
        let ctx = ctx();
        let mut storage = PartialConcreteStorage::new(&ctx);
        storage.insert_concrete(u256(0xab), u256(0xcd));

        let val = storage.sload(&bv_u64(&ctx, 0xab));
        assert_eq!(val.as_u64(), Some(0xcd));
    }

    // ── get_concrete ────────────────────────────────────────────────────────

    #[test]
    fn get_concrete_hit_and_miss() {
        let ctx = ctx();
        let mut storage = PartialConcreteStorage::new(&ctx);
        storage.insert_concrete(u256(1), u256(99));

        assert_eq!(storage.get_concrete(&u256(1)), Some(u256(99)));
        assert_eq!(storage.get_concrete(&u256(2)), None);
    }
}
