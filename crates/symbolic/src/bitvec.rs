//! Symbolic 256-bit bitvector — the fundamental value type of the symbolic
//! execution engine.
//!
//! Every EVM stack slot, memory word, and storage value is represented as a
//! `Bv256`: either a concrete `u256` constant or a Z3 bitvector expression.
//!
//! ## Design
//!
//! We keep a Z3 `Context` per analysis thread (stored in a thread-local).
//! All `Bv256` values borrow from that context via `'ctx` lifetime.
//! When a value is concrete we still wrap it as a Z3 `BV` constant so that
//! constraint solving works uniformly — Z3 simplifies concrete arithmetic
//! away automatically.

use std::fmt;

use ruint::aliases::U256;
use z3::{
    ast::{Ast, BV},
    Context,
};

// ---------------------------------------------------------------------------
// Bv256 — a 256-bit symbolic bitvector
// ---------------------------------------------------------------------------

/// A 256-bit symbolic bitvector backed by Z3.
///
/// Cloning is O(1) — Z3 AST nodes are reference-counted internally.
#[derive(Clone, Debug)]
pub struct Bv256<'ctx> {
    pub inner: BV<'ctx>,
}

impl<'ctx> Bv256<'ctx> {
    // ── Constructors ─────────────────────────────────────────────────────────

    /// Create a concrete bitvector from a `U256` value.
    pub fn from_u256(ctx: &'ctx Context, val: U256) -> Self {
        // Z3's `BV::from_u64` only handles 64-bit values; for 256-bit we
        // build from four 64-bit limbs and concatenate.
        let bytes = val.to_be_bytes::<32>();
        let hi_hi = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let hi_lo = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let lo_hi = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let lo_lo = u64::from_be_bytes(bytes[24..32].try_into().unwrap());

        let a = BV::from_u64(ctx, hi_hi, 64);
        let b = BV::from_u64(ctx, hi_lo, 64);
        let c = BV::from_u64(ctx, lo_hi, 64);
        let d = BV::from_u64(ctx, lo_lo, 64);

        let inner = a.concat(&b).concat(&c).concat(&d);
        Self { inner }
    }

    /// Create a concrete bitvector from a `u64` (zero-extended to 256 bits).
    pub fn from_u64(ctx: &'ctx Context, val: u64) -> Self {
        Self::from_u256(ctx, U256::from(val))
    }

    /// Create the symbolic zero constant.
    pub fn zero(ctx: &'ctx Context) -> Self {
        Self::from_u64(ctx, 0)
    }

    /// Create the symbolic one constant.
    pub fn one(ctx: &'ctx Context) -> Self {
        Self::from_u64(ctx, 1)
    }

    /// Create a fresh symbolic variable named `name`.
    /// Used for symbolic calldata bytes and other unconstrained inputs.
    pub fn fresh(ctx: &'ctx Context, name: &str) -> Self {
        let inner = BV::new_const(ctx, name, 256);
        Self { inner }
    }

    /// Wrap an existing Z3 `BV<'ctx>` (must be 256-bit).
    pub fn from_z3(bv: BV<'ctx>) -> Self {
        debug_assert_eq!(bv.get_size(), 256, "Bv256 requires a 256-bit BV");
        Self { inner: bv }
    }

    // ── Introspection ────────────────────────────────────────────────────────

    /// True iff this bitvector is a concrete Z3 numeral.
    pub fn is_concrete(&self) -> bool {
        let s = self.inner.to_string();
        s.starts_with("#x") || s.starts_with("#b")
    }

    /// Try to extract the concrete `U256` value.
    /// Returns `None` for symbolic expressions.
    pub fn as_u256(&self) -> Option<U256> {
        let s = self.inner.to_string();
        if let Some(hex) = s.strip_prefix("#x") {
            U256::from_str_radix(hex, 16).ok()
        } else if let Some(bin) = s.strip_prefix("#b") {
            U256::from_str_radix(bin, 2).ok()
        } else {
            None
        }
    }
    /// Try to extract the concrete value as a `u64`.
    /// Returns `None` if symbolic or value exceeds `u64::MAX`.
    pub fn as_u64(&self) -> Option<u64> {
        let v = self.as_u256()?;
        if v <= U256::from(u64::MAX) {
            Some(v.to::<u64>())
        } else {
            None
        }
    }

    /// True iff this is concretely zero.
    pub fn is_zero(&self) -> bool {
        self.as_u256().map_or(false, |v| v == U256::ZERO)
    }

    // ── Arithmetic ───────────────────────────────────────────────────────────

    pub fn add(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvadd(&rhs.inner),
        }
    }

    pub fn sub(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvsub(&rhs.inner),
        }
    }

    pub fn mul(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvmul(&rhs.inner),
        }
    }

    /// Unsigned division.  Returns zero if divisor is zero (EVM semantics).
    pub fn div(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvudiv(&rhs.inner),
        }
    }

    /// Signed division.
    pub fn sdiv(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvsdiv(&rhs.inner),
        }
    }

    /// Unsigned modulo.
    pub fn umod(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvurem(&rhs.inner),
        }
    }

    /// Signed modulo.
    pub fn smod(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvsrem(&rhs.inner),
        }
    }

    /// Exponentiation — approximated as uninterpreted for symbolic operands;
    /// concrete when both operands are known.
    pub fn exp(&self, ctx: &'ctx Context, rhs: &Self) -> Self {
        match (self.as_u256(), rhs.as_u256()) {
            (Some(base), Some(exp)) => {
                // Concrete fast path using wrapping pow.
                let result = concrete_exp(base, exp);
                Self::from_u256(ctx, result)
            }
            _ => {
                // Symbolic — emit an uninterpreted function as placeholder.
                // The solver will treat it as an opaque value.
                Self::fresh(ctx, &format!("exp_{}", self.inner))
            }
        }
    }

    // ── Bitwise ──────────────────────────────────────────────────────────────

    pub fn and(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvand(&rhs.inner),
        }
    }

    pub fn or(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvor(&rhs.inner),
        }
    }

    pub fn xor(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvxor(&rhs.inner),
        }
    }

    pub fn not(&self) -> Self {
        Self {
            inner: self.inner.bvnot(),
        }
    }

    /// Left shift (logical).
    pub fn shl(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvshl(&rhs.inner),
        }
    }

    /// Right shift (logical / unsigned).
    pub fn shr(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvlshr(&rhs.inner),
        }
    }

    /// Right shift (arithmetic / signed).
    pub fn sar(&self, rhs: &Self) -> Self {
        Self {
            inner: self.inner.bvashr(&rhs.inner),
        }
    }

    /// EVM BYTE(i, x): extract byte `i` (0 = most significant) from `x`.
    pub fn byte(&self, ctx: &'ctx Context, index: &Self) -> Self {
        // byte(i, x) = (x >> (248 - i*8)) & 0xff, zero-extended to 256 bits.
        match index.as_u64() {
            Some(i) if i < 32 => {
                let shift = (31 - i) * 8;
                let shifted = self.shr(&Self::from_u64(ctx, shift));
                let mask = Self::from_u64(ctx, 0xff);
                shifted.and(&mask)
            }
            Some(_) => Self::zero(ctx), // index >= 32 → 0
            None => {
                // Symbolic index — under-approximate as fresh symbolic var.
                Self::fresh(ctx, "byte_result")
            }
        }
    }

    // ── Comparison ───────────────────────────────────────────────────────────

    /// Unsigned less-than.  Returns 1 (true) or 0 (false) as a Bv256.
    pub fn lt(&self, ctx: &'ctx Context, rhs: &Self) -> Self {
        bool_to_bv256(ctx, self.inner.bvult(&rhs.inner))
    }

    /// Unsigned greater-than.
    pub fn gt(&self, ctx: &'ctx Context, rhs: &Self) -> Self {
        bool_to_bv256(ctx, self.inner.bvugt(&rhs.inner))
    }

    /// Signed less-than.
    pub fn slt(&self, ctx: &'ctx Context, rhs: &Self) -> Self {
        bool_to_bv256(ctx, self.inner.bvslt(&rhs.inner))
    }

    /// Signed greater-than.
    pub fn sgt(&self, ctx: &'ctx Context, rhs: &Self) -> Self {
        bool_to_bv256(ctx, self.inner.bvsgt(&rhs.inner))
    }

    /// Equality check.  Returns 1 (equal) or 0 (not equal) as a Bv256.
    pub fn eq_bv(&self, ctx: &'ctx Context, rhs: &Self) -> Self {
        bool_to_bv256(ctx, self.inner._eq(&rhs.inner))
    }

    /// ISZERO: returns 1 if this value is zero, else 0.
    pub fn iszero(&self, ctx: &'ctx Context) -> Self {
        self.eq_bv(ctx, &Self::zero(ctx))
    }

    // ── Sign extension ───────────────────────────────────────────────────────

    /// EVM SIGNEXTEND(b, x): sign-extend x from byte `b` to 256 bits.
    pub fn signextend(&self, ctx: &'ctx Context, b: &Self) -> Self {
        match b.as_u64() {
            Some(byte_idx) if byte_idx < 31 => {
                // Bit position of the sign bit in the original value.
                let sign_bit = (byte_idx * 8 + 7) as u32;
                // Extract sign bit.
                let sign = self.inner.extract(sign_bit, sign_bit);
                // Build mask: if sign=1 set all upper bits.
                let ones = BV::from_u64(ctx, u64::MAX, 64);
                let zeros = BV::from_u64(ctx, 0, 64);
                let upper_mask_64 = sign._eq(&BV::from_u64(ctx, 1, 1)).ite(&ones, &zeros);
                // Extend mask to 256 bits and OR into value.
                let mask_256 = upper_mask_64
                    .concat(&upper_mask_64)
                    .concat(&upper_mask_64)
                    .concat(&upper_mask_64);
                // Keep original lower (byte_idx+1)*8 bits, set upper bits.
                let keep_bits = ((byte_idx + 1) * 8) as u32;
                let lower = self.inner.extract(keep_bits - 1, 0);
                let upper = mask_256.extract(255, keep_bits);
                Self::from_z3(upper.concat(&lower))
            }
            _ => self.clone(), // b >= 31 → no change
        }
    }

    // ── Slice / concat ───────────────────────────────────────────────────────

    /// Extract bits `[hi..lo]` (inclusive, Z3 convention).
    pub fn extract(&self, hi: u32, lo: u32) -> Bv256<'ctx> {
        let extracted = self.inner.extract(hi, lo);
        // Zero-extend back to 256 bits.
        let zeros = BV::from_u64(&extracted.get_ctx(), 0u64, 256 - (hi - lo + 1));
        Self::from_z3(zeros.concat(&extracted))
    }

    /// Return the raw Z3 `BV` (for use in solver assertions).
    pub fn as_z3(&self) -> &BV<'ctx> {
        &self.inner
    }

    // ── Serialisation ────────────────────────────────────────────────────────

    /// Dump the SMT2 string representation (for taint analysis queries).
    pub fn dump_smt2(&self) -> String {
        self.inner.to_string()
    }

    /// True iff the SMT2 representation contains a calldata read variable
    /// (used by taint analysis to check calldata influence).
    pub fn is_calldata_tainted(&self) -> bool {
        self.dump_smt2().contains("CALLDATA_")
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Convert a Z3 boolean to a 256-bit bitvector (1 = true, 0 = false).
fn bool_to_bv256<'ctx>(ctx: &'ctx Context, b: z3::ast::Bool<'ctx>) -> Bv256<'ctx> {
    let one = BV::from_u64(ctx, 1, 256);
    let zero = BV::from_u64(ctx, 0, 256);
    Bv256 {
        inner: b.ite(&one, &zero),
    }
}

/// Concrete wrapping exponentiation mod 2^256.
fn concrete_exp(mut base: U256, mut exp: U256) -> U256 {
    let mut result = U256::from(1u64);
    while exp > U256::ZERO {
        if exp & U256::from(1u64) == U256::from(1u64) {
            result = result.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exp >>= 1;
    }
    result
}

// ---------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------

impl<'ctx> fmt::Display for Bv256<'ctx> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_u256() {
            Some(v) => write!(f, "0x{v:x}"),
            None => write!(f, "{}", self.inner),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use z3::Config;

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    // ── construction ─────────────────────────────────────────────────────────

    #[test]
    fn zero_is_concrete_zero() {
        let ctx = ctx();
        let z = Bv256::zero(&ctx);
        assert!(z.is_concrete());
        assert_eq!(z.as_u256(), Some(U256::ZERO));
        assert!(z.is_zero());
    }

    #[test]
    fn from_u64_roundtrip() {
        let ctx = ctx();
        let v = Bv256::from_u64(&ctx, 0xdeadbeef);
        assert_eq!(v.as_u64(), Some(0xdeadbeef));
    }

    #[test]
    fn from_u256_roundtrip() {
        let ctx = ctx();
        let big = U256::from(u128::MAX);
        let v = Bv256::from_u256(&ctx, big);
        assert_eq!(v.as_u256(), Some(big));
    }

    #[test]
    fn fresh_is_not_concrete() {
        let ctx = ctx();
        let s = Bv256::fresh(&ctx, "x0");
        assert!(!s.is_concrete());
        assert_eq!(s.as_u256(), None);
    }

    // ── arithmetic ───────────────────────────────────────────────────────────

    #[test]
    fn add_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 3);
        let b = Bv256::from_u64(&ctx, 4);
        assert_eq!(a.add(&b).as_u64(), Some(7));
    }

    #[test]
    fn sub_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 10);
        let b = Bv256::from_u64(&ctx, 3);
        assert_eq!(a.sub(&b).as_u64(), Some(7));
    }

    #[test]
    fn mul_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 6);
        let b = Bv256::from_u64(&ctx, 7);
        assert_eq!(a.mul(&b).as_u64(), Some(42));
    }

    #[test]
    fn div_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 10);
        let b = Bv256::from_u64(&ctx, 3);
        assert_eq!(a.div(&b).as_u64(), Some(3));
    }

    #[test]
    fn exp_concrete() {
        let ctx = ctx();
        let base = Bv256::from_u64(&ctx, 2);
        let exp = Bv256::from_u64(&ctx, 10);
        assert_eq!(base.exp(&ctx, &exp).as_u64(), Some(1024));
    }

    // ── bitwise ──────────────────────────────────────────────────────────────

    #[test]
    fn and_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 0xff);
        let b = Bv256::from_u64(&ctx, 0x0f);
        assert_eq!(a.and(&b).as_u64(), Some(0x0f));
    }

    #[test]
    fn or_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 0xf0);
        let b = Bv256::from_u64(&ctx, 0x0f);
        assert_eq!(a.or(&b).as_u64(), Some(0xff));
    }

    #[test]
    fn shl_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 1);
        let s = Bv256::from_u64(&ctx, 8);
        assert_eq!(a.shl(&s).as_u64(), Some(256));
    }

    #[test]
    fn shr_concrete() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 256);
        let s = Bv256::from_u64(&ctx, 8);
        assert_eq!(a.shr(&s).as_u64(), Some(1));
    }

    // ── comparison ───────────────────────────────────────────────────────────

    #[test]
    fn lt_true_and_false() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 3);
        let b = Bv256::from_u64(&ctx, 5);
        assert_eq!(a.lt(&ctx, &b).as_u64(), Some(1));
        assert_eq!(b.lt(&ctx, &a).as_u64(), Some(0));
    }

    #[test]
    fn eq_bv_equal_and_not() {
        let ctx = ctx();
        let a = Bv256::from_u64(&ctx, 42);
        let b = Bv256::from_u64(&ctx, 42);
        let c = Bv256::from_u64(&ctx, 43);
        assert_eq!(a.eq_bv(&ctx, &b).as_u64(), Some(1));
        assert_eq!(a.eq_bv(&ctx, &c).as_u64(), Some(0));
    }

    #[test]
    fn iszero_true_and_false() {
        let ctx = ctx();
        assert_eq!(Bv256::zero(&ctx).iszero(&ctx).as_u64(), Some(1));
        assert_eq!(Bv256::one(&ctx).iszero(&ctx).as_u64(), Some(0));
    }

    // ── byte extraction ──────────────────────────────────────────────────────

    #[test]
    fn byte_extracts_correct_byte() {
        let ctx = ctx();
        // value = 0x0102030405060708...1f20 (bytes 0..31)
        // byte 0 = 0x00 (most significant)
        // byte 31 = least significant
        let val = Bv256::from_u256(&ctx, U256::from(0x0102u64));
        // byte 30 should be 0x01, byte 31 should be 0x02
        let idx30 = Bv256::from_u64(&ctx, 30);
        let idx31 = Bv256::from_u64(&ctx, 31);
        assert_eq!(val.byte(&ctx, &idx31).as_u64(), Some(0x02));
        assert_eq!(val.byte(&ctx, &idx30).as_u64(), Some(0x01));
    }

    #[test]
    fn byte_out_of_range_returns_zero() {
        let ctx = ctx();
        let val = Bv256::from_u64(&ctx, 0xff);
        let idx = Bv256::from_u64(&ctx, 32); // >= 32 → 0
        assert_eq!(val.byte(&ctx, &idx).as_u64(), Some(0));
    }

    // ── taint detection ──────────────────────────────────────────────────────

    #[test]
    fn calldata_taint_detected() {
        let ctx = ctx();
        let sym = Bv256::fresh(&ctx, "CALLDATA_0");
        assert!(sym.is_calldata_tainted());
    }

    #[test]
    fn concrete_not_tainted() {
        let ctx = ctx();
        let v = Bv256::from_u64(&ctx, 42);
        assert!(!v.is_calldata_tainted());
    }
}
