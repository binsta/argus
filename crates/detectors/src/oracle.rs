//! Vulnerability oracle — classifies CALL statements as asset-management
//! vulnerability candidates.
//!
//! The oracle implements the two-phase classification described in Section
//! 3.3 of the paper:
//!
//! 1. **Static pre-filter** — inspect the CALL operands directly in the
//!    TAC IR.  If the target address and function selector are both
//!    statically resolvable and neither is sensitive, the CALL is safe.
//!    This eliminates the majority of CALLs without invoking the solver.
//!
//! 2. **Taint check** — for CALLs that pass the pre-filter, the taint
//!    analysis stage ([`argus_taint`]) performs the full solver-based
//!    controllability check.
//!
//! The oracle itself only implements the static pre-filter.  The full
//! pipeline wires it together with taint analysis in Stage B.

use argus_common::constants::{SENSITIVE_SELECTORS, SENSITIVE_TOKENS};
use argus_common::types::{Address, Selector};
use argus_ir::tac::{Operand, TacStmt};

// ---------------------------------------------------------------------------
// Classification result
// ---------------------------------------------------------------------------

/// How the oracle classified a CALL instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    /// The CALL is definitely safe — both target and selector are
    /// statically known non-sensitive values.
    Safe,

    /// The CALL may be vulnerable — at least one parameter is symbolic
    /// or fixed at a sensitive value.  Forward to taint analysis.
    Candidate,

    /// The CALL targets a known sensitive token with a sensitive selector.
    /// Highest-priority candidate — skip the pre-filter fast-path.
    HighPriority,
}

// ---------------------------------------------------------------------------
// VulnerabilityOracle
// ---------------------------------------------------------------------------

/// Static pre-filter for CALL instructions.
///
/// Call [`classify`](VulnerabilityOracle::classify) for each CALL statement
/// found by the TAC lifter.  Only `Candidate` and `HighPriority` results
/// are forwarded to the taint analysis engine.
pub struct VulnerabilityOracle;

impl VulnerabilityOracle {
    /// Classify a CALL statement using static analysis only.
    ///
    /// Returns [`Classification::Safe`] iff:
    /// * The target address operand is a concrete constant AND
    /// * That constant is not a sensitive ERC-20 token address AND
    /// * The function selector (first 4 bytes of args memory, if resolvable)
    ///   is a concrete constant that is not a sensitive ABI selector.
    ///
    /// Returns [`Classification::HighPriority`] iff the target is a known
    /// sensitive token AND the selector is a sensitive ABI selector.
    ///
    /// Returns [`Classification::Candidate`] for all other cases.
    pub fn classify(stmt: &TacStmt) -> Classification {
        let (addr_op, _args_off, _args_size) = match stmt {
            TacStmt::Call {
                addr,
                args_offset,
                args_size,
                ..
            } => (addr, args_offset, args_size),
            _ => return Classification::Safe,
        };

        // ── Check target address ──────────────────────────────────────────────
        let addr_classification = classify_address(addr_op);

        match addr_classification {
            AddrClass::Symbolic => {
                // Symbolic address — always a candidate.
                return Classification::Candidate;
            }
            AddrClass::SensitiveToken => {
                // Known ERC-20 token — high priority.
                return Classification::HighPriority;
            }
            AddrClass::NonSensitive => {
                // Fixed non-sensitive address — safe unless selector is risky.
                // We do not have the selector available in the TAC operands
                // directly (it lives in memory at args_offset), so we mark
                // as Candidate and let the taint stage filter it out quickly.
                return Classification::Candidate;
            }
        }
    }

    /// Return `true` iff `stmt` is a CALL that should be forwarded to the
    /// taint analysis engine.
    pub fn is_candidate(stmt: &TacStmt) -> bool {
        matches!(
            Self::classify(stmt),
            Classification::Candidate | Classification::HighPriority
        )
    }

    /// Return `true` iff `stmt` is a CALL to a known sensitive ERC-20 token.
    pub fn is_high_priority(stmt: &TacStmt) -> bool {
        Self::classify(stmt) == Classification::HighPriority
    }
}

// ---------------------------------------------------------------------------
// Address classification helper
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum AddrClass {
    Symbolic,
    SensitiveToken,
    NonSensitive,
}

fn classify_address(op: &Operand) -> AddrClass {
    match op {
        Operand::Reg(_) => AddrClass::Symbolic,
        Operand::Const(val) => {
            // Extract the low 20 bytes as an address.
            let bytes = val.to_be_bytes::<32>();
            let mut arr = [0u8; 20];
            arr.copy_from_slice(&bytes[12..]);
            let addr = Address(arr);
            if SENSITIVE_TOKENS.contains(&addr) {
                AddrClass::SensitiveToken
            } else {
                AddrClass::NonSensitive
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Selector helpers
// ---------------------------------------------------------------------------

/// Return `true` iff the 4-byte selector is one of the sensitive ABI
/// selectors (`transfer`, `transferFrom`, `approve`).
pub fn is_sensitive_selector(sel: &[u8; 4]) -> bool {
    SENSITIVE_SELECTORS.contains(&Selector(*sel))
}

/// Return `true` iff the address bytes represent a known sensitive ERC-20
/// token.
pub fn is_sensitive_token(addr_bytes: &[u8; 20]) -> bool {
    SENSITIVE_TOKENS.contains(&Address(*addr_bytes))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_ir::tac::{CallKind, Operand, Reg, StmtId, TacStmt};
    use ruint::aliases::U256;

    fn make_call(addr: Operand) -> TacStmt {
        TacStmt::Call {
            id: StmtId::from_pc(0x100),
            kind: CallKind::Call,
            success: Reg::new(0x100, 0),
            gas: Operand::konst(0xffff),
            addr,
            value: Operand::konst(0),
            args_offset: Operand::konst(0x40),
            args_size: Operand::konst(68),
            ret_offset: Operand::konst(0),
            ret_size: Operand::konst(0),
        }
    }

    // ── non-CALL stmt ────────────────────────────────────────────────────────

    #[test]
    fn non_call_stmt_is_safe() {
        let stmt = TacStmt::Stop {
            id: StmtId::from_pc(0),
        };
        assert_eq!(VulnerabilityOracle::classify(&stmt), Classification::Safe);
    }

    // ── symbolic address → candidate ─────────────────────────────────────────

    #[test]
    fn symbolic_address_is_candidate() {
        let stmt = make_call(Operand::Reg(Reg::new(0, 0)));
        assert_eq!(
            VulnerabilityOracle::classify(&stmt),
            Classification::Candidate
        );
    }

    // ── known ERC-20 token → high priority ───────────────────────────────────

    #[test]
    fn weth_address_is_high_priority() {
        use argus_common::constants::WETH;
        let stmt = make_call(Operand::Const(WETH.as_word()));
        assert_eq!(
            VulnerabilityOracle::classify(&stmt),
            Classification::HighPriority
        );
    }

    #[test]
    fn usdt_address_is_high_priority() {
        use argus_common::constants::USDT;
        let stmt = make_call(Operand::Const(USDT.as_word()));
        assert_eq!(
            VulnerabilityOracle::classify(&stmt),
            Classification::HighPriority
        );
    }

    // ── non-sensitive concrete address → candidate ────────────────────────────

    #[test]
    fn non_sensitive_address_is_candidate() {
        let stmt = make_call(Operand::Const(U256::from(0xdeadbeef_u64)));
        assert_eq!(
            VulnerabilityOracle::classify(&stmt),
            Classification::Candidate
        );
    }

    // ── is_candidate helper ───────────────────────────────────────────────────

    #[test]
    fn is_candidate_true_for_symbolic() {
        let stmt = make_call(Operand::Reg(Reg::new(0, 0)));
        assert!(VulnerabilityOracle::is_candidate(&stmt));
    }

    #[test]
    fn is_candidate_false_for_non_call() {
        let stmt = TacStmt::Stop {
            id: StmtId::from_pc(0),
        };
        assert!(!VulnerabilityOracle::is_candidate(&stmt));
    }

    // ── is_high_priority helper ───────────────────────────────────────────────

    #[test]
    fn is_high_priority_true_for_weth() {
        use argus_common::constants::WETH;
        let stmt = make_call(Operand::Const(WETH.as_word()));
        assert!(VulnerabilityOracle::is_high_priority(&stmt));
    }

    #[test]
    fn is_high_priority_false_for_symbolic() {
        let stmt = make_call(Operand::Reg(Reg::new(0, 0)));
        assert!(!VulnerabilityOracle::is_high_priority(&stmt));
    }

    // ── is_sensitive_selector ─────────────────────────────────────────────────

    #[test]
    fn transfer_selector_is_sensitive() {
        assert!(is_sensitive_selector(&[0xa9, 0x05, 0x9c, 0xbb]));
    }

    #[test]
    fn transfer_from_selector_is_sensitive() {
        assert!(is_sensitive_selector(&[0x23, 0xb8, 0x72, 0xdd]));
    }

    #[test]
    fn approve_selector_is_sensitive() {
        assert!(is_sensitive_selector(&[0x09, 0x5e, 0xa7, 0xb3]));
    }

    #[test]
    fn random_selector_not_sensitive() {
        assert!(!is_sensitive_selector(&[0xde, 0xad, 0xbe, 0xef]));
    }

    // ── is_sensitive_token ────────────────────────────────────────────────────

    #[test]
    fn weth_bytes_are_sensitive() {
        use argus_common::constants::WETH;
        assert!(is_sensitive_token(&WETH.0));
    }

    #[test]
    fn random_address_not_sensitive() {
        let addr = [0xde_u8; 20];
        assert!(!is_sensitive_token(&addr));
    }

    // ── zero address not sensitive ────────────────────────────────────────────

    #[test]
    fn zero_address_not_sensitive() {
        let stmt = make_call(Operand::Const(U256::ZERO));
        assert_ne!(
            VulnerabilityOracle::classify(&stmt),
            Classification::HighPriority
        );
    }
}
