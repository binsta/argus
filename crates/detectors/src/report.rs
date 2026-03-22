//! Vulnerability report types.
//!
//! A [`VulnerabilityReport`] is produced by the taint analysis stage for
//! every CALL instruction classified as a potential asset-management
//! vulnerability.  It records enough information for Stage C (exploit
//! generation) to reconstruct the exact execution context and synthesise
//! a proof-of-concept transaction.
//!
//! Reports are serialised to JSON and written to the output file, matching
//! the structure of SKANF's `output_<mode>.json`.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// TaintFlags
// ---------------------------------------------------------------------------

/// Which CALL parameters were found to be adversary-controllable or risky.
///
/// A parameter is *tainted* when calldata can influence its value.
/// A parameter is *risky* when it is fixed at a known-dangerous constant
/// (e.g. the ERC-20 `transfer` selector).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintFlags {
    /// Target contract address is calldata-tainted or a known ERC-20 token.
    pub contract_tainted: bool,
    /// Function selector is calldata-tainted or a sensitive ABI selector.
    pub selector_tainted: bool,
    /// Recipient (destination) argument is calldata-tainted.
    pub destination_tainted: bool,
    /// Transfer amount argument is calldata-tainted.
    pub amount_tainted: bool,
}

impl TaintFlags {
    /// True iff all four parameters are either tainted or risky.
    pub fn all_tainted(&self) -> bool {
        self.contract_tainted
            && self.selector_tainted
            && self.destination_tainted
            && self.amount_tainted
    }

    /// True iff at least one parameter is tainted.
    pub fn any_tainted(&self) -> bool {
        self.contract_tainted
            || self.selector_tainted
            || self.destination_tainted
            || self.amount_tainted
    }
}

// ---------------------------------------------------------------------------
// VulnerabilityReport
// ---------------------------------------------------------------------------

/// A single vulnerability candidate produced by Stage B taint analysis.
///
/// Serialises to the JSON structure consumed by Stage C and by the
/// batch evaluation scripts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityReport {
    /// Program counter of the vulnerable CALL instruction (hex decoded).
    pub call_pc: usize,

    /// Block number at which the vulnerability was detected.
    pub block: u64,

    /// True iff this report meets the full vulnerability oracle condition
    /// (contract + selector + destination all tainted/risky).
    pub is_sensitive: bool,

    /// Per-parameter taint classification.
    pub taint_flags: TaintFlags,

    /// Concrete solution for the target contract operand.
    /// `"*"` means adversary-controlled; a hex address means a fixed
    /// but risky token contract.
    pub contract_solution: String,

    /// Concrete solution for the function selector.
    /// `"*"` means adversary-controlled; a selector hex string means
    /// a fixed risky selector (e.g. `"0xa9059cbb"`).
    pub selector_solution: String,

    /// Concrete solution for the destination (recipient) argument.
    /// `"*"` means adversary-controlled.
    pub destination_solution: String,

    /// Concrete solution for the amount argument.
    /// `"*"` means adversary-controlled; a hex value means fixed.
    pub amount_solution: String,

    /// The calldata used to reach the CALL during analysis
    /// (hex string, may contain symbolic placeholder bytes).
    pub calldata: String,

    /// The original concrete seed calldata (if concolic mode was used).
    pub original_calldata: String,

    /// Byte offset of the destination argument within CALL args
    /// (0 for `transfer`, 1 for `transferFrom`).
    pub destination_offset: usize,

    /// Byte offset of the amount argument within CALL args
    /// (1 for `transfer`, 2 for `transferFrom`).
    pub amount_offset: usize,
}

impl VulnerabilityReport {
    /// Return a human-readable one-line summary of this report.
    pub fn summary(&self) -> String {
        format!(
            "CALL@0x{:x} block={} sensitive={} contract={} selector={} dst={} amount={}",
            self.call_pc,
            self.block,
            self.is_sensitive,
            self.contract_solution,
            self.selector_solution,
            self.destination_solution,
            self.amount_solution,
        )
    }

    /// True iff the destination is adversary-controlled (`"*"`).
    pub fn destination_controllable(&self) -> bool {
        self.destination_solution == "*"
    }

    /// True iff the target contract is adversary-controlled (`"*"`).
    pub fn contract_controllable(&self) -> bool {
        self.contract_solution == "*"
    }

    /// True iff the amount is adversary-controlled (`"*"`).
    pub fn amount_controllable(&self) -> bool {
        self.amount_solution == "*"
    }
}

// ---------------------------------------------------------------------------
// ExploitReport
// ---------------------------------------------------------------------------

/// A validated exploit produced by Stage C.
///
/// Contains everything needed to reproduce the attack on a local fork.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitReport {
    /// The vulnerability this exploit was generated for.
    pub vulnerability: VulnerabilityReport,

    /// Contract address being exploited.
    pub target_address: String,

    /// `from` address for the exploit transaction.
    pub caller: String,

    /// `tx.origin` for the exploit transaction
    /// (may differ from `caller` for phishing-based exploits).
    pub origin: String,

    /// Final synthesised calldata (hex string, fully concrete).
    pub calldata: String,

    /// ETH value to send with the transaction.
    pub value: String,

    /// Block number at which the exploit was validated.
    pub block: u64,

    /// ERC-20 token address drained by the exploit.
    pub token_address: String,

    /// Estimated loss in token units (as a hex string).
    pub amount_drained: String,

    /// True iff the exploit was validated on a local fork.
    pub validated: bool,
}

impl ExploitReport {
    /// Return a human-readable summary of this exploit.
    pub fn summary(&self) -> String {
        format!(
            "Exploit target={} token={} amount={} validated={}",
            self.target_address, self.token_address, self.amount_drained, self.validated,
        )
    }
}

// ---------------------------------------------------------------------------
// Output bundle
// ---------------------------------------------------------------------------

/// The complete analysis output for one contract — mirrors SKANF's
/// `output_<mode>.json` structure.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalysisOutput {
    /// Vulnerability candidates that passed preliminary validation.
    pub verified: Vec<VulnerabilityReport>,
    /// Vulnerability candidates that failed preliminary validation.
    pub unverified: Vec<VulnerabilityReport>,
    /// Validated exploits generated from verified vulnerabilities.
    pub exploits: Vec<ExploitReport>,
    /// Wall-clock seconds taken for the analysis.
    pub process_time: f64,
}

impl AnalysisOutput {
    /// True iff at least one verified vulnerability was found.
    pub fn has_vulnerabilities(&self) -> bool {
        !self.verified.is_empty()
    }

    /// True iff at least one exploit was validated.
    pub fn has_exploits(&self) -> bool {
        !self.exploits.is_empty()
    }

    /// Total number of vulnerability candidates (verified + unverified).
    pub fn total_candidates(&self) -> usize {
        self.verified.len() + self.unverified.len()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_report(sensitive: bool, dst: &str, contract: &str) -> VulnerabilityReport {
        VulnerabilityReport {
            call_pc: 0x100,
            block: 20_000_000,
            is_sensitive: sensitive,
            taint_flags: TaintFlags::default(),
            contract_solution: contract.into(),
            selector_solution: "0xa9059cbb".into(),
            destination_solution: dst.into(),
            amount_solution: "*".into(),
            calldata: "0xdeadbeef".into(),
            original_calldata: "0xdeadbeef".into(),
            destination_offset: 0,
            amount_offset: 1,
        }
    }

    // ── TaintFlags ───────────────────────────────────────────────────────────

    #[test]
    fn taint_flags_default_all_false() {
        let f = TaintFlags::default();
        assert!(!f.all_tainted());
        assert!(!f.any_tainted());
    }

    #[test]
    fn taint_flags_any_tainted() {
        let f = TaintFlags {
            destination_tainted: true,
            ..Default::default()
        };
        assert!(f.any_tainted());
        assert!(!f.all_tainted());
    }

    #[test]
    fn taint_flags_all_tainted() {
        let f = TaintFlags {
            contract_tainted: true,
            selector_tainted: true,
            destination_tainted: true,
            amount_tainted: true,
        };
        assert!(f.all_tainted());
        assert!(f.any_tainted());
    }

    // ── VulnerabilityReport ──────────────────────────────────────────────────

    #[test]
    fn destination_controllable_when_star() {
        let r = make_report(true, "*", "0xWETH");
        assert!(r.destination_controllable());
    }

    #[test]
    fn destination_not_controllable_when_fixed() {
        let r = make_report(true, "0xdeadbeef", "0xWETH");
        assert!(!r.destination_controllable());
    }

    #[test]
    fn contract_controllable_when_star() {
        let r = make_report(true, "*", "*");
        assert!(r.contract_controllable());
    }

    #[test]
    fn amount_controllable_when_star() {
        let r = make_report(true, "*", "*");
        assert!(r.amount_controllable());
    }

    #[test]
    fn summary_contains_call_pc() {
        let r = make_report(true, "*", "*");
        assert!(r.summary().contains("0x100"));
    }

    // ── AnalysisOutput ───────────────────────────────────────────────────────

    #[test]
    fn empty_output_has_no_vulnerabilities() {
        let out = AnalysisOutput::default();
        assert!(!out.has_vulnerabilities());
        assert!(!out.has_exploits());
        assert_eq!(out.total_candidates(), 0);
    }

    #[test]
    fn output_with_verified_has_vulnerabilities() {
        let mut out = AnalysisOutput::default();
        out.verified.push(make_report(true, "*", "*"));
        assert!(out.has_vulnerabilities());
        assert_eq!(out.total_candidates(), 1);
    }

    #[test]
    fn total_candidates_sums_both_lists() {
        let mut out = AnalysisOutput::default();
        out.verified.push(make_report(true, "*", "*"));
        out.unverified.push(make_report(false, "0xabc", "0xdef"));
        assert_eq!(out.total_candidates(), 2);
    }

    // ── Serialisation ────────────────────────────────────────────────────────

    #[test]
    fn report_serialises_and_deserialises() {
        let r = make_report(true, "*", "0xa9059cbb");
        let json = serde_json::to_string(&r).unwrap();
        let back: VulnerabilityReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back.call_pc, r.call_pc);
        assert_eq!(back.destination_solution, "*");
    }

    #[test]
    fn output_serialises_to_json() {
        let out = AnalysisOutput::default();
        let json = serde_json::to_string(&out).unwrap();
        assert!(json.contains("\"verified\""));
        assert!(json.contains("\"unverified\""));
        assert!(json.contains("\"exploits\""));
    }
}
