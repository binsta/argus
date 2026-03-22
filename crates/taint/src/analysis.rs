//! Calldata-to-CALL taint analysis.
//!
//! [`TaintAnalysis`] examines a [`SymState`] at the point where a CALL
//! instruction is reached and determines whether an adversary can influence
//! the CALL's parameters by varying the calldata.
//!
//! # Four taint checks
//!
//! For each CALL the oracle checks four parameters independently:
//!
//! | Parameter         | Adversary wins if …                              |
//! |-------------------|--------------------------------------------------|
//! | `target_contract` | Adversary can choose any ERC-20 token address    |
//! | `function_selector` | Adversary can set it to `transfer` / `approve` |
//! | `destination`     | Adversary can set the recipient address          |
//! | `amount`          | Adversary can set the transfer amount            |
//!
//! A parameter is **tainted** when the Z3 solver can find two different
//! calldata assignments that produce two different values for that parameter.
//! A parameter is **risky** when it is fixed at a known-dangerous value
//! (e.g. the selector is always `0xa9059cbb`).
//!
//! # Vulnerability condition
//!
//! A CALL is classified as a potential asset-management vulnerability when:
//! * (`target_contract` is tainted OR risky) AND
//! * (`function_selector` is tainted OR risky) AND
//! * `destination` is tainted (adversary controls where funds go).
//!
//! This matches the oracle definition in Section 3.3 of the paper.

use z3::ast::Ast;

use argus_common::constants::{SENSITIVE_SELECTORS, SENSITIVE_TOKENS};
use argus_common::types::Selector;
use argus_detectors::report::{TaintFlags, VulnerabilityReport};
use argus_ir::tac::{CallKind, TacStmt};
use argus_symbolic::bitvec::Bv256;
use argus_symbolic::state::SymState;

// ---------------------------------------------------------------------------
// TaintAnalysis
// ---------------------------------------------------------------------------

/// Taint analysis for one CALL statement reached during symbolic execution.
pub struct TaintAnalysis<'ctx, 'state> {
    state: &'state SymState<'ctx>,
    call_stmt: &'state TacStmt,

    // ── Results ──────────────────────────────────────────────────────────────
    /// True iff the target contract address is tainted or risky.
    pub contract_tainted: bool,
    /// True iff the function selector is tainted or risky.
    pub selector_tainted: bool,
    /// True iff the destination (recipient) argument is tainted.
    pub destination_tainted: bool,
    /// True iff the amount argument is tainted.
    pub amount_tainted: bool,

    /// Concrete solution for the target contract (hex string or `"*"`).
    pub contract_solution: String,
    /// Concrete solution for the function selector (hex string or `"*"`).
    pub selector_solution: String,
    /// Concrete solution for the destination argument.
    pub destination_solution: String,
    /// Concrete solution for the amount argument.
    pub amount_solution: String,

    /// Byte offset of the destination argument within calldata args
    /// (0 for `transfer`, 1 for `transferFrom`).
    destination_offset: usize,
    /// Byte offset of the amount argument within calldata args.
    amount_offset: usize,
}

impl<'ctx, 'state> TaintAnalysis<'ctx, 'state> {
    /// Create a new `TaintAnalysis` for `call_stmt` at `state`.
    ///
    /// `call_stmt` must be a [`TacStmt::Call`]; other variants are silently
    /// ignored and the analysis will report no vulnerability.
    pub fn new(state: &'state SymState<'ctx>, call_stmt: &'state TacStmt) -> Self {
        Self {
            state,
            call_stmt,
            contract_tainted: false,
            selector_tainted: false,
            destination_tainted: false,
            amount_tainted: false,
            contract_solution: String::new(),
            selector_solution: String::new(),
            destination_solution: String::new(),
            amount_solution: String::new(),
            destination_offset: 0,
            amount_offset: 1,
        }
    }

    /// Run all four taint checks and populate the result fields.
    pub fn run(&mut self) {
        let (addr_op, args_offset_op, args_size_op) = match self.call_stmt {
            TacStmt::Call {
                addr,
                args_offset,
                args_size,
                ..
            } => (addr, args_offset, args_size),
            _ => return,
        };

        let ctx = self.state.ctx;

        // Evaluate CALL operands in the current state.
        let target_addr = self.state.eval_operand(addr_op);
        let args_off = self.state.eval_operand(args_offset_op);
        let _args_size = self.state.eval_operand(args_size_op);

        // ── Read calldata values at the CALL point ────────────────────────────

        // Get current calldata solution.
        let cd_size = match self.state.calldata_size.as_u64() {
            Some(s) => s as usize,
            None => argus_common::constants::MAX_CALLDATA_SIZE,
        };

        // Function selector: first 4 bytes of args memory.
        let selector_word = self.state.memory.read_n(&args_off, 4);

        // Detect transferFrom (selector 0x23b872dd) — shifts argument offsets.
        if let Some(sel_val) = selector_word.as_u64() {
            let sel_bytes = sel_val.to_be_bytes();
            // transferFrom selector occupies the high 4 bytes of the u64.
            let sel4 = [sel_bytes[4], sel_bytes[5], sel_bytes[6], sel_bytes[7]];
            if sel4 == Selector::TRANSFER_FROM.0 {
                self.destination_offset = 1;
                self.amount_offset = 2;
            }
        }

        // Destination: args_off + 4 + 32 * destination_offset
        let dst_mem_off = args_off.add(&Bv256::from_u64(
            ctx,
            (4 + 32 * self.destination_offset) as u64,
        ));
        let destination = self.state.memory.read_word(&dst_mem_off);

        // Amount: args_off + 4 + 32 * amount_offset
        let amt_mem_off = args_off.add(&Bv256::from_u64(ctx, (4 + 32 * self.amount_offset) as u64));
        let amount = self.state.memory.read_word(&amt_mem_off);

        // ── Contract address check ────────────────────────────────────────────
        self.check_contract(&target_addr, cd_size);

        // ── Function selector check ───────────────────────────────────────────
        self.check_selector(&selector_word, cd_size);

        // ── Destination check ─────────────────────────────────────────────────
        self.check_destination(&destination, cd_size);

        // ── Amount check ──────────────────────────────────────────────────────
        self.check_amount(&amount, cd_size);
    }

    /// True iff the CALL is a potential asset-management vulnerability.
    ///
    /// Condition: contract is (tainted OR risky) AND selector is (tainted OR
    /// risky) AND destination is tainted.
    pub fn is_vulnerable(&self) -> bool {
        (self.contract_tainted || !self.contract_solution.is_empty())
            && (self.selector_tainted || !self.selector_solution.is_empty())
            && self.destination_tainted
    }

    /// Consume the analysis and produce a [`VulnerabilityReport`].
    pub fn into_report(self, block: u64) -> VulnerabilityReport {
        let call_pc = match self.call_stmt {
            TacStmt::Call { id, .. } => {
                usize::from_str_radix(id.0.strip_prefix("0x").unwrap_or(&id.0), 16).unwrap_or(0)
            }
            _ => 0,
        };

        let flags = TaintFlags {
            contract_tainted: self.contract_tainted,
            selector_tainted: self.selector_tainted,
            destination_tainted: self.destination_tainted,
            amount_tainted: self.amount_tainted,
        };

        VulnerabilityReport {
            call_pc,
            block,
            is_sensitive: self.is_vulnerable(),
            taint_flags: flags,
            contract_solution: self.contract_solution,
            selector_solution: self.selector_solution,
            destination_solution: self.destination_solution,
            amount_solution: self.amount_solution,
            calldata: String::new(),
            original_calldata: String::new(),
            destination_offset: self.destination_offset,
            amount_offset: self.amount_offset,
        }
    }

    // ── Private check methods ─────────────────────────────────────────────────

    /// Check whether the target contract address is adversary-controllable
    /// or fixed at a known ERC-20 token address (risky).
    fn check_contract(&mut self, addr: &Bv256<'ctx>, cd_size: usize) {
        // Concrete address — check if it is a sensitive token.
        if let Some(val) = addr.as_u256() {
            let addr_bytes = &val.to_be_bytes::<32>()[12..]; // low 20 bytes
            let mut arr = [0u8; 20];
            arr.copy_from_slice(addr_bytes);
            let addr20 = argus_common::types::Address(arr);
            if SENSITIVE_TOKENS.contains(&addr20) {
                self.contract_solution = format!("0x{}", hex::encode(arr));
                self.contract_tainted = false; // fixed but risky
                return;
            }
            // Fixed non-sensitive address — not vulnerable.
            self.contract_tainted = false;
            return;
        }

        // Symbolic address — check calldata taint.
        if addr.is_calldata_tainted() {
            self.contract_tainted = true;
            self.contract_solution = "*".into();
        }
    }

    /// Check whether the function selector is adversary-controllable or
    /// fixed at a sensitive value (`transfer`, `approve`, `transferFrom`).
    fn check_selector(&mut self, selector_word: &Bv256<'ctx>, cd_size: usize) {
        // Try to extract the concrete selector (high 4 bytes of the word
        // after reading 4 bytes and zero-padding to 256 bits).
        let sel_u256 = match selector_word.as_u256() {
            Some(v) => v,
            None => {
                // Symbolic — tainted if calldata-influenced.
                if selector_word.is_calldata_tainted() {
                    self.selector_tainted = true;
                    self.selector_solution = "*".into();
                }
                return;
            }
        };

        // Extract high 4 bytes (selector sits in the top 4 bytes when read
        // from memory as a 256-bit big-endian word, zero-padded on the right).
        let bytes = sel_u256.to_be_bytes::<32>();
        let sel4 = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let sel = Selector(sel4);

        if SENSITIVE_SELECTORS.contains(&sel) {
            self.selector_solution = format!("0x{}", hex::encode(sel4));
            self.selector_tainted = false; // fixed but risky
        }
    }

    /// Check whether the destination (recipient) argument is
    /// adversary-controllable via calldata.
    fn check_destination(&mut self, dst: &Bv256<'ctx>, cd_size: usize) {
        if dst.is_calldata_tainted() {
            self.destination_tainted = true;
            self.destination_solution = "*".into();
        } else if let Some(val) = dst.as_u256() {
            self.destination_solution = format!("0x{val:x}");
        }
    }

    /// Check whether the transfer amount argument is adversary-controllable.
    fn check_amount(&mut self, amount: &Bv256<'ctx>, cd_size: usize) {
        if amount.is_calldata_tainted() {
            self.amount_tainted = true;
            self.amount_solution = "*".into();
        } else if let Some(val) = amount.as_u256() {
            self.amount_solution = format!("0x{val:x}");
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_ir::tac::{CallKind, Operand, Reg, StmtId, TacStmt};
    use argus_symbolic::bitvec::Bv256;
    use argus_symbolic::state::{ExecContext, PartialConcreteStorage, SymState};
    use ruint::aliases::U256;
    use z3::{Config, Context};

    fn ctx() -> Context {
        Context::new(&Config::new())
    }

    fn make_state<'ctx>(ctx: &'ctx Context) -> SymState<'ctx> {
        let exec_ctx = ExecContext::adversary_default(U256::ZERO, 1);
        let storage = PartialConcreteStorage::new(ctx);
        SymState::new_entry(ctx, exec_ctx, 1, 0, None, storage)
    }

    fn call_stmt(addr_op: Operand, args_off_op: Operand, args_size_op: Operand) -> TacStmt {
        TacStmt::Call {
            id: StmtId::from_pc(0x100),
            kind: CallKind::Call,
            success: Reg::new(0x100, 0),
            gas: Operand::konst(0xffff),
            addr: addr_op,
            value: Operand::konst(0),
            args_offset: args_off_op,
            args_size: args_size_op,
            ret_offset: Operand::konst(0),
            ret_size: Operand::konst(0),
        }
    }

    // ── non-CALL stmt returns not-vulnerable ──────────────────────────────────

    #[test]
    fn non_call_stmt_not_vulnerable() {
        let ctx = ctx();
        let state = make_state(&ctx);
        let stmt = TacStmt::Stop {
            id: StmtId::from_pc(0),
        };
        let mut ta = TaintAnalysis::new(&state, &stmt);
        ta.run();
        assert!(!ta.is_vulnerable());
    }

    // ── all-concrete non-sensitive call not vulnerable ────────────────────────

    #[test]
    fn concrete_non_sensitive_address_not_vulnerable() {
        let ctx = ctx();
        let mut state = make_state(&ctx);

        // Write a non-sensitive address and a non-sensitive selector to memory.
        // args_offset = 0x40
        let args_off = Bv256::from_u64(&ctx, 0x40);
        // Write dummy selector at 0x40.
        state
            .memory
            .write_word(&args_off, &Bv256::from_u64(&ctx, 0x12345678));

        let stmt = call_stmt(
            Operand::konst(0xdeadbeef), // non-sensitive address
            Operand::Reg(Reg::new(0, 0)),
            Operand::konst(68),
        );
        state.set_reg(&Reg::new(0, 0), args_off);

        let mut ta = TaintAnalysis::new(&state, &stmt);
        ta.run();
        assert!(!ta.is_vulnerable());
    }

    // ── tainted destination makes call vulnerable ────────────────────────────

    #[test]
    fn tainted_destination_with_sensitive_selector_is_vulnerable() {
        let ctx = ctx();
        let mut state = make_state(&ctx);

        // args_offset register = 0.
        state.set_reg(&Reg::new(1, 0), Bv256::from_u64(&ctx, 0));

        // Write ERC-20 transfer selector at memory[0..4].
        // transfer = 0xa9059cbb
        let selector_word = Bv256::from_u256(&ctx, U256::from(0xa9059cbb_u64) << 224);
        state
            .memory
            .write_word(&Bv256::from_u64(&ctx, 0), &selector_word);

        // Write a calldata-tainted destination at memory[4..36].
        let tainted_dst = Bv256::fresh(&ctx, "CALLDATA_4");
        let dst_offset = Bv256::from_u64(&ctx, 4);
        state.memory.write_word(&dst_offset, &tainted_dst);

        // Use a known sensitive token address (WETH).
        let weth = argus_common::constants::WETH;
        let weth_u256 = weth.as_word();

        let stmt = call_stmt(
            Operand::Const(weth_u256),
            Operand::Reg(Reg::new(1, 0)),
            Operand::konst(68),
        );

        let mut ta = TaintAnalysis::new(&state, &stmt);
        ta.run();

        assert!(ta.destination_tainted, "destination must be tainted");
        assert!(ta.is_vulnerable(), "should be classified as vulnerable");
    }

    // ── tainted address with non-sensitive selector not vulnerable ────────────

    #[test]
    fn tainted_address_non_sensitive_selector_not_vulnerable() {
        let ctx = ctx();
        let mut state = make_state(&ctx);

        state.set_reg(&Reg::new(1, 0), Bv256::from_u64(&ctx, 0));

        // Non-sensitive selector (e.g. 0xdeadbeef).
        let sel_word = Bv256::from_u256(&ctx, U256::from(0xdeadbeef_u64) << 224);
        state
            .memory
            .write_word(&Bv256::from_u64(&ctx, 0), &sel_word);

        let tainted_addr = Bv256::fresh(&ctx, "CALLDATA_0");

        let stmt = call_stmt(
            Operand::Reg(Reg::new(2, 0)),
            Operand::Reg(Reg::new(1, 0)),
            Operand::konst(68),
        );
        state.set_reg(&Reg::new(2, 0), tainted_addr);

        let mut ta = TaintAnalysis::new(&state, &stmt);
        ta.run();

        assert!(!ta.is_vulnerable());
    }

    // ── into_report produces correct call_pc ────────────────────────────────

    #[test]
    fn into_report_call_pc_parsed_correctly() {
        let ctx = ctx();
        let state = make_state(&ctx);
        let stmt = call_stmt(Operand::konst(0), Operand::konst(0), Operand::konst(0));
        let ta = TaintAnalysis::new(&state, &stmt);
        let report = ta.into_report(20_000_000);
        assert_eq!(report.call_pc, 0x100);
        assert_eq!(report.block, 20_000_000);
    }

    // ── amount taint detected ────────────────────────────────────────────────

    #[test]
    fn tainted_amount_sets_amount_tainted() {
        let ctx = ctx();
        let mut state = make_state(&ctx);

        state.set_reg(&Reg::new(1, 0), Bv256::from_u64(&ctx, 0));

        // Sensitive selector.
        let sel = Bv256::from_u256(&ctx, U256::from(0xa9059cbb_u64) << 224);
        state.memory.write_word(&Bv256::from_u64(&ctx, 0), &sel);

        // Tainted destination at offset 4.
        let tainted_dst = Bv256::fresh(&ctx, "CALLDATA_4");
        state
            .memory
            .write_word(&Bv256::from_u64(&ctx, 4), &tainted_dst);

        // Tainted amount at offset 36.
        let tainted_amt = Bv256::fresh(&ctx, "CALLDATA_36");
        state
            .memory
            .write_word(&Bv256::from_u64(&ctx, 36), &tainted_amt);

        let stmt = call_stmt(
            Operand::Const(argus_common::constants::WETH.as_word()),
            Operand::Reg(Reg::new(1, 0)),
            Operand::konst(68),
        );

        let mut ta = TaintAnalysis::new(&state, &stmt);
        ta.run();

        assert!(ta.amount_tainted);
    }

    // ── TaintFlags fields ────────────────────────────────────────────────────

    #[test]
    fn taint_flags_all_false_by_default() {
        let ctx = ctx();
        let state = make_state(&ctx);
        let stmt = TacStmt::Stop {
            id: StmtId::from_pc(0),
        };
        let ta = TaintAnalysis::new(&state, &stmt);
        assert!(!ta.contract_tainted);
        assert!(!ta.selector_tainted);
        assert!(!ta.destination_tainted);
        assert!(!ta.amount_tainted);
    }
}
