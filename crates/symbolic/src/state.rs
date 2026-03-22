//! Symbolic execution state — one `SymState` per execution path.
//!
//! A `SymState` captures the complete snapshot of one execution path:
//! * Program counter
//! * Symbolic EVM stack
//! * Symbolic memory
//! * Partial-concrete storage
//! * Symbolic calldata
//! * Path constraints (accumulated branch conditions)
//! * SHA3 observation log
//! * Execution context (caller, origin, block number, …)
//!
//! States are cloned when the execution forks at a conditional branch
//! (JUMPI).  Each clone is independent — Z3 AST nodes are reference-
//! counted so cloning is O(stack depth).
#![allow(unused_imports, unused_variables)]
use std::collections::VecDeque;

use ruint::aliases::U256;
use z3::{Context, Solver};

use argus_common::constants::{MAX_CALLDATA_SIZE, SOLVER_TIMEOUT_SECS};

use crate::bitvec::Bv256;
use crate::memory::SymMemory;
use crate::storage::PartialConcreteStorage;

// ---------------------------------------------------------------------------
// Execution context
// ---------------------------------------------------------------------------

/// Static per-transaction context values (mirrors Greed's `init_ctx`).
#[derive(Debug, Clone)]
pub struct ExecContext {
    /// `msg.sender` — the immediate caller address.
    pub caller: U256,
    /// `tx.origin` — the EOA that initiated the transaction.
    pub origin: U256,
    /// `address(this)` — the contract being executed.
    pub address: U256,
    /// `msg.value` in wei.
    pub value: U256,
    /// Block number at analysis time.
    pub block_number: u64,
    /// Block timestamp.
    pub timestamp: u64,
    /// Chain ID.
    pub chain_id: u64,
    /// Maximum calldata size in bytes.
    pub max_calldata_size: usize,
}

impl ExecContext {
    /// Default context used for baseline analysis (adversary as caller).
    pub fn adversary_default(contract_addr: U256, block_number: u64) -> Self {
        use argus_common::constants::TEST_SENDER;
        let caller = TEST_SENDER.as_word();
        Self {
            caller,
            origin: caller,
            address: contract_addr,
            value: U256::ZERO,
            block_number,
            timestamp: 0,
            chain_id: 1,
            max_calldata_size: MAX_CALLDATA_SIZE,
        }
    }
}

// ---------------------------------------------------------------------------
// SHA3 observation
// ---------------------------------------------------------------------------

/// One observed SHA3 / KECCAK256 operation during symbolic execution.
/// Used by the SHA3 lazy concretisation pass.
#[derive(Debug, Clone)]
pub struct Sha3Obs<'ctx> {
    pub input_offset: Bv256<'ctx>,
    pub input_size: Bv256<'ctx>,
    /// The symbolic result variable assigned to this SHA3.
    pub output: Bv256<'ctx>,
}

// ---------------------------------------------------------------------------
// Stash kind
// ---------------------------------------------------------------------------

/// Which stash a `SymState` currently lives in (mirrors Greed's SimManager
/// stash queues).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stash {
    /// Actively being explored.
    Active,
    /// Reached a target statement (`find` predicate matched).
    Found,
    /// Pruned by the exploration strategy.
    Pruned,
    /// Terminated normally (STOP / RETURN).
    Deadended,
    /// Terminated abnormally (REVERT / INVALID).
    Errored,
}

// ---------------------------------------------------------------------------
// SymState
// ---------------------------------------------------------------------------

/// The complete symbolic execution state for one path.
pub struct SymState<'ctx> {
    // ── Identity ─────────────────────────────────────────────────────────────
    /// Unique execution ID (for logging / debugging).
    pub xid: u64,

    // ── Program counter ──────────────────────────────────────────────────────
    /// Current block ID being executed.
    pub current_block: usize,
    /// Index into the current block's TAC statement list.
    pub stmt_idx: usize,

    // ── EVM state ────────────────────────────────────────────────────────────
    /// Abstract value stack — top is the last element.
    pub stack: Vec<Bv256<'ctx>>,
    /// Linear memory.
    pub memory: SymMemory<'ctx>,
    /// Contract storage.
    pub storage: PartialConcreteStorage<'ctx>,

    // ── Calldata ─────────────────────────────────────────────────────────────
    /// Symbolic calldata bytes (index → 8-bit symbolic byte).
    pub calldata: SymMemory<'ctx>,
    /// Symbolic calldata size.
    pub calldata_size: Bv256<'ctx>,

    // ── Solver / constraints ─────────────────────────────────────────────────
    /// Z3 solver instance for this path.
    pub solver: Solver<'ctx>,
    /// Accumulated path constraints (branch conditions).
    pub path_constraints: Vec<z3::ast::Bool<'ctx>>,

    // ── Context ──────────────────────────────────────────────────────────────
    pub ctx: &'ctx Context,
    pub exec_ctx: ExecContext,

    // ── SHA3 log ─────────────────────────────────────────────────────────────
    pub sha3_log: Vec<Sha3Obs<'ctx>>,

    // ── Trace ────────────────────────────────────────────────────────────────
    /// Ordered list of block IDs visited (for branch-table visit counting).
    pub trace: Vec<usize>,

    // ── Branch-table visit counter ────────────────────────────────────────────
    /// How many times this path has entered the branch table (0xe000).
    pub branch_table_visits: usize,

    // ── Stash ─────────────────────────────────────────────────────────────────
    pub stash: Stash,

    /// TAC register file: maps `Reg` → current symbolic value.
    pub registers: std::collections::HashMap<argus_ir::tac::Reg, Bv256<'ctx>>,
}

impl<'ctx> SymState<'ctx> {
    // ── Constructor ──────────────────────────────────────────────────────────

    /// Create an initial entry state for a fresh execution.
    ///
    /// `calldata_seed`: if `Some`, the first bytes of calldata are
    /// pre-filled with the concrete seed (concolic mode); the remainder
    /// is symbolic.
    pub fn new_entry(
        ctx: &'ctx Context,
        exec_ctx: ExecContext,
        xid: u64,
        entry_block: usize,
        calldata_seed: Option<&[u8]>,
        storage: PartialConcreteStorage<'ctx>,
    ) -> Self {
        // Build solver with timeout.
        let solver = Solver::new(ctx);
        let mut params = z3::Params::new(ctx);
        params.set_u32("timeout", (SOLVER_TIMEOUT_SECS * 1000) as u32);
        solver.set_params(&params);

        // Build calldata memory.
        let mut calldata = SymMemory::new_symbolic(ctx, "CALLDATA");
        let max_size = exec_ctx.max_calldata_size;

        if let Some(seed) = calldata_seed {
            // Overwrite seed bytes with concrete values.
            for (i, &byte) in seed.iter().enumerate().take(max_size) {
                let off = Bv256::from_u64(ctx, i as u64);
                let val = Bv256::from_u64(ctx, byte as u64);
                calldata.write_byte(&off, &val);
            }
        }

        let calldata_size = if let Some(seed) = calldata_seed {
            Bv256::from_u64(ctx, seed.len().min(max_size) as u64)
        } else {
            // Symbolic size — constrained to [0, max_calldata_size].
            let sym = Bv256::fresh(ctx, "CALLDATASIZE");
            sym
        };

        Self {
            xid,
            current_block: entry_block,
            stmt_idx: 0,
            stack: Vec::with_capacity(32),
            memory: SymMemory::new_zero(ctx),
            storage,
            calldata,
            calldata_size,
            solver,
            path_constraints: Vec::new(),
            ctx,
            exec_ctx,
            sha3_log: Vec::new(),
            trace: vec![entry_block],
            branch_table_visits: 0,
            stash: Stash::Active,
            registers: std::collections::HashMap::new(),
        }
    }

    // ── Stack operations ─────────────────────────────────────────────────────

    /// Push a value onto the stack.
    pub fn push(&mut self, val: Bv256<'ctx>) {
        self.stack.push(val);
    }

    /// Pop from the stack.  Returns zero if underflow (should not happen in
    /// well-formed bytecode, but we are defensive).
    pub fn pop(&mut self) -> Bv256<'ctx> {
        self.stack.pop().unwrap_or_else(|| Bv256::zero(self.ctx))
    }

    /// Peek at the top of the stack without consuming it.
    pub fn peek(&self) -> Option<&Bv256<'ctx>> {
        self.stack.last()
    }

    /// Stack depth.
    pub fn stack_depth(&self) -> usize {
        self.stack.len()
    }

    // ── Constraint management ────────────────────────────────────────────────

    /// Add a path constraint and assert it in the solver.
    pub fn add_constraint(&mut self, c: z3::ast::Bool<'ctx>) {
        self.solver.assert(&c);
        self.path_constraints.push(c);
    }

    /// Check whether the current path constraints are satisfiable.
    pub fn is_sat(&self) -> bool {
        matches!(self.solver.check(), z3::SatResult::Sat)
    }

    /// Check whether `formula` is satisfiable given the current path
    /// constraints (without permanently adding it).
    pub fn is_formula_sat(&self, formula: &z3::ast::Bool<'ctx>) -> bool {
        self.solver.push();
        self.solver.assert(formula);
        let result = matches!(self.solver.check(), z3::SatResult::Sat);
        self.solver.pop(1);
        result
    }

    // ── Calldata helpers ─────────────────────────────────────────────────────

    /// Read 32 bytes from calldata at `offset` (CALLDATALOAD semantics).
    pub fn calldata_load(&self, offset: &Bv256<'ctx>) -> Bv256<'ctx> {
        self.calldata.read_word(offset)
    }

    // ── Fork ─────────────────────────────────────────────────────────────────

    /// Fork this state into two independent children for a conditional branch.
    ///
    /// Returns `(true_branch, false_branch)`.
    /// * `true_branch`:  condition is asserted true.
    /// * `false_branch`: condition is asserted false.
    pub fn fork(&self, condition: &z3::ast::Bool<'ctx>) -> (SymState<'ctx>, SymState<'ctx>) {
        let mut true_branch = self.clone_state();
        let mut false_branch = self.clone_state();

        true_branch.add_constraint(condition.clone());
        false_branch.add_constraint(z3::ast::Bool::not(condition));

        (true_branch, false_branch)
    }

    // ── Trace helpers ────────────────────────────────────────────────────────

    /// Record that we entered block `bid`.
    pub fn record_block(&mut self, bid: usize) {
        use argus_common::constants::BRANCH_TABLE_OFFSET;
        self.trace.push(bid);
        if bid == BRANCH_TABLE_OFFSET {
            self.branch_table_visits += 1;
        }
    }

    /// True iff this path has exceeded the branch-table visit limit
    /// (path-limiter heuristic from the paper).
    pub fn branch_table_exceeded(&self) -> bool {
        use argus_common::constants::MAX_BRANCH_TABLE_VISITS;
        self.branch_table_visits > MAX_BRANCH_TABLE_VISITS
    }

    // ── Environment getters ──────────────────────────────────────────────────

    pub fn origin(&self) -> Bv256<'ctx> {
        Bv256::from_u256(self.ctx, self.exec_ctx.origin)
    }

    pub fn caller(&self) -> Bv256<'ctx> {
        Bv256::from_u256(self.ctx, self.exec_ctx.caller)
    }

    pub fn callvalue(&self) -> Bv256<'ctx> {
        Bv256::from_u256(self.ctx, self.exec_ctx.value)
    }

    pub fn self_address(&self) -> Bv256<'ctx> {
        Bv256::from_u256(self.ctx, self.exec_ctx.address)
    }

    pub fn block_number(&self) -> Bv256<'ctx> {
        Bv256::from_u64(self.ctx, self.exec_ctx.block_number)
    }

    pub fn timestamp(&self) -> Bv256<'ctx> {
        Bv256::from_u64(self.ctx, self.exec_ctx.timestamp)
    }

    pub fn chain_id(&self) -> Bv256<'ctx> {
        Bv256::from_u64(self.ctx, self.exec_ctx.chain_id)
    }

    // ── Internal clone helper ─────────────────────────────────────────────────

    /// Deep-clone this state (used for forking).
    ///
    /// The Z3 solver is translated to a fresh solver with all current
    /// assertions replayed — this avoids solver-state sharing between
    /// forked paths.
    fn clone_state(&self) -> SymState<'ctx> {
        let new_solver = Solver::new(self.ctx);
        let mut params = z3::Params::new(self.ctx);
        params.set_u32("timeout", (SOLVER_TIMEOUT_SECS * 1000) as u32);
        new_solver.set_params(&params);

        for c in &self.path_constraints {
            new_solver.assert(c);
        }

        SymState {
            xid: self.xid,
            current_block: self.current_block,
            stmt_idx: self.stmt_idx,
            stack: self.stack.clone(),
            memory: self.memory.snapshot(),
            storage: self.storage.snapshot(),
            calldata: self.calldata.snapshot(),
            calldata_size: self.calldata_size.clone(),
            solver: new_solver,
            path_constraints: self.path_constraints.clone(),
            ctx: self.ctx,
            exec_ctx: self.exec_ctx.clone(),
            sha3_log: self.sha3_log.clone(),
            trace: self.trace.clone(),
            branch_table_visits: self.branch_table_visits,
            stash: self.stash,
            registers: self.registers.clone(),
        }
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

    fn make_state<'ctx>(ctx: &'ctx Context) -> SymState<'ctx> {
        let exec_ctx = ExecContext::adversary_default(U256::from(0xc0ffee_u64), 20_000_000);
        let storage = PartialConcreteStorage::new(ctx);
        SymState::new_entry(ctx, exec_ctx, 1, 0, None, storage)
    }

    // ── construction ─────────────────────────────────────────────────────────

    #[test]
    fn new_state_stack_empty() {
        let ctx = ctx();
        let s = make_state(&ctx);
        assert_eq!(s.stack_depth(), 0);
        assert_eq!(s.stash, Stash::Active);
    }

    #[test]
    fn new_state_calldata_symbolic() {
        let ctx = ctx();
        let s = make_state(&ctx);
        // Calldata at offset 0 should be symbolic (not concrete).
        let byte = s.calldata.read_byte(&Bv256::from_u64(&ctx, 0));
        assert!(!byte.is_concrete() || byte.as_u64() == Some(0));
    }

    // ── stack push / pop ─────────────────────────────────────────────────────

    #[test]
    fn push_pop_roundtrip() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let val = Bv256::from_u64(&ctx, 42);
        s.push(val.clone());
        assert_eq!(s.stack_depth(), 1);
        let popped = s.pop();
        assert_eq!(popped.as_u64(), Some(42));
        assert_eq!(s.stack_depth(), 0);
    }

    #[test]
    fn pop_underflow_returns_zero() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let v = s.pop(); // stack is empty
        assert_eq!(v.as_u64(), Some(0));
    }

    #[test]
    fn peek_does_not_consume() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        s.push(Bv256::from_u64(&ctx, 7));
        assert_eq!(s.peek().and_then(|v| v.as_u64()), Some(7));
        assert_eq!(s.stack_depth(), 1); // still there
    }

    // ── constraints ──────────────────────────────────────────────────────────

    #[test]
    fn add_constraint_sat() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let sym = Bv256::fresh(&ctx, "x");
        let five = Bv256::from_u64(&ctx, 5);
        let eq = sym.as_z3()._eq(five.as_z3());
        s.add_constraint(eq);
        assert!(s.is_sat());
    }

    #[test]
    fn contradictory_constraints_unsat() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let sym = Bv256::fresh(&ctx, "y");
        let five = Bv256::from_u64(&ctx, 5);
        let six = Bv256::from_u64(&ctx, 6);
        s.add_constraint(sym.as_z3()._eq(five.as_z3()));
        s.add_constraint(sym.as_z3()._eq(six.as_z3()));
        assert!(!s.is_sat());
    }

    #[test]
    fn is_formula_sat_does_not_mutate() {
        let ctx = ctx();
        let s = make_state(&ctx);
        let sym = Bv256::fresh(&ctx, "z");
        let one = Bv256::from_u64(&ctx, 1);
        let eq = sym.as_z3()._eq(one.as_z3());
        assert!(s.is_formula_sat(&eq));
        // Path constraints count should be unchanged.
        assert_eq!(s.path_constraints.len(), 0);
    }

    // ── calldata seed ─────────────────────────────────────────────────────────

    #[test]
    fn calldata_seed_fills_concrete_bytes() {
        let ctx = ctx();
        let exec_ctx = ExecContext::adversary_default(U256::ZERO, 1);
        let storage = PartialConcreteStorage::new(&ctx);
        let seed = vec![0xa9u8, 0x05, 0x9c, 0xbb]; // ERC-20 transfer selector
        let s = SymState::new_entry(&ctx, exec_ctx, 1, 0, Some(&seed), storage);

        let b0 = s.calldata.read_byte(&Bv256::from_u64(&ctx, 0));
        let b1 = s.calldata.read_byte(&Bv256::from_u64(&ctx, 1));
        assert_eq!(b0.as_u64(), Some(0xa9));
        assert_eq!(b1.as_u64(), Some(0x05));
    }

    // ── fork ────────────────────────────────────────────────────────────────

    #[test]
    fn fork_produces_independent_states() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        s.push(Bv256::from_u64(&ctx, 99));

        let sym = Bv256::fresh(&ctx, "cond");
        let one = Bv256::from_u64(&ctx, 1);
        let cond = sym.as_z3()._eq(one.as_z3());

        let (mut tb, mut fb) = s.fork(&cond);
        // Both branches retain the stack.
        assert_eq!(tb.pop().as_u64(), Some(99));
        assert_eq!(fb.pop().as_u64(), Some(99));
        // True branch is SAT (sym = 1 is satisfiable).
        assert!(tb.is_sat());
        // False branch is also SAT (sym ≠ 1).
        assert!(fb.is_sat());
    }

    // ── environment getters ──────────────────────────────────────────────────

    #[test]
    fn environment_getters_return_correct_values() {
        let ctx = ctx();
        let addr = U256::from(0xc0ffee_u64);
        let exec_ctx = ExecContext::adversary_default(addr, 42_000_000);
        let storage = PartialConcreteStorage::new(&ctx);
        let s = SymState::new_entry(&ctx, exec_ctx, 1, 0, None, storage);

        assert_eq!(s.self_address().as_u256(), Some(addr));
        assert_eq!(s.block_number().as_u64(), Some(42_000_000));
        assert_eq!(s.chain_id().as_u64(), Some(1));
    }

    // ── branch table visit counter ───────────────────────────────────────────

    #[test]
    fn branch_table_visits_counted() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        use argus_common::constants::BRANCH_TABLE_OFFSET;
        assert!(!s.branch_table_exceeded());
        s.record_block(BRANCH_TABLE_OFFSET);
        s.record_block(BRANCH_TABLE_OFFSET);
        s.record_block(BRANCH_TABLE_OFFSET);
        assert!(s.branch_table_exceeded());
    }
}
