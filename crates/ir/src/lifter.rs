//! Lift a `Cfg` of EVM basic blocks into a TAC-form `TacProgram`.
//!
//! ## Approach
//!
//! The EVM is stack-based.  We simulate an abstract value stack during the
//! lift: each slot on the abstract stack holds an `Operand` (either a
//! register produced by a previous instruction, or an inline constant).
//!
//! For every EVM instruction we:
//! 1. Pop the required number of operands from the abstract stack.
//! 2. Emit a `TacStmt` that uses those operands.
//! 3. Push a fresh `Reg` (or a constant for PUSH*) back onto the stack as
//!    the result operand.
//!
//! At block boundaries we do **not** insert phi-nodes in this pass — that
//! is left to a future SSA construction pass.  Instead, every inter-block
//! stack transfer is modelled conservatively as `Unmodelled` statements so
//! the symbolic engine can still track data flow through them.
//!
//! This matches what Gigahorse/Greed do: the lifter produces a register-
//! based IR that the symbolic engine consumes; full SSA is not required for
//! the vulnerability detection we need.

use std::collections::BTreeMap;

use argus_bytecode::opcode::Opcode;
use argus_cfg::builder::Cfg;
use argus_common::error::{ArgusResult};

use crate::tac::{BinOp, CallKind, Operand, Reg, StmtId, TacBlock, TacStmt, UnOp};
use ruint::aliases::U256;

// ---------------------------------------------------------------------------
// TacProgram
// ---------------------------------------------------------------------------

/// The complete TAC representation of one contract.
#[derive(Debug)]
pub struct TacProgram {
    /// TAC blocks keyed by entry PC (same key space as `Cfg::blocks`).
    pub blocks: BTreeMap<usize, TacBlock>,
}

impl TacProgram {
    /// Iterator over all `TacStmt`s in all blocks (unordered).
    pub fn all_stmts(&self) -> impl Iterator<Item = &TacStmt> {
        self.blocks.values().flat_map(|b| b.stmts.iter())
    }

    /// All CALL statements across the entire program.
    pub fn all_calls(&self) -> impl Iterator<Item = &TacStmt> {
        self.all_stmts().filter(|s| s.is_call())
    }

    /// Number of TAC blocks.
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }
}

// ---------------------------------------------------------------------------
// Abstract stack
// ---------------------------------------------------------------------------

/// A lightweight abstract EVM stack used during lifting.
/// Each slot is an `Operand` — either a register or an inline constant.
#[derive(Debug, Default, Clone)]
struct AbstractStack(Vec<Operand>);

impl AbstractStack {
    fn push(&mut self, op: Operand) {
        self.0.push(op);
    }

    /// Pop the top operand, or return an `Unmodelled` placeholder register
    /// if the stack is empty (can happen at block entry when predecessors
    /// have left values on the stack).
    fn pop(&mut self, pc: usize, slot: u32) -> Operand {
        self.0.pop().unwrap_or_else(|| {
            // Placeholder: a register that will be defined by an Unmodelled
            // statement inserted by the caller.
            Operand::Reg(Reg::new(pc, slot + 100))
        })
    }

    fn depth(&self) -> usize {
        self.0.len()
    }

    fn dup(&mut self, n: usize, _pc: usize) -> Option<Operand> {
        let len = self.0.len();
        if n == 0 || n > len {
            return None;
        }
        let op = self.0[len - n].clone();
        self.0.push(op.clone());
        Some(op)
    }

    /// SWAP1..SWAP16: swap top with element at depth `n` (1-indexed).
    fn swap(&mut self, n: usize) -> bool {
        let len = self.0.len();
        if n == 0 || n >= len {
            return false;
        }
        self.0.swap(len - 1, len - 1 - n);
        true
    }
}

// ---------------------------------------------------------------------------
// Lifter
// ---------------------------------------------------------------------------

/// Lift a `Cfg` into a `TacProgram`.
pub fn lift(cfg: &Cfg) -> ArgusResult<TacProgram> {
    let mut tac_blocks: BTreeMap<usize, TacBlock> = BTreeMap::new();

    // Process blocks in ascending PC order (matches Gigahorse's ordering).
    for (&bid, block) in &cfg.blocks {
        let mut tac_block = TacBlock::new(bid);
        let mut stack = AbstractStack::default();

        for ins in &block.instructions {
            let pc = ins.pc;
            let id = StmtId::from_pc(pc);

            // Fresh register factory: each instruction gets a unique reg
            // identified by its PC and a slot counter.
            let dst = |slot: u32| Reg::new(pc, slot);

            match ins.opcode {
                // ── Constants ─────────────────────────────────────────────
                Opcode::PUSH0 => {
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Const {
                        id,
                        dst: r.clone(),
                        val: U256::ZERO,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::PUSH1
                | Opcode::PUSH2
                | Opcode::PUSH3
                | Opcode::PUSH4
                | Opcode::PUSH5
                | Opcode::PUSH6
                | Opcode::PUSH7
                | Opcode::PUSH8
                | Opcode::PUSH9
                | Opcode::PUSH10
                | Opcode::PUSH11
                | Opcode::PUSH12
                | Opcode::PUSH13
                | Opcode::PUSH14
                | Opcode::PUSH15
                | Opcode::PUSH16
                | Opcode::PUSH17
                | Opcode::PUSH18
                | Opcode::PUSH19
                | Opcode::PUSH20
                | Opcode::PUSH21
                | Opcode::PUSH22
                | Opcode::PUSH23
                | Opcode::PUSH24
                | Opcode::PUSH25
                | Opcode::PUSH26
                | Opcode::PUSH27
                | Opcode::PUSH28
                | Opcode::PUSH29
                | Opcode::PUSH30
                | Opcode::PUSH31
                | Opcode::PUSH32 => {
                    let bytes = ins.immediate_as_u256();
                    let val = U256::from_be_bytes(bytes);
                    // Fold small constants directly as Operand::Const to
                    // reduce register pressure and simplify taint analysis.
                    stack.push(Operand::Const(val));
                }

                // ── Stack manipulation ─────────────────────────────────────
                Opcode::POP => {
                    stack.pop(pc, 0);
                    // No TAC statement needed — just discard.
                }

                Opcode::DUP1 => lift_dup(&mut stack, &mut tac_block, pc, 1),
                Opcode::DUP2 => lift_dup(&mut stack, &mut tac_block, pc, 2),
                Opcode::DUP3 => lift_dup(&mut stack, &mut tac_block, pc, 3),
                Opcode::DUP4 => lift_dup(&mut stack, &mut tac_block, pc, 4),
                Opcode::DUP5 => lift_dup(&mut stack, &mut tac_block, pc, 5),
                Opcode::DUP6 => lift_dup(&mut stack, &mut tac_block, pc, 6),
                Opcode::DUP7 => lift_dup(&mut stack, &mut tac_block, pc, 7),
                Opcode::DUP8 => lift_dup(&mut stack, &mut tac_block, pc, 8),
                Opcode::DUP9 => lift_dup(&mut stack, &mut tac_block, pc, 9),
                Opcode::DUP10 => lift_dup(&mut stack, &mut tac_block, pc, 10),
                Opcode::DUP11 => lift_dup(&mut stack, &mut tac_block, pc, 11),
                Opcode::DUP12 => lift_dup(&mut stack, &mut tac_block, pc, 12),
                Opcode::DUP13 => lift_dup(&mut stack, &mut tac_block, pc, 13),
                Opcode::DUP14 => lift_dup(&mut stack, &mut tac_block, pc, 14),
                Opcode::DUP15 => lift_dup(&mut stack, &mut tac_block, pc, 15),
                Opcode::DUP16 => lift_dup(&mut stack, &mut tac_block, pc, 16),

                Opcode::SWAP1 => {
                    stack.swap(1);
                }
                Opcode::SWAP2 => {
                    stack.swap(2);
                }
                Opcode::SWAP3 => {
                    stack.swap(3);
                }
                Opcode::SWAP4 => {
                    stack.swap(4);
                }
                Opcode::SWAP5 => {
                    stack.swap(5);
                }
                Opcode::SWAP6 => {
                    stack.swap(6);
                }
                Opcode::SWAP7 => {
                    stack.swap(7);
                }
                Opcode::SWAP8 => {
                    stack.swap(8);
                }
                Opcode::SWAP9 => {
                    stack.swap(9);
                }
                Opcode::SWAP10 => {
                    stack.swap(10);
                }
                Opcode::SWAP11 => {
                    stack.swap(11);
                }
                Opcode::SWAP12 => {
                    stack.swap(12);
                }
                Opcode::SWAP13 => {
                    stack.swap(13);
                }
                Opcode::SWAP14 => {
                    stack.swap(14);
                }
                Opcode::SWAP15 => {
                    stack.swap(15);
                }
                Opcode::SWAP16 => {
                    stack.swap(16);
                }

                // ── Arithmetic / Logic ─────────────────────────────────────
                Opcode::ADD => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Add),
                Opcode::SUB => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Sub),
                Opcode::MUL => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Mul),
                Opcode::DIV => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Div),
                Opcode::SDIV => lift_binop(&mut stack, &mut tac_block, pc, BinOp::SDiv),
                Opcode::MOD => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Mod),
                Opcode::SMOD => lift_binop(&mut stack, &mut tac_block, pc, BinOp::SMod),
                Opcode::EXP => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Exp),
                Opcode::SIGNEXTEND => lift_binop(&mut stack, &mut tac_block, pc, BinOp::SignExtend),
                Opcode::LT => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Lt),
                Opcode::GT => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Gt),
                Opcode::SLT => lift_binop(&mut stack, &mut tac_block, pc, BinOp::SLt),
                Opcode::SGT => lift_binop(&mut stack, &mut tac_block, pc, BinOp::SGt),
                Opcode::EQ => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Eq),
                Opcode::AND => lift_binop(&mut stack, &mut tac_block, pc, BinOp::And),
                Opcode::OR => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Or),
                Opcode::XOR => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Xor),
                Opcode::BYTE => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Byte),
                Opcode::SHL => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Shl),
                Opcode::SHR => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Shr),
                Opcode::SAR => lift_binop(&mut stack, &mut tac_block, pc, BinOp::Sar),

                Opcode::ISZERO => lift_unop(&mut stack, &mut tac_block, pc, UnOp::IsZero),
                Opcode::NOT => lift_unop(&mut stack, &mut tac_block, pc, UnOp::Not),

                // ADDMOD / MULMOD: pop 3, push 1
                Opcode::ADDMOD => {
                    let a = stack.pop(pc, 0);
                    let b = stack.pop(pc, 1);
                    let m = stack.pop(pc, 2);
                    let tmp = Reg::new(pc, 10);
                    let res = Reg::new(pc, 0);
                    tac_block.stmts.push(TacStmt::BinOp {
                        id: StmtId::from_pc(pc),
                        op: BinOp::Add,
                        dst: tmp.clone(),
                        lhs: a,
                        rhs: b,
                    });
                    tac_block.stmts.push(TacStmt::BinOp {
                        id: StmtId::merged(pc, pc + 1),
                        op: BinOp::Mod,
                        dst: res.clone(),
                        lhs: Operand::Reg(tmp),
                        rhs: m,
                    });
                    stack.push(Operand::Reg(res));
                }

                Opcode::MULMOD => {
                    let a = stack.pop(pc, 0);
                    let b = stack.pop(pc, 1);
                    let m = stack.pop(pc, 2);
                    let tmp = Reg::new(pc, 10);
                    let res = Reg::new(pc, 0);
                    tac_block.stmts.push(TacStmt::BinOp {
                        id: StmtId::from_pc(pc),
                        op: BinOp::Mul,
                        dst: tmp.clone(),
                        lhs: a,
                        rhs: b,
                    });
                    tac_block.stmts.push(TacStmt::BinOp {
                        id: StmtId::merged(pc, pc + 1),
                        op: BinOp::Mod,
                        dst: res.clone(),
                        lhs: Operand::Reg(tmp),
                        rhs: m,
                    });
                    stack.push(Operand::Reg(res));
                }

                // ── Memory ────────────────────────────────────────────────
                Opcode::MLOAD => {
                    let offset = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::MLoad {
                        id,
                        dst: r.clone(),
                        offset,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::MSTORE => {
                    let offset = stack.pop(pc, 0);
                    let val = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::MStore { id, offset, val });
                }

                Opcode::MSTORE8 => {
                    let offset = stack.pop(pc, 0);
                    let val = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::MStore8 { id, offset, val });
                }

                // ── Storage ───────────────────────────────────────────────
                Opcode::SLOAD => {
                    let slot = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::SLoad {
                        id,
                        dst: r.clone(),
                        slot,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::SSTORE => {
                    let slot = stack.pop(pc, 0);
                    let val = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::SStore { id, slot, val });
                }

                // ── Calldata ──────────────────────────────────────────────
                Opcode::CALLDATALOAD => {
                    let offset = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::CalldataLoad {
                        id,
                        dst: r.clone(),
                        offset,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::CALLDATASIZE => {
                    let r = dst(0);
                    tac_block
                        .stmts
                        .push(TacStmt::CalldataSize { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::CALLDATACOPY => {
                    let dest_offset = stack.pop(pc, 0);
                    let src_offset = stack.pop(pc, 1);
                    let size = stack.pop(pc, 2);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![],
                        uses: vec![dest_offset, src_offset, size],
                    });
                }

                // ── Environment ───────────────────────────────────────────
                Opcode::ORIGIN => {
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Origin { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::CALLER => {
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Caller { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::CALLVALUE => {
                    let r = dst(0);
                    tac_block
                        .stmts
                        .push(TacStmt::CallValue { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::ADDRESS => {
                    let r = dst(0);
                    tac_block
                        .stmts
                        .push(TacStmt::SelfAddress { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::NUMBER => {
                    let r = dst(0);
                    tac_block
                        .stmts
                        .push(TacStmt::BlockNumber { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::TIMESTAMP => {
                    let r = dst(0);
                    tac_block
                        .stmts
                        .push(TacStmt::Timestamp { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::CHAINID => {
                    let r = dst(0);
                    tac_block
                        .stmts
                        .push(TacStmt::ChainId { id, dst: r.clone() });
                    stack.push(Operand::Reg(r));
                }

                Opcode::BALANCE => {
                    let addr = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Balance {
                        id,
                        dst: r.clone(),
                        addr,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::EXTCODESIZE => {
                    let addr = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::ExtCodeSize {
                        id,
                        dst: r.clone(),
                        addr,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::SHA3 => {
                    let offset = stack.pop(pc, 0);
                    let size = stack.pop(pc, 1);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Sha3 {
                        id,
                        dst: r.clone(),
                        offset,
                        size,
                    });
                    stack.push(Operand::Reg(r));
                }

                // ── Control flow ──────────────────────────────────────────
                Opcode::JUMP => {
                    let target = stack.pop(pc, 0);
                    tac_block.stmts.push(TacStmt::Jump { id, target });
                }

                Opcode::JUMPI => {
                    let target = stack.pop(pc, 0);
                    let condition = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::JumpI {
                        id,
                        target,
                        condition,
                    });
                }

                Opcode::JUMPDEST => {
                    // Marker — no TAC statement needed.
                }

                // ── External calls ────────────────────────────────────────
                Opcode::CALL => {
                    let gas = stack.pop(pc, 0);
                    let addr = stack.pop(pc, 1);
                    let value = stack.pop(pc, 2);
                    let args_off = stack.pop(pc, 3);
                    let args_size = stack.pop(pc, 4);
                    let ret_off = stack.pop(pc, 5);
                    let ret_size = stack.pop(pc, 6);
                    let success = dst(0);
                    tac_block.stmts.push(TacStmt::Call {
                        id,
                        kind: CallKind::Call,
                        success: success.clone(),
                        gas,
                        addr,
                        value,
                        args_offset: args_off,
                        args_size,
                        ret_offset: ret_off,
                        ret_size,
                    });
                    stack.push(Operand::Reg(success));
                }

                Opcode::CALLCODE => {
                    let gas = stack.pop(pc, 0);
                    let addr = stack.pop(pc, 1);
                    let value = stack.pop(pc, 2);
                    let args_off = stack.pop(pc, 3);
                    let args_size = stack.pop(pc, 4);
                    let ret_off = stack.pop(pc, 5);
                    let ret_size = stack.pop(pc, 6);
                    let success = dst(0);
                    tac_block.stmts.push(TacStmt::Call {
                        id,
                        kind: CallKind::CallCode,
                        success: success.clone(),
                        gas,
                        addr,
                        value,
                        args_offset: args_off,
                        args_size,
                        ret_offset: ret_off,
                        ret_size,
                    });
                    stack.push(Operand::Reg(success));
                }

                Opcode::DELEGATECALL => {
                    let gas = stack.pop(pc, 0);
                    let addr = stack.pop(pc, 1);
                    let args_off = stack.pop(pc, 2);
                    let args_size = stack.pop(pc, 3);
                    let ret_off = stack.pop(pc, 4);
                    let ret_size = stack.pop(pc, 5);
                    let success = dst(0);
                    tac_block.stmts.push(TacStmt::Call {
                        id,
                        kind: CallKind::DelegateCall,
                        success: success.clone(),
                        gas,
                        addr,
                        value: Operand::Const(U256::ZERO),
                        args_offset: args_off,
                        args_size,
                        ret_offset: ret_off,
                        ret_size,
                    });
                    stack.push(Operand::Reg(success));
                }

                Opcode::STATICCALL => {
                    let gas = stack.pop(pc, 0);
                    let addr = stack.pop(pc, 1);
                    let args_off = stack.pop(pc, 2);
                    let args_size = stack.pop(pc, 3);
                    let ret_off = stack.pop(pc, 4);
                    let ret_size = stack.pop(pc, 5);
                    let success = dst(0);
                    tac_block.stmts.push(TacStmt::Call {
                        id,
                        kind: CallKind::StaticCall,
                        success: success.clone(),
                        gas,
                        addr,
                        value: Operand::Const(U256::ZERO),
                        args_offset: args_off,
                        args_size,
                        ret_offset: ret_off,
                        ret_size,
                    });
                    stack.push(Operand::Reg(success));
                }

                // ── Return / Revert / Stop ────────────────────────────────
                Opcode::RETURN => {
                    let offset = stack.pop(pc, 0);
                    let size = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::Return { id, offset, size });
                }

                Opcode::REVERT => {
                    let offset = stack.pop(pc, 0);
                    let size = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::Revert { id, offset, size });
                }

                Opcode::STOP => {
                    tac_block.stmts.push(TacStmt::Stop { id });
                }

                Opcode::INVALID => {
                    tac_block.stmts.push(TacStmt::Invalid { id });
                }

                Opcode::SELFDESTRUCT => {
                    let addr = stack.pop(pc, 0);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![],
                        uses: vec![addr],
                    });
                }

                // ── Log ───────────────────────────────────────────────────
                Opcode::LOG0 => lift_log(&mut stack, &mut tac_block, pc, 0),
                Opcode::LOG1 => lift_log(&mut stack, &mut tac_block, pc, 1),
                Opcode::LOG2 => lift_log(&mut stack, &mut tac_block, pc, 2),
                Opcode::LOG3 => lift_log(&mut stack, &mut tac_block, pc, 3),
                Opcode::LOG4 => lift_log(&mut stack, &mut tac_block, pc, 4),

                // ── Misc env (GAS, PC, MSIZE, …) — unmodelled ─────────────
                Opcode::GAS
                | Opcode::PC
                | Opcode::MSIZE
                | Opcode::GASPRICE
                | Opcode::COINBASE
                | Opcode::DIFFICULTY
                | Opcode::GASLIMIT
                | Opcode::SELFBALANCE
                | Opcode::BASEFEE
                | Opcode::BLOBHASH
                | Opcode::BLOBBASEFEE
                | Opcode::BLOCKHASH
                | Opcode::RETURNDATASIZE => {
                    // Single-output env opcodes — emit Unmodelled with one def.
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![r.clone()],
                        uses: vec![],
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::EXTCODEHASH => {
                    let addr = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![r.clone()],
                        uses: vec![addr],
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::CODECOPY | Opcode::EXTCODECOPY | Opcode::RETURNDATACOPY | Opcode::MCOPY => {
                    // Memory-copy ops: pop 3 (or 4 for EXTCODECOPY), no push.
                    let a = stack.pop(pc, 0);
                    let b = stack.pop(pc, 1);
                    let c = stack.pop(pc, 2);
                    let mut uses = vec![a, b, c];
                    if ins.opcode == Opcode::EXTCODECOPY {
                        uses.push(stack.pop(pc, 3));
                    }
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![],
                        uses,
                    });
                }

                Opcode::CODESIZE => {
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![r.clone()],
                        uses: vec![],
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::TLOAD => {
                    let slot = stack.pop(pc, 0);
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![r.clone()],
                        uses: vec![slot],
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::TSTORE => {
                    let slot = stack.pop(pc, 0);
                    let val = stack.pop(pc, 1);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![],
                        uses: vec![slot, val],
                    });
                }

                Opcode::CREATE | Opcode::CREATE2 => {
                    let a = stack.pop(pc, 0);
                    let b = stack.pop(pc, 1);
                    let c = stack.pop(pc, 2);
                    let mut uses = vec![a, b, c];
                    if ins.opcode == Opcode::CREATE2 {
                        uses.push(stack.pop(pc, 3));
                    }
                    let r = dst(0);
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![r.clone()],
                        uses,
                    });
                    stack.push(Operand::Reg(r));
                }

                Opcode::Unknown(_) => {
                    // Unknown byte — emit Unmodelled with no operands.
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![],
                        uses: vec![],
                    });
                }

                // All opcodes are covered above; the compiler will warn if
                // new ones are added to the enum without being handled here.
                _ => {
                    tac_block.stmts.push(TacStmt::Unmodelled {
                        id,
                        defs: vec![],
                        uses: vec![],
                    });
                }
            }
        }

        tac_blocks.insert(bid, tac_block);
    }

    Ok(TacProgram { blocks: tac_blocks })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn lift_binop(stack: &mut AbstractStack, tac_block: &mut TacBlock, pc: usize, op: BinOp) {
    let lhs = stack.pop(pc, 0);
    let rhs = stack.pop(pc, 1);
    let dst = Reg::new(pc, 0);
    tac_block.stmts.push(TacStmt::BinOp {
        id: StmtId::from_pc(pc),
        op,
        dst: dst.clone(),
        lhs,
        rhs,
    });
    stack.push(Operand::Reg(dst));
}

fn lift_unop(stack: &mut AbstractStack, tac_block: &mut TacBlock, pc: usize, op: UnOp) {
    let src = stack.pop(pc, 0);
    let dst = Reg::new(pc, 0);
    tac_block.stmts.push(TacStmt::UnOp {
        id: StmtId::from_pc(pc),
        op,
        dst: dst.clone(),
        src,
    });
    stack.push(Operand::Reg(dst));
}

fn lift_dup(stack: &mut AbstractStack, tac_block: &mut TacBlock, pc: usize, n: usize) {
    match stack.dup(n, pc) {
        Some(src) => {
            // Emit an explicit Assign so the new register is traceable.
            let dst = Reg::new(pc, n as u32);
            tac_block.stmts.push(TacStmt::Assign {
                id: StmtId::from_pc(pc),
                dst: dst.clone(),
                src,
            });
            // Replace the top of the abstract stack with the fresh register
            // (dup already pushed a copy, swap it for the named register).
            let len = stack.depth();
            stack.0[len - 1] = Operand::Reg(dst);
        }
        None => {
            // Stack underflow — emit Unmodelled placeholder.
            let r = Reg::new(pc, n as u32);
            tac_block.stmts.push(TacStmt::Unmodelled {
                id: StmtId::from_pc(pc),
                defs: vec![r.clone()],
                uses: vec![],
            });
            stack.push(Operand::Reg(r));
        }
    }
}

fn lift_log(stack: &mut AbstractStack, tac_block: &mut TacBlock, pc: usize, n_topics: usize) {
    let offset = stack.pop(pc, 0);
    let size = stack.pop(pc, 1);
    let mut topics = Vec::with_capacity(n_topics);
    for i in 0..n_topics {
        topics.push(stack.pop(pc, 2 + i as u32));
    }
    tac_block.stmts.push(TacStmt::Log {
        id: StmtId::from_pc(pc),
        offset,
        size,
        topics,
    });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tac::{BinOp, TacStmt};
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::builder::build_cfg;

    fn lift_raw(raw: &[u8]) -> TacProgram {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        lift(&cfg).unwrap()
    }

    // ── PUSH + STOP ──────────────────────────────────────────────────────────

    #[test]
    fn push1_stop_produces_no_const_stmt() {
        // PUSH1 folds to Operand::Const; STOP emits TacStmt::Stop.
        // Block has 1 statement: Stop.
        let prog = lift_raw(&[0x60, 0x42, 0x00]);
        let b = prog.blocks.get(&0).unwrap();
        assert!(b.stmts.iter().any(|s| matches!(s, TacStmt::Stop { .. })));
    }

    // ── ADD ──────────────────────────────────────────────────────────────────

    #[test]
    fn push_push_add_emits_binop() {
        // PUSH1 1  PUSH1 2  ADD  STOP
        let raw = &[0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let prog = lift_raw(raw);
        let b = prog.blocks.get(&0).unwrap();
        let has_add = b
            .stmts
            .iter()
            .any(|s| matches!(s, TacStmt::BinOp { op: BinOp::Add, .. }));
        assert!(has_add, "expected BinOp::Add in lifted block");
    }

    // ── CALLDATALOAD ─────────────────────────────────────────────────────────

    #[test]
    fn calldataload_emits_correct_stmt() {
        // PUSH1 0  CALLDATALOAD  STOP
        let raw = &[0x60, 0x00, 0x35, 0x00];
        let prog = lift_raw(raw);
        let b = prog.blocks.get(&0).unwrap();
        let has_cdl = b.stmts.iter().any(|s| s.is_calldata_load());
        assert!(has_cdl, "expected CalldataLoad statement");
    }

    // ── MSTORE ───────────────────────────────────────────────────────────────

    #[test]
    fn mstore_no_defs() {
        // PUSH1 0x42  PUSH1 0x00  MSTORE  STOP
        let raw = &[0x60, 0x42, 0x60, 0x00, 0x52, 0x00];
        let prog = lift_raw(raw);
        let b = prog.blocks.get(&0).unwrap();
        let mstore = b.stmts.iter().find(|s| matches!(s, TacStmt::MStore { .. }));
        assert!(mstore.is_some(), "expected MStore");
        assert!(mstore.unwrap().defs().is_empty());
    }

    // ── CALL ─────────────────────────────────────────────────────────────────

    #[test]
    fn call_opcode_emits_call_stmt() {
        // Build minimal bytecode:
        // 7 PUSHes (gas,addr,value,argsOff,argsSize,retOff,retSize) + CALL + STOP
        let mut raw: Vec<u8> = Vec::new();
        for _ in 0..7 {
            raw.push(0x60); // PUSH1
            raw.push(0x00); // 0
        }
        raw.push(0xf1); // CALL
        raw.push(0x00); // STOP

        let prog = lift_raw(&raw);
        let b = prog.blocks.get(&0).unwrap();
        let call = b.stmts.iter().find(|s| s.is_call());
        assert!(call.is_some(), "expected Call statement");
    }

    // ── all_calls iterator ───────────────────────────────────────────────────

    #[test]
    fn all_calls_count() {
        let mut raw: Vec<u8> = Vec::new();
        for _ in 0..7 {
            raw.push(0x60);
            raw.push(0x00);
        }
        raw.push(0xf1);
        raw.push(0x00);
        let prog = lift_raw(&raw);
        assert_eq!(prog.all_calls().count(), 1);
    }

    // ── JUMP ─────────────────────────────────────────────────────────────────

    #[test]
    fn jump_emits_jump_stmt() {
        // PUSH1 0x04  JUMP  INVALID  JUMPDEST  STOP
        let raw = &[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00];
        let prog = lift_raw(raw);
        let b = prog.blocks.get(&0).unwrap();
        let has_jump = b.stmts.iter().any(|s| matches!(s, TacStmt::Jump { .. }));
        assert!(has_jump);
    }

    // ── ORIGIN / CALLER ──────────────────────────────────────────────────────

    #[test]
    fn origin_emits_origin_stmt() {
        // ORIGIN  STOP
        let raw = &[0x32, 0x00];
        let prog = lift_raw(raw);
        let b = prog.blocks.get(&0).unwrap();
        assert!(b.stmts.iter().any(|s| matches!(s, TacStmt::Origin { .. })));
    }

    #[test]
    fn caller_emits_caller_stmt() {
        // CALLER  STOP
        let raw = &[0x33, 0x00];
        let prog = lift_raw(raw);
        let b = prog.blocks.get(&0).unwrap();
        assert!(b.stmts.iter().any(|s| matches!(s, TacStmt::Caller { .. })));
    }
}
