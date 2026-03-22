//! Single-step TAC statement interpreter.
//!
//! `step()` takes a `SymState` and the current `TacStmt`, executes it
//! symbolically, and mutates the state in place.  The caller (SimManager)
//! is responsible for advancing `stmt_idx` / `current_block` and forking
//! states at conditional branches.

use ruint::aliases::U256;
use z3::ast::Ast;

use argus_common::error::{ArgusError, ArgusResult};
use argus_ir::tac::{BinOp, CallKind, TacStmt, UnOp};

use crate::bitvec::Bv256;
use crate::sha3::concretise_sha3;
use crate::state::{Sha3Obs, SymState};

// ---------------------------------------------------------------------------
// Step result
// ---------------------------------------------------------------------------

/// What happened after executing one TAC statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepResult {
    /// Execution continues normally to the next statement.
    Continue,
    /// Execution reached a STOP / RETURN.
    Stopped,
    /// Execution reverted (REVERT / INVALID).
    Reverted,
    /// Unconditional jump to `target` block.
    Jump { target: usize },
    /// Conditional jump: provides both branches with their target blocks
    /// and the branch condition (as a Z3 bool string — resolved by SimManager).
    ConditionalJump {
        true_target: usize,
        false_target: usize,
        /// True iff the condition was concretely non-zero (we already know
        /// which branch to take — no fork needed).
        concrete_taken: Option<bool>,
    },
    /// An external CALL was reached — SimManager inspects the state.
    CallReached,
}

// ---------------------------------------------------------------------------
// Main step function
// ---------------------------------------------------------------------------

/// Execute one TAC statement on `state`.
///
/// Returns a `StepResult` describing what the caller should do next.
/// On error returns `ArgusError`.
pub fn step<'ctx>(state: &mut SymState<'ctx>, stmt: &TacStmt) -> ArgusResult<StepResult> {
    match stmt {
        // ── Constants ───────────────────────────────────────────────────────
        TacStmt::Const { dst, val, .. } => {
            let bv = Bv256::from_u256(state.ctx, *val);
            state.set_reg(dst, bv);
            Ok(StepResult::Continue)
        }

        // ── Arithmetic / Logic ──────────────────────────────────────────────
        TacStmt::BinOp {
            op, dst, lhs, rhs, ..
        } => {
            let l = state.eval_operand(lhs);
            let r = state.eval_operand(rhs);
            let result = exec_binop(state.ctx, *op, &l, &r);
            state.set_reg(dst, result);
            Ok(StepResult::Continue)
        }

        TacStmt::UnOp { op, dst, src, .. } => {
            let s = state.eval_operand(src);
            let result = match op {
                UnOp::IsZero => s.iszero(state.ctx),
                UnOp::Not => s.not(),
            };
            state.set_reg(dst, result);
            Ok(StepResult::Continue)
        }

        // ── Memory ──────────────────────────────────────────────────────────
        TacStmt::MLoad { dst, offset, .. } => {
            let off = state.eval_operand(offset);
            let val = state.memory.read_word(&off);
            state.set_reg(dst, val);
            Ok(StepResult::Continue)
        }

        TacStmt::MStore { offset, val, .. } => {
            let off = state.eval_operand(offset);
            let v = state.eval_operand(val);
            state.memory.write_word(&off, &v);
            Ok(StepResult::Continue)
        }

        TacStmt::MStore8 { offset, val, .. } => {
            let off = state.eval_operand(offset);
            let v = state.eval_operand(val);
            state.memory.write_byte_mstore8(&off, &v);
            Ok(StepResult::Continue)
        }

        // ── Storage ─────────────────────────────────────────────────────────
        TacStmt::SLoad { dst, slot, .. } => {
            let s = state.eval_operand(slot);
            let val = state.storage.sload(&s);
            state.set_reg(dst, val);
            Ok(StepResult::Continue)
        }

        TacStmt::SStore { slot, val, .. } => {
            let s = state.eval_operand(slot);
            let v = state.eval_operand(val);
            state.storage.sstore(&s, v);
            Ok(StepResult::Continue)
        }

        // ── Calldata ────────────────────────────────────────────────────────
        TacStmt::CalldataLoad { dst, offset, .. } => {
            let off = state.eval_operand(offset);
            let val = state.calldata_load(&off);
            // Tag the result so taint analysis can detect calldata influence.
            let tagged = tag_calldata(state.ctx, &val, &off);
            state.set_reg(dst, tagged);
            Ok(StepResult::Continue)
        }

        TacStmt::CalldataSize { dst, .. } => {
            state.set_reg(dst, state.calldata_size.clone());
            Ok(StepResult::Continue)
        }

        // ── Environment ─────────────────────────────────────────────────────
        TacStmt::Origin { dst, .. } => {
            state.set_reg(dst, state.origin());
            Ok(StepResult::Continue)
        }
        TacStmt::Caller { dst, .. } => {
            state.set_reg(dst, state.caller());
            Ok(StepResult::Continue)
        }
        TacStmt::CallValue { dst, .. } => {
            state.set_reg(dst, state.callvalue());
            Ok(StepResult::Continue)
        }
        TacStmt::SelfAddress { dst, .. } => {
            state.set_reg(dst, state.self_address());
            Ok(StepResult::Continue)
        }
        TacStmt::BlockNumber { dst, .. } => {
            state.set_reg(dst, state.block_number());
            Ok(StepResult::Continue)
        }
        TacStmt::Timestamp { dst, .. } => {
            state.set_reg(dst, state.timestamp());
            Ok(StepResult::Continue)
        }
        TacStmt::ChainId { dst, .. } => {
            state.set_reg(dst, state.chain_id());
            Ok(StepResult::Continue)
        }

        TacStmt::Balance { dst, addr, .. } => {
            // Under-approximate: return a fresh symbolic value.
            let _ = state.eval_operand(addr);
            let sym = Bv256::fresh(state.ctx, &format!("BALANCE_{}", stmt.id()));
            state.set_reg(dst, sym);
            Ok(StepResult::Continue)
        }

        TacStmt::ExtCodeSize { dst, addr, .. } => {
            let _ = state.eval_operand(addr);
            // Optimistic: return a non-zero constant (mirrors Greed's
            // DEFAULT_EXTCODESIZE option).
            let val = Bv256::from_u64(state.ctx, 1);
            state.set_reg(dst, val);
            Ok(StepResult::Continue)
        }

        // ── SHA3 ────────────────────────────────────────────────────────────
        TacStmt::Sha3 {
            dst, offset, size, ..
        } => {
            let off = state.eval_operand(offset);
            let sz = state.eval_operand(size);
            let result = concretise_sha3(state.ctx, &state.memory, &off, &sz);
            // Record the observation for later constraint solving.
            state.sha3_log.push(Sha3Obs {
                input_offset: off,
                input_size: sz,
                output: result.clone(),
            });
            state.set_reg(dst, result);
            Ok(StepResult::Continue)
        }

        // ── Control flow ────────────────────────────────────────────────────
        TacStmt::Jump { target, .. } => {
            match state.eval_operand(target).as_u64() {
                Some(dest) => Ok(StepResult::Jump {
                    target: dest as usize,
                }),
                None => {
                    // Symbolic jump target — should have been resolved by
                    // deobfuscation; treat as unresolvable.
                    Err(ArgusError::CfgError(
                        "Symbolic JUMP target after deobfuscation".into(),
                    ))
                }
            }
        }

        TacStmt::JumpI {
            target, condition, ..
        } => {
            let tgt = state.eval_operand(target);
            let cond = state.eval_operand(condition);

            let true_target = match tgt.as_u64() {
                Some(t) => t as usize,
                None => {
                    return Err(ArgusError::CfgError(
                        "Symbolic JUMPI target after deobfuscation".into(),
                    ));
                }
            };

            // We need the false_target (fall-through block) to be supplied
            // by the caller (SimManager) since we don't have the CFG here.
            // We encode it as 0 and SimManager resolves it from the CFG.
            let false_target = 0; // placeholder; SimManager fills in

            match cond.as_u64() {
                Some(0) => Ok(StepResult::ConditionalJump {
                    true_target,
                    false_target,
                    concrete_taken: Some(false),
                }),
                Some(_) => Ok(StepResult::ConditionalJump {
                    true_target,
                    false_target,
                    concrete_taken: Some(true),
                }),
                None => Ok(StepResult::ConditionalJump {
                    true_target,
                    false_target,
                    concrete_taken: None,
                }),
            }
        }

        // ── Phi ─────────────────────────────────────────────────────────────
        TacStmt::Phi { dst, sources, .. } => {
            // Take the first source operand as the phi value.
            // Full SSA resolution is left to a future pass.
            let val = sources
                .first()
                .map(|s| state.eval_operand(s))
                .unwrap_or_else(|| Bv256::zero(state.ctx));
            state.set_reg(dst, val);
            Ok(StepResult::Continue)
        }

        // ── External CALL ────────────────────────────────────────────────────
        TacStmt::Call {
            success,
            gas,
            addr,
            value,
            args_offset,
            args_size,
            ..
        } => {
            // Evaluate all operands so they are available on the state for
            // taint analysis.  We do not actually execute the callee — we
            // model the return as a fresh symbolic success flag.
            let _gas = state.eval_operand(gas);
            let _addr = state.eval_operand(addr);
            let _value = state.eval_operand(value);
            let _args_off = state.eval_operand(args_offset);
            let _args_size = state.eval_operand(args_size);

            // Optimistic: assume call succeeds (mirrors OPTIMISTIC_CALL_RESULTS).
            let success_val = Bv256::from_u64(state.ctx, 1);
            state.set_reg(success, success_val);

            Ok(StepResult::CallReached)
        }

        // ── Return / Revert / Stop ───────────────────────────────────────────
        TacStmt::Return { .. } | TacStmt::Stop { .. } => Ok(StepResult::Stopped),

        TacStmt::Revert { .. } | TacStmt::Invalid { .. } => Ok(StepResult::Reverted),

        // ── Log ─────────────────────────────────────────────────────────────
        TacStmt::Log {
            offset,
            size,
            topics,
            ..
        } => {
            // Evaluate operands for taint tracking — no other effect.
            let _ = state.eval_operand(offset);
            let _ = state.eval_operand(size);
            for t in topics {
                let _ = state.eval_operand(t);
            }
            Ok(StepResult::Continue)
        }

        // ── Assign ──────────────────────────────────────────────────────────
        TacStmt::Assign { dst, src, .. } => {
            let val = state.eval_operand(src);
            state.set_reg(dst, val);
            Ok(StepResult::Continue)
        }

        // ── Unmodelled ──────────────────────────────────────────────────────
        TacStmt::Unmodelled { defs, uses, .. } => {
            // Evaluate uses for taint tracking.
            for u in uses {
                let _ = state.eval_operand(u);
            }
            // Each def gets a fresh symbolic value (conservative).
            for d in defs {
                let sym = Bv256::fresh(state.ctx, &format!("UNK_{}_{}", d.pc, d.slot));
                state.set_reg(d, sym);
            }
            Ok(StepResult::Continue)
        }
    }
}

// ---------------------------------------------------------------------------
// BinOp dispatch
// ---------------------------------------------------------------------------

fn exec_binop<'ctx>(
    ctx: &'ctx z3::Context,
    op: BinOp,
    l: &Bv256<'ctx>,
    r: &Bv256<'ctx>,
) -> Bv256<'ctx> {
    match op {
        BinOp::Add => l.add(r),
        BinOp::Sub => l.sub(r),
        BinOp::Mul => l.mul(r),
        BinOp::Div => l.div(r),
        BinOp::SDiv => l.sdiv(r),
        BinOp::Mod => l.umod(r),
        BinOp::SMod => l.smod(r),
        BinOp::Exp => l.exp(ctx, r),
        BinOp::SignExtend => l.signextend(ctx, r),
        BinOp::Lt => l.lt(ctx, r),
        BinOp::Gt => l.gt(ctx, r),
        BinOp::SLt => l.slt(ctx, r),
        BinOp::SGt => l.sgt(ctx, r),
        BinOp::Eq => l.eq_bv(ctx, r),
        BinOp::And => l.and(r),
        BinOp::Or => l.or(r),
        BinOp::Xor => l.xor(r),
        BinOp::Byte => l.byte(ctx, r),
        BinOp::Shl => l.shl(r),
        BinOp::Shr => l.shr(r),
        BinOp::Sar => l.sar(r),
        // AddMod / MulMod are split into two BinOps by the lifter.
        BinOp::AddMod => l.add(r),
        BinOp::MulMod => l.mul(r),
    }
}

// ---------------------------------------------------------------------------
// Calldata tagging
// ---------------------------------------------------------------------------

/// Tag a CALLDATALOAD result so taint analysis can detect it.
///
/// We add a named symbolic variable that encodes the calldata offset in its
/// name: `CALLDATA_<offset>`.  If the result is already symbolic (from the
/// symbolic calldata array) we OR in the tag variable; if it is concrete
/// we return a fresh tag variable instead.
///
/// This mirrors Greed's pattern where `dump_smt2()` on a tainted value
/// contains the string `"CALLDATA_"`.
fn tag_calldata<'ctx>(
    ctx: &'ctx z3::Context,
    val: &Bv256<'ctx>,
    offset: &Bv256<'ctx>,
) -> Bv256<'ctx> {
    let tag_name = match offset.as_u64() {
        Some(o) => format!("CALLDATA_{o}"),
        None => "CALLDATA_SYMBOLIC".to_string(),
    };
    let tag = Bv256::fresh(ctx, &tag_name);

    if val.is_concrete() {
        // Return the tag itself so taint is detectable.
        tag
    } else {
        // OR the tag into the symbolic value — Z3 simplifies concrete ORs
        // but preserves the symbolic name in the expression tree.
        val.or(&tag)
    }
}

// ---------------------------------------------------------------------------
// SymState register helpers (impl block extension)
// ---------------------------------------------------------------------------

impl<'ctx> SymState<'ctx> {
    /// Write a value to a TAC register.
    pub fn set_reg(&mut self, reg: &argus_ir::tac::Reg, val: Bv256<'ctx>) {
        self.registers.insert(reg.clone(), val);
    }

    /// Read a TAC register value (returns symbolic zero if undefined).
    pub fn get_reg(&self, reg: &argus_ir::tac::Reg) -> Bv256<'ctx> {
        self.registers
            .get(reg)
            .cloned()
            .unwrap_or_else(|| Bv256::zero(self.ctx))
    }

    /// Evaluate an `Operand`: constant → wrap as Bv256, register → look up.
    pub fn eval_operand(&self, op: &argus_ir::tac::Operand) -> Bv256<'ctx> {
        use argus_ir::tac::Operand;
        match op {
            Operand::Const(v) => Bv256::from_u256(self.ctx, *v),
            Operand::Reg(r) => self.get_reg(r),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ExecContext, SymState};
    use crate::storage::PartialConcreteStorage;
    use argus_common::error::ArgusError;
    use argus_ir::tac::{BinOp, Operand, Reg, StmtId, TacStmt};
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

    fn reg(pc: usize) -> Reg {
        Reg::new(pc, 0)
    }

    fn op_const(v: u64) -> Operand {
        Operand::konst(v)
    }

    fn op_reg(pc: usize) -> Operand {
        Operand::Reg(reg(pc))
    }

    // ── Const ────────────────────────────────────────────────────────────────

    #[test]
    fn const_stmt_sets_register() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::Const {
            id: StmtId::from_pc(0),
            dst: reg(0),
            val: U256::from(99u64),
        };
        assert_eq!(step(&mut s, &stmt).unwrap(), StepResult::Continue);
        assert_eq!(s.get_reg(&reg(0)).as_u64(), Some(99));
    }

    // ── BinOp ADD ────────────────────────────────────────────────────────────

    #[test]
    fn binop_add_concrete() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        // Seed reg(1) = 10, reg(2) = 32
        s.set_reg(&reg(1), Bv256::from_u64(&ctx, 10));
        s.set_reg(&reg(2), Bv256::from_u64(&ctx, 32));

        let stmt = TacStmt::BinOp {
            id: StmtId::from_pc(3),
            op: BinOp::Add,
            dst: reg(3),
            lhs: op_reg(1),
            rhs: op_reg(2),
        };
        step(&mut s, &stmt).unwrap();
        assert_eq!(s.get_reg(&reg(3)).as_u64(), Some(42));
    }

    // ── UnOp ISZERO ──────────────────────────────────────────────────────────

    #[test]
    fn unop_iszero_zero_returns_one() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        s.set_reg(&reg(0), Bv256::zero(&ctx));

        let stmt = TacStmt::UnOp {
            id: StmtId::from_pc(1),
            op: UnOp::IsZero,
            dst: reg(1),
            src: op_reg(0),
        };
        step(&mut s, &stmt).unwrap();
        assert_eq!(s.get_reg(&reg(1)).as_u64(), Some(1));
    }

    // ── MStore / MLoad roundtrip ─────────────────────────────────────────────

    #[test]
    fn mstore_mload_roundtrip() {
        let ctx = ctx();
        let mut s = make_state(&ctx);

        // MSTORE at offset 0x40, value 0xdeadbeef
        let store = TacStmt::MStore {
            id: StmtId::from_pc(0),
            offset: op_const(0x40),
            val: op_const(0xdeadbeef),
        };
        step(&mut s, &store).unwrap();

        // MLOAD from offset 0x40
        let load = TacStmt::MLoad {
            id: StmtId::from_pc(1),
            dst: reg(1),
            offset: op_const(0x40),
        };
        step(&mut s, &load).unwrap();
        assert_eq!(s.get_reg(&reg(1)).as_u64(), Some(0xdeadbeef));
    }

    // ── SStore / SLoad roundtrip ─────────────────────────────────────────────

    #[test]
    fn sstore_sload_roundtrip() {
        let ctx = ctx();
        let mut s = make_state(&ctx);

        let store = TacStmt::SStore {
            id: StmtId::from_pc(0),
            slot: op_const(0x01),
            val: op_const(0x5678),
        };
        step(&mut s, &store).unwrap();

        let load = TacStmt::SLoad {
            id: StmtId::from_pc(1),
            dst: reg(1),
            slot: op_const(0x01),
        };
        step(&mut s, &load).unwrap();
        assert_eq!(s.get_reg(&reg(1)).as_u64(), Some(0x5678));
    }

    // ── CalldataLoad taint ───────────────────────────────────────────────────

    #[test]
    fn calldata_load_result_is_tainted() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::CalldataLoad {
            id: StmtId::from_pc(0),
            dst: reg(0),
            offset: op_const(0),
        };
        step(&mut s, &stmt).unwrap();
        assert!(
            s.get_reg(&reg(0)).is_calldata_tainted(),
            "CALLDATALOAD result must be tainted"
        );
    }

    // ── Origin / Caller ──────────────────────────────────────────────────────

    #[test]
    fn origin_stmt_returns_exec_ctx_origin() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let origin_val = s.exec_ctx.origin;
        let stmt = TacStmt::Origin {
            id: StmtId::from_pc(0),
            dst: reg(0),
        };
        step(&mut s, &stmt).unwrap();
        assert_eq!(s.get_reg(&reg(0)).as_u256(), Some(origin_val));
    }

    // ── Jump ─────────────────────────────────────────────────────────────────

    #[test]
    fn jump_concrete_target() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        s.set_reg(&reg(0), Bv256::from_u64(&ctx, 0x5b));
        let stmt = TacStmt::Jump {
            id: StmtId::from_pc(1),
            target: op_reg(0),
        };
        assert_eq!(
            step(&mut s, &stmt).unwrap(),
            StepResult::Jump { target: 0x5b }
        );
    }

    // ── ConditionalJump concrete ─────────────────────────────────────────────

    #[test]
    fn jumpi_concrete_true() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::JumpI {
            id: StmtId::from_pc(0),
            target: op_const(0x10),
            condition: op_const(1),
        };
        match step(&mut s, &stmt).unwrap() {
            StepResult::ConditionalJump {
                true_target,
                concrete_taken: Some(true),
                ..
            } => {
                assert_eq!(true_target, 0x10);
            }
            other => panic!("expected ConditionalJump taken, got {other:?}"),
        }
    }

    #[test]
    fn jumpi_concrete_false() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::JumpI {
            id: StmtId::from_pc(0),
            target: op_const(0x20),
            condition: op_const(0),
        };
        match step(&mut s, &stmt).unwrap() {
            StepResult::ConditionalJump {
                concrete_taken: Some(false),
                ..
            } => {}
            other => panic!("expected ConditionalJump not-taken, got {other:?}"),
        }
    }

    // ── CALL reaches CallReached ─────────────────────────────────────────────

    #[test]
    fn call_stmt_returns_call_reached() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::Call {
            id: StmtId::from_pc(0x100),
            kind: CallKind::Call,
            success: reg(0x100),
            gas: op_const(0xffff),
            addr: op_const(0xdeadbeef),
            value: op_const(0),
            args_offset: op_const(0),
            args_size: op_const(68),
            ret_offset: op_const(0),
            ret_size: op_const(0),
        };
        assert_eq!(step(&mut s, &stmt).unwrap(), StepResult::CallReached);
        // Success register should be 1 (optimistic).
        assert_eq!(s.get_reg(&reg(0x100)).as_u64(), Some(1));
    }

    // ── Stop / Revert ────────────────────────────────────────────────────────

    #[test]
    fn stop_returns_stopped() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::Stop {
            id: StmtId::from_pc(0),
        };
        assert_eq!(step(&mut s, &stmt).unwrap(), StepResult::Stopped);
    }

    #[test]
    fn revert_returns_reverted() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::Revert {
            id: StmtId::from_pc(0),
            offset: op_const(0),
            size: op_const(0),
        };
        assert_eq!(step(&mut s, &stmt).unwrap(), StepResult::Reverted);
    }

    // ── Assign ───────────────────────────────────────────────────────────────

    #[test]
    fn assign_copies_value() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        s.set_reg(&reg(0), Bv256::from_u64(&ctx, 0xabcd));
        let stmt = TacStmt::Assign {
            id: StmtId::from_pc(1),
            dst: reg(1),
            src: op_reg(0),
        };
        step(&mut s, &stmt).unwrap();
        assert_eq!(s.get_reg(&reg(1)).as_u64(), Some(0xabcd));
    }

    // ── Unmodelled produces symbolic defs ────────────────────────────────────

    #[test]
    fn unmodelled_defs_are_symbolic() {
        let ctx = ctx();
        let mut s = make_state(&ctx);
        let stmt = TacStmt::Unmodelled {
            id: StmtId::from_pc(0),
            defs: vec![reg(0)],
            uses: vec![],
        };
        step(&mut s, &stmt).unwrap();
        assert!(
            !s.get_reg(&reg(0)).is_concrete(),
            "Unmodelled defs should be symbolic"
        );
    }
}
