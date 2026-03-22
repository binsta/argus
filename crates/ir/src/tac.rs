use argus_common::types::Pc;
use ruint::aliases::U256;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Register
// ---------------------------------------------------------------------------

/// A TAC register — an SSA variable produced by exactly one statement.
/// Named after the PC of the instruction that defines it plus a slot index
/// to disambiguate multiple definitions at the same PC (e.g. DUP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Reg {
    /// Defining instruction PC.
    pub pc: Pc,
    /// Slot index within that instruction (0 for most; >0 for phi-nodes
    /// and instructions that produce multiple outputs).
    pub slot: u32,
}

impl Reg {
    pub fn new(pc: Pc, slot: u32) -> Self {
        Self { pc, slot }
    }
}

impl std::fmt::Display for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v{}_{}", self.pc, self.slot)
    }
}

// ---------------------------------------------------------------------------
// Operand — either a register or an inline constant
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Operand {
    /// A register (SSA variable).
    Reg(Reg),
    /// An inline 256-bit constant (from a PUSH immediate, or concretised).
    Const(U256),
}

impl Operand {
    pub fn konst(v: u64) -> Self {
        Self::Const(U256::from(v))
    }

    pub fn is_const(&self) -> bool {
        matches!(self, Self::Const(_))
    }

    pub fn as_const(&self) -> Option<U256> {
        match self {
            Self::Const(v) => Some(*v),
            _ => None,
        }
    }
}

impl std::fmt::Display for Operand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reg(r) => write!(f, "{r}"),
            Self::Const(v) => write!(f, "0x{v:x}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Statement ID
// ---------------------------------------------------------------------------

/// Unique identifier for a TAC statement — typically the PC of the EVM
/// instruction it was lifted from, rendered as a hex string to match
/// Greed's naming convention (`"0x1a3"`, `"0x1a3_0x1b0"` for merged).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StmtId(pub String);

impl StmtId {
    pub fn from_pc(pc: Pc) -> Self {
        Self(format!("0x{pc:x}"))
    }

    pub fn merged(pc1: Pc, pc2: Pc) -> Self {
        Self(format!("0x{pc1:x}_0x{pc2:x}"))
    }
}

impl std::fmt::Display for StmtId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Binary / Unary operator kinds
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinOp {
    // Arithmetic
    Add,
    Sub,
    Mul,
    Div,
    SDiv,
    Mod,
    SMod,
    Exp,
    SignExtend,
    // Comparison
    Lt,
    Gt,
    SLt,
    SGt,
    Eq,
    // Bitwise
    And,
    Or,
    Xor,
    Byte,
    Shl,
    Shr,
    Sar,
    // Three-operand (lifted to binary pairs by lifter)
    AddMod,
    MulMod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnOp {
    IsZero,
    Not,
}

// ---------------------------------------------------------------------------
// Call variant
// ---------------------------------------------------------------------------

/// Which EVM call opcode this TAC_Call was lifted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

// ---------------------------------------------------------------------------
// TAC Statement
// ---------------------------------------------------------------------------

/// A single Three-Address Code statement.
///
/// This mirrors Greed's TAC instruction set (see `greed/TAC/`).
/// Each variant specifies which registers it *defines* (outputs) and which
/// it *uses* (inputs), enabling def-use analysis and taint propagation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TacStmt {
    // ── Constants ──────────────────────────────────────────────────────────
    /// `dst = imm`  (lifted from PUSH*)
    Const {
        id: StmtId,
        dst: Reg,
        val: U256,
    },

    // ── Arithmetic / Logic ─────────────────────────────────────────────────
    /// `dst = op(lhs, rhs)`
    BinOp {
        id: StmtId,
        op: BinOp,
        dst: Reg,
        lhs: Operand,
        rhs: Operand,
    },

    /// `dst = op(src)`
    UnOp {
        id: StmtId,
        op: UnOp,
        dst: Reg,
        src: Operand,
    },

    // ── Memory ────────────────────────────────────────────────────────────
    /// `dst = memory[offset]`  (MLOAD)
    MLoad {
        id: StmtId,
        dst: Reg,
        offset: Operand,
    },

    /// `memory[offset] = val`  (MSTORE)
    MStore {
        id: StmtId,
        offset: Operand,
        val: Operand,
    },

    /// `memory[offset] = val & 0xff`  (MSTORE8)
    MStore8 {
        id: StmtId,
        offset: Operand,
        val: Operand,
    },

    // ── Storage ───────────────────────────────────────────────────────────
    /// `dst = storage[slot]`  (SLOAD)
    SLoad {
        id: StmtId,
        dst: Reg,
        slot: Operand,
    },

    /// `storage[slot] = val`  (SSTORE)
    SStore {
        id: StmtId,
        slot: Operand,
        val: Operand,
    },

    // ── Calldata ──────────────────────────────────────────────────────────
    /// `dst = calldata[offset..offset+32]`  (CALLDATALOAD)
    CalldataLoad {
        id: StmtId,
        dst: Reg,
        offset: Operand,
    },

    /// `dst = len(calldata)`  (CALLDATASIZE)
    CalldataSize {
        id: StmtId,
        dst: Reg,
    },

    // ── Environment ───────────────────────────────────────────────────────
    /// `dst = tx.origin`  (ORIGIN)
    Origin {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = msg.sender`  (CALLER)
    Caller {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = msg.value`  (CALLVALUE)
    CallValue {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = address(this)`  (ADDRESS)
    SelfAddress {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = block.number`  (NUMBER)
    BlockNumber {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = block.timestamp`  (TIMESTAMP)
    Timestamp {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = chain.id`  (CHAINID)
    ChainId {
        id: StmtId,
        dst: Reg,
    },

    /// `dst = balance(addr)`  (BALANCE)
    Balance {
        id: StmtId,
        dst: Reg,
        addr: Operand,
    },

    /// `dst = extcodesize(addr)`  (EXTCODESIZE)
    ExtCodeSize {
        id: StmtId,
        dst: Reg,
        addr: Operand,
    },

    /// `dst = keccak256(memory[offset..offset+size])`  (SHA3)
    Sha3 {
        id: StmtId,
        dst: Reg,
        offset: Operand,
        size: Operand,
    },

    // ── Control flow ──────────────────────────────────────────────────────
    /// Unconditional jump.  `target` may be a constant (direct) or register
    /// (indirect — deobfuscation pass converts these to direct).
    Jump {
        id: StmtId,
        target: Operand,
    },

    /// Conditional jump.
    JumpI {
        id: StmtId,
        target: Operand,
        condition: Operand,
    },

    /// Phi node — SSA join point.
    Phi {
        id: StmtId,
        dst: Reg,
        /// One operand per incoming CFG edge.
        sources: Vec<Operand>,
    },

    // ── External calls ────────────────────────────────────────────────────
    /// An external CALL / CALLCODE / DELEGATECALL / STATICCALL.
    ///
    /// This is the central statement for vulnerability detection.
    /// `success` is 1 if the call succeeded, 0 otherwise.
    Call {
        id: StmtId,
        kind: CallKind,
        /// `success` register (1 = ok, 0 = failed)
        success: Reg,
        gas: Operand,
        /// Target contract address
        addr: Operand,
        value: Operand,
        /// calldata memory offset
        args_offset: Operand,
        /// calldata size
        args_size: Operand,
        ret_offset: Operand,
        ret_size: Operand,
    },

    // ── Return / Revert ───────────────────────────────────────────────────
    Return {
        id: StmtId,
        offset: Operand,
        size: Operand,
    },

    Revert {
        id: StmtId,
        offset: Operand,
        size: Operand,
    },

    Stop {
        id: StmtId,
    },

    Invalid {
        id: StmtId,
    },

    // ── Log ───────────────────────────────────────────────────────────────
    Log {
        id: StmtId,
        offset: Operand,
        size: Operand,
        /// 0–4 topic operands
        topics: Vec<Operand>,
    },

    // ── Misc ──────────────────────────────────────────────────────────────
    /// Assignment / copy: `dst = src`
    Assign {
        id: StmtId,
        dst: Reg,
        src: Operand,
    },

    /// Marker for statements we do not yet model precisely.
    Unmodelled {
        id: StmtId,
        /// Registers defined by this statement (conservatively tainted).
        defs: Vec<Reg>,
        /// Registers used.
        uses: Vec<Operand>,
    },
}

impl TacStmt {
    /// The unique statement ID.
    pub fn id(&self) -> &StmtId {
        match self {
            Self::Const { id, .. } => id,
            Self::BinOp { id, .. } => id,
            Self::UnOp { id, .. } => id,
            Self::MLoad { id, .. } => id,
            Self::MStore { id, .. } => id,
            Self::MStore8 { id, .. } => id,
            Self::SLoad { id, .. } => id,
            Self::SStore { id, .. } => id,
            Self::CalldataLoad { id, .. } => id,
            Self::CalldataSize { id, .. } => id,
            Self::Origin { id, .. } => id,
            Self::Caller { id, .. } => id,
            Self::CallValue { id, .. } => id,
            Self::SelfAddress { id, .. } => id,
            Self::BlockNumber { id, .. } => id,
            Self::Timestamp { id, .. } => id,
            Self::ChainId { id, .. } => id,
            Self::Balance { id, .. } => id,
            Self::ExtCodeSize { id, .. } => id,
            Self::Sha3 { id, .. } => id,
            Self::Jump { id, .. } => id,
            Self::JumpI { id, .. } => id,
            Self::Phi { id, .. } => id,
            Self::Call { id, .. } => id,
            Self::Return { id, .. } => id,
            Self::Revert { id, .. } => id,
            Self::Stop { id, .. } => id,
            Self::Invalid { id, .. } => id,
            Self::Log { id, .. } => id,
            Self::Assign { id, .. } => id,
            Self::Unmodelled { id, .. } => id,
        }
    }

    /// All registers *defined* (written) by this statement.
    pub fn defs(&self) -> Vec<&Reg> {
        match self {
            Self::Const { dst, .. } => vec![dst],
            Self::BinOp { dst, .. } => vec![dst],
            Self::UnOp { dst, .. } => vec![dst],
            Self::MLoad { dst, .. } => vec![dst],
            Self::SLoad { dst, .. } => vec![dst],
            Self::CalldataLoad { dst, .. } => vec![dst],
            Self::CalldataSize { dst, .. } => vec![dst],
            Self::Origin { dst, .. } => vec![dst],
            Self::Caller { dst, .. } => vec![dst],
            Self::CallValue { dst, .. } => vec![dst],
            Self::SelfAddress { dst, .. } => vec![dst],
            Self::BlockNumber { dst, .. } => vec![dst],
            Self::Timestamp { dst, .. } => vec![dst],
            Self::ChainId { dst, .. } => vec![dst],
            Self::Balance { dst, .. } => vec![dst],
            Self::ExtCodeSize { dst, .. } => vec![dst],
            Self::Sha3 { dst, .. } => vec![dst],
            Self::Call { success, .. } => vec![success],
            Self::Phi { dst, .. } => vec![dst],
            Self::Assign { dst, .. } => vec![dst],
            Self::Unmodelled { defs, .. } => defs.iter().collect(),
            // Void statements
            Self::MStore { .. }
            | Self::MStore8 { .. }
            | Self::SStore { .. }
            | Self::Jump { .. }
            | Self::JumpI { .. }
            | Self::Return { .. }
            | Self::Revert { .. }
            | Self::Stop { .. }
            | Self::Invalid { .. }
            | Self::Log { .. } => vec![],
        }
    }

    /// All `Operand`s *used* (read) by this statement.
    pub fn uses(&self) -> Vec<&Operand> {
        match self {
            Self::BinOp { lhs, rhs, .. } => vec![lhs, rhs],
            Self::UnOp { src, .. } => vec![src],
            Self::MLoad { offset, .. } => vec![offset],
            Self::MStore { offset, val, .. } => vec![offset, val],
            Self::MStore8 { offset, val, .. } => vec![offset, val],
            Self::SLoad { slot, .. } => vec![slot],
            Self::SStore { slot, val, .. } => vec![slot, val],
            Self::CalldataLoad { offset, .. } => vec![offset],
            Self::Balance { addr, .. } => vec![addr],
            Self::ExtCodeSize { addr, .. } => vec![addr],
            Self::Sha3 { offset, size, .. } => vec![offset, size],
            Self::Jump { target, .. } => vec![target],
            Self::JumpI {
                target, condition, ..
            } => vec![target, condition],
            Self::Phi { sources, .. } => sources.iter().collect(),
            Self::Call {
                gas,
                addr,
                value,
                args_offset,
                args_size,
                ret_offset,
                ret_size,
                ..
            } => vec![
                gas,
                addr,
                value,
                args_offset,
                args_size,
                ret_offset,
                ret_size,
            ],
            Self::Return { offset, size, .. } => vec![offset, size],
            Self::Revert { offset, size, .. } => vec![offset, size],
            Self::Assign { src, .. } => vec![src],
            Self::Log {
                offset,
                size,
                topics,
                ..
            } => {
                let mut v: Vec<&Operand> = vec![offset, size];
                v.extend(topics.iter());
                v
            }
            Self::Unmodelled { uses, .. } => uses.iter().collect(),
            // No operand uses
            Self::Const { .. }
            | Self::CalldataSize { .. }
            | Self::Origin { .. }
            | Self::Caller { .. }
            | Self::CallValue { .. }
            | Self::SelfAddress { .. }
            | Self::BlockNumber { .. }
            | Self::Timestamp { .. }
            | Self::ChainId { .. }
            | Self::Stop { .. }
            | Self::Invalid { .. } => vec![],
        }
    }

    /// True iff this is an external CALL statement (the target of
    /// vulnerability detection).
    pub fn is_call(&self) -> bool {
        matches!(self, Self::Call { .. })
    }

    /// True iff this is a CALLDATALOAD statement (taint source).
    pub fn is_calldata_load(&self) -> bool {
        matches!(self, Self::CalldataLoad { .. })
    }

    /// True iff this statement terminates a basic block.
    pub fn is_terminator(&self) -> bool {
        matches!(
            self,
            Self::Jump { .. }
                | Self::JumpI { .. }
                | Self::Return { .. }
                | Self::Revert { .. }
                | Self::Stop { .. }
                | Self::Invalid { .. }
        )
    }
}

impl std::fmt::Display for TacStmt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Const { id, dst, val } => write!(f, "{id}: {dst} = 0x{val:x}"),
            Self::BinOp {
                id,
                op,
                dst,
                lhs,
                rhs,
            } => write!(f, "{id}: {dst} = {lhs} {op:?} {rhs}"),
            Self::UnOp { id, op, dst, src } => write!(f, "{id}: {dst} = {op:?}({src})"),
            Self::MLoad { id, dst, offset } => write!(f, "{id}: {dst} = mem[{offset}]"),
            Self::MStore { id, offset, val } => write!(f, "{id}: mem[{offset}] = {val}"),
            Self::SLoad { id, dst, slot } => write!(f, "{id}: {dst} = storage[{slot}]"),
            Self::SStore { id, slot, val } => write!(f, "{id}: storage[{slot}] = {val}"),
            Self::CalldataLoad { id, dst, offset } => write!(f, "{id}: {dst} = calldata[{offset}]"),
            Self::CalldataSize { id, dst } => write!(f, "{id}: {dst} = calldatasize"),
            Self::Origin { id, dst } => write!(f, "{id}: {dst} = origin"),
            Self::Caller { id, dst } => write!(f, "{id}: {dst} = caller"),
            Self::CallValue { id, dst } => write!(f, "{id}: {dst} = callvalue"),
            Self::Call {
                id,
                kind,
                success,
                addr,
                args_offset,
                args_size,
                ..
            } => write!(
                f,
                "{id}: {success} = {kind:?}({addr}, cd[{args_offset}..+{args_size}])"
            ),
            Self::Jump { id, target } => write!(f, "{id}: jump {target}"),
            Self::JumpI {
                id,
                target,
                condition,
            } => write!(f, "{id}: jumpi {target} if {condition}"),
            Self::Return { id, offset, size } => write!(f, "{id}: return mem[{offset}..+{size}]"),
            Self::Revert { id, offset, size } => write!(f, "{id}: revert mem[{offset}..+{size}]"),
            Self::Stop { id } => write!(f, "{id}: stop"),
            Self::Assign { id, dst, src } => write!(f, "{id}: {dst} = {src}"),
            Self::Phi { id, dst, sources } => write!(f, "{id}: {dst} = phi({sources:?})"),
            other => write!(f, "{}: <{other:?}>", other.id()),
        }
    }
}

// ---------------------------------------------------------------------------
// TAC Basic Block
// ---------------------------------------------------------------------------

/// A basic block in TAC form: a sequence of `TacStmt`s with a unique entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TacBlock {
    /// Entry PC (same as the source `BasicBlock::id`).
    pub id: Pc,
    pub stmts: Vec<TacStmt>,
}

impl TacBlock {
    pub fn new(id: Pc) -> Self {
        Self {
            id,
            stmts: Vec::new(),
        }
    }

    /// All CALL statements in this block.
    pub fn calls(&self) -> impl Iterator<Item = &TacStmt> {
        self.stmts.iter().filter(|s| s.is_call())
    }

    /// True iff the block contains at least one external CALL.
    pub fn has_call(&self) -> bool {
        self.stmts.iter().any(|s| s.is_call())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(pc: usize) -> Reg {
        Reg::new(pc, 0)
    }

    fn op_reg(pc: usize) -> Operand {
        Operand::Reg(reg(pc))
    }

    // ── Reg display ──────────────────────────────────────────────────────────

    #[test]
    fn reg_display() {
        let r = Reg::new(0x1a3, 0);
        assert_eq!(format!("{r}"), "v419_0");
    }

    // ── Operand helpers ──────────────────────────────────────────────────────

    #[test]
    fn operand_const_helpers() {
        let o = Operand::konst(42);
        assert!(o.is_const());
        assert_eq!(o.as_const(), Some(U256::from(42u64)));
    }

    #[test]
    fn operand_reg_is_not_const() {
        let o = op_reg(0x10);
        assert!(!o.is_const());
        assert_eq!(o.as_const(), None);
    }

    // ── StmtId ───────────────────────────────────────────────────────────────

    #[test]
    fn stmt_id_from_pc() {
        let id = StmtId::from_pc(0x1a3);
        assert_eq!(id.0, "0x1a3");
    }

    #[test]
    fn stmt_id_merged() {
        let id = StmtId::merged(0x10, 0x20);
        assert_eq!(id.0, "0x10_0x20");
    }

    // ── defs / uses ──────────────────────────────────────────────────────────

    #[test]
    fn const_stmt_defs_one_reg() {
        let s = TacStmt::Const {
            id: StmtId::from_pc(0),
            dst: reg(0),
            val: U256::from(5u64),
        };
        assert_eq!(s.defs().len(), 1);
        assert!(s.uses().is_empty());
    }

    #[test]
    fn binop_defs_and_uses() {
        let s = TacStmt::BinOp {
            id: StmtId::from_pc(1),
            op: BinOp::Add,
            dst: reg(1),
            lhs: op_reg(0),
            rhs: Operand::konst(1),
        };
        assert_eq!(s.defs().len(), 1);
        assert_eq!(s.uses().len(), 2);
    }

    #[test]
    fn mstore_no_defs() {
        let s = TacStmt::MStore {
            id: StmtId::from_pc(2),
            offset: Operand::konst(0x40),
            val: op_reg(0),
        };
        assert!(s.defs().is_empty());
        assert_eq!(s.uses().len(), 2);
    }

    #[test]
    fn call_stmt_defs_success_reg() {
        let s = TacStmt::Call {
            id: StmtId::from_pc(0x100),
            kind: CallKind::Call,
            success: reg(0x100),
            gas: Operand::konst(0xffff),
            addr: op_reg(0x10),
            value: Operand::konst(0),
            args_offset: op_reg(0x20),
            args_size: Operand::konst(68),
            ret_offset: Operand::konst(0),
            ret_size: Operand::konst(0),
        };
        assert!(s.is_call());
        assert_eq!(s.defs().len(), 1);
        assert_eq!(s.uses().len(), 7);
    }

    #[test]
    fn stop_is_terminator() {
        let s = TacStmt::Stop {
            id: StmtId::from_pc(0),
        };
        assert!(s.is_terminator());
        assert!(s.defs().is_empty());
        assert!(s.uses().is_empty());
    }

    #[test]
    fn phi_defs_one_uses_sources() {
        let s = TacStmt::Phi {
            id: StmtId::from_pc(0x50),
            dst: reg(0x50),
            sources: vec![op_reg(0x10), op_reg(0x20)],
        };
        assert_eq!(s.defs().len(), 1);
        assert_eq!(s.uses().len(), 2);
    }

    // ── TacBlock helpers ─────────────────────────────────────────────────────

    #[test]
    fn tac_block_has_call() {
        let mut b = TacBlock::new(0);
        assert!(!b.has_call());

        b.stmts.push(TacStmt::Call {
            id: StmtId::from_pc(0),
            kind: CallKind::Call,
            success: reg(0),
            gas: Operand::konst(0xffff),
            addr: op_reg(1),
            value: Operand::konst(0),
            args_offset: Operand::konst(0),
            args_size: Operand::konst(0),
            ret_offset: Operand::konst(0),
            ret_size: Operand::konst(0),
        });

        assert!(b.has_call());
        assert_eq!(b.calls().count(), 1);
    }
}
