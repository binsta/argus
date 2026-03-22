use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Opcode enum
// ---------------------------------------------------------------------------

#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Opcode {
    // ── Stop / Arithmetic ─────────────────────────────────────────────────
    STOP,
    ADD,
    MUL,
    SUB,
    DIV,
    SDIV,
    MOD,
    SMOD,
    ADDMOD,
    MULMOD,
    EXP,
    SIGNEXTEND,

    // ── Comparison / Bitwise ──────────────────────────────────────────────
    LT,
    GT,
    SLT,
    SGT,
    EQ,
    ISZERO,
    AND,
    OR,
    XOR,
    NOT,
    BYTE,
    SHL,
    SHR,
    SAR,

    // ── SHA3 ──────────────────────────────────────────────────────────────
    SHA3,

    // ── Environment ───────────────────────────────────────────────────────
    ADDRESS,
    BALANCE,
    ORIGIN,
    CALLER,
    CALLVALUE,
    CALLDATALOAD,
    CALLDATASIZE,
    CALLDATACOPY,
    CODESIZE,
    CODECOPY,
    GASPRICE,
    EXTCODESIZE,
    EXTCODECOPY,
    RETURNDATASIZE,
    RETURNDATACOPY,
    EXTCODEHASH,

    // ── Block ─────────────────────────────────────────────────────────────
    BLOCKHASH,
    COINBASE,
    TIMESTAMP,
    NUMBER,
    DIFFICULTY,
    GASLIMIT,
    CHAINID,
    SELFBALANCE,
    BASEFEE,
    BLOBHASH,
    BLOBBASEFEE,

    // ── Memory / Storage / Stack ──────────────────────────────────────────
    POP,
    MLOAD,
    MSTORE,
    MSTORE8,
    SLOAD,
    SSTORE,
    JUMP,
    JUMPI,
    PC,
    MSIZE,
    GAS,
    JUMPDEST,

    // ── Transient storage (EIP-1153) ──────────────────────────────────────
    TLOAD,
    TSTORE,

    // ── Memory copy (EIP-5656) ────────────────────────────────────────────
    MCOPY,

    // ── PUSH ──────────────────────────────────────────────────────────────
    PUSH0,
    PUSH1,
    PUSH2,
    PUSH3,
    PUSH4,
    PUSH5,
    PUSH6,
    PUSH7,
    PUSH8,
    PUSH9,
    PUSH10,
    PUSH11,
    PUSH12,
    PUSH13,
    PUSH14,
    PUSH15,
    PUSH16,
    PUSH17,
    PUSH18,
    PUSH19,
    PUSH20,
    PUSH21,
    PUSH22,
    PUSH23,
    PUSH24,
    PUSH25,
    PUSH26,
    PUSH27,
    PUSH28,
    PUSH29,
    PUSH30,
    PUSH31,
    PUSH32,

    // ── DUP ───────────────────────────────────────────────────────────────
    DUP1,
    DUP2,
    DUP3,
    DUP4,
    DUP5,
    DUP6,
    DUP7,
    DUP8,
    DUP9,
    DUP10,
    DUP11,
    DUP12,
    DUP13,
    DUP14,
    DUP15,
    DUP16,

    // ── SWAP ──────────────────────────────────────────────────────────────
    SWAP1,
    SWAP2,
    SWAP3,
    SWAP4,
    SWAP5,
    SWAP6,
    SWAP7,
    SWAP8,
    SWAP9,
    SWAP10,
    SWAP11,
    SWAP12,
    SWAP13,
    SWAP14,
    SWAP15,
    SWAP16,

    // ── LOG ───────────────────────────────────────────────────────────────
    LOG0,
    LOG1,
    LOG2,
    LOG3,
    LOG4,

    // ── System ────────────────────────────────────────────────────────────
    CREATE,
    CALL,
    CALLCODE,
    RETURN,
    DELEGATECALL,
    CREATE2,
    STATICCALL,
    REVERT,
    INVALID,
    SELFDESTRUCT,

    // ── Unknown data byte ─────────────────────────────────────────────────
    Unknown(u8),
}

impl Opcode {
    /// Decode a single raw byte into its `Opcode` variant.
    pub fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::STOP,
            0x01 => Self::ADD,
            0x02 => Self::MUL,
            0x03 => Self::SUB,
            0x04 => Self::DIV,
            0x05 => Self::SDIV,
            0x06 => Self::MOD,
            0x07 => Self::SMOD,
            0x08 => Self::ADDMOD,
            0x09 => Self::MULMOD,
            0x0a => Self::EXP,
            0x0b => Self::SIGNEXTEND,
            0x10 => Self::LT,
            0x11 => Self::GT,
            0x12 => Self::SLT,
            0x13 => Self::SGT,
            0x14 => Self::EQ,
            0x15 => Self::ISZERO,
            0x16 => Self::AND,
            0x17 => Self::OR,
            0x18 => Self::XOR,
            0x19 => Self::NOT,
            0x1a => Self::BYTE,
            0x1b => Self::SHL,
            0x1c => Self::SHR,
            0x1d => Self::SAR,
            0x20 => Self::SHA3,
            0x30 => Self::ADDRESS,
            0x31 => Self::BALANCE,
            0x32 => Self::ORIGIN,
            0x33 => Self::CALLER,
            0x34 => Self::CALLVALUE,
            0x35 => Self::CALLDATALOAD,
            0x36 => Self::CALLDATASIZE,
            0x37 => Self::CALLDATACOPY,
            0x38 => Self::CODESIZE,
            0x39 => Self::CODECOPY,
            0x3a => Self::GASPRICE,
            0x3b => Self::EXTCODESIZE,
            0x3c => Self::EXTCODECOPY,
            0x3d => Self::RETURNDATASIZE,
            0x3e => Self::RETURNDATACOPY,
            0x3f => Self::EXTCODEHASH,
            0x40 => Self::BLOCKHASH,
            0x41 => Self::COINBASE,
            0x42 => Self::TIMESTAMP,
            0x43 => Self::NUMBER,
            0x44 => Self::DIFFICULTY,
            0x45 => Self::GASLIMIT,
            0x46 => Self::CHAINID,
            0x47 => Self::SELFBALANCE,
            0x48 => Self::BASEFEE,
            0x49 => Self::BLOBHASH,
            0x4a => Self::BLOBBASEFEE,
            0x50 => Self::POP,
            0x51 => Self::MLOAD,
            0x52 => Self::MSTORE,
            0x53 => Self::MSTORE8,
            0x54 => Self::SLOAD,
            0x55 => Self::SSTORE,
            0x56 => Self::JUMP,
            0x57 => Self::JUMPI,
            0x58 => Self::PC,
            0x59 => Self::MSIZE,
            0x5a => Self::GAS,
            0x5b => Self::JUMPDEST,
            0x5c => Self::TLOAD,
            0x5d => Self::TSTORE,
            0x5e => Self::MCOPY,
            0x5f => Self::PUSH0,
            0x60 => Self::PUSH1,
            0x61 => Self::PUSH2,
            0x62 => Self::PUSH3,
            0x63 => Self::PUSH4,
            0x64 => Self::PUSH5,
            0x65 => Self::PUSH6,
            0x66 => Self::PUSH7,
            0x67 => Self::PUSH8,
            0x68 => Self::PUSH9,
            0x69 => Self::PUSH10,
            0x6a => Self::PUSH11,
            0x6b => Self::PUSH12,
            0x6c => Self::PUSH13,
            0x6d => Self::PUSH14,
            0x6e => Self::PUSH15,
            0x6f => Self::PUSH16,
            0x70 => Self::PUSH17,
            0x71 => Self::PUSH18,
            0x72 => Self::PUSH19,
            0x73 => Self::PUSH20,
            0x74 => Self::PUSH21,
            0x75 => Self::PUSH22,
            0x76 => Self::PUSH23,
            0x77 => Self::PUSH24,
            0x78 => Self::PUSH25,
            0x79 => Self::PUSH26,
            0x7a => Self::PUSH27,
            0x7b => Self::PUSH28,
            0x7c => Self::PUSH29,
            0x7d => Self::PUSH30,
            0x7e => Self::PUSH31,
            0x7f => Self::PUSH32,
            0x80 => Self::DUP1,
            0x81 => Self::DUP2,
            0x82 => Self::DUP3,
            0x83 => Self::DUP4,
            0x84 => Self::DUP5,
            0x85 => Self::DUP6,
            0x86 => Self::DUP7,
            0x87 => Self::DUP8,
            0x88 => Self::DUP9,
            0x89 => Self::DUP10,
            0x8a => Self::DUP11,
            0x8b => Self::DUP12,
            0x8c => Self::DUP13,
            0x8d => Self::DUP14,
            0x8e => Self::DUP15,
            0x8f => Self::DUP16,
            0x90 => Self::SWAP1,
            0x91 => Self::SWAP2,
            0x92 => Self::SWAP3,
            0x93 => Self::SWAP4,
            0x94 => Self::SWAP5,
            0x95 => Self::SWAP6,
            0x96 => Self::SWAP7,
            0x97 => Self::SWAP8,
            0x98 => Self::SWAP9,
            0x99 => Self::SWAP10,
            0x9a => Self::SWAP11,
            0x9b => Self::SWAP12,
            0x9c => Self::SWAP13,
            0x9d => Self::SWAP14,
            0x9e => Self::SWAP15,
            0x9f => Self::SWAP16,
            0xa0 => Self::LOG0,
            0xa1 => Self::LOG1,
            0xa2 => Self::LOG2,
            0xa3 => Self::LOG3,
            0xa4 => Self::LOG4,
            0xf0 => Self::CREATE,
            0xf1 => Self::CALL,
            0xf2 => Self::CALLCODE,
            0xf3 => Self::RETURN,
            0xf4 => Self::DELEGATECALL,
            0xf5 => Self::CREATE2,
            0xfa => Self::STATICCALL,
            0xfd => Self::REVERT,
            0xfe => Self::INVALID,
            0xff => Self::SELFDESTRUCT,
            other => Self::Unknown(other),
        }
    }

    /// Raw byte value of this opcode.
    pub fn to_byte(self) -> u8 {
        match self {
            Self::STOP => 0x00,
            Self::ADD => 0x01,
            Self::MUL => 0x02,
            Self::SUB => 0x03,
            Self::DIV => 0x04,
            Self::SDIV => 0x05,
            Self::MOD => 0x06,
            Self::SMOD => 0x07,
            Self::ADDMOD => 0x08,
            Self::MULMOD => 0x09,
            Self::EXP => 0x0a,
            Self::SIGNEXTEND => 0x0b,
            Self::LT => 0x10,
            Self::GT => 0x11,
            Self::SLT => 0x12,
            Self::SGT => 0x13,
            Self::EQ => 0x14,
            Self::ISZERO => 0x15,
            Self::AND => 0x16,
            Self::OR => 0x17,
            Self::XOR => 0x18,
            Self::NOT => 0x19,
            Self::BYTE => 0x1a,
            Self::SHL => 0x1b,
            Self::SHR => 0x1c,
            Self::SAR => 0x1d,
            Self::SHA3 => 0x20,
            Self::ADDRESS => 0x30,
            Self::BALANCE => 0x31,
            Self::ORIGIN => 0x32,
            Self::CALLER => 0x33,
            Self::CALLVALUE => 0x34,
            Self::CALLDATALOAD => 0x35,
            Self::CALLDATASIZE => 0x36,
            Self::CALLDATACOPY => 0x37,
            Self::CODESIZE => 0x38,
            Self::CODECOPY => 0x39,
            Self::GASPRICE => 0x3a,
            Self::EXTCODESIZE => 0x3b,
            Self::EXTCODECOPY => 0x3c,
            Self::RETURNDATASIZE => 0x3d,
            Self::RETURNDATACOPY => 0x3e,
            Self::EXTCODEHASH => 0x3f,
            Self::BLOCKHASH => 0x40,
            Self::COINBASE => 0x41,
            Self::TIMESTAMP => 0x42,
            Self::NUMBER => 0x43,
            Self::DIFFICULTY => 0x44,
            Self::GASLIMIT => 0x45,
            Self::CHAINID => 0x46,
            Self::SELFBALANCE => 0x47,
            Self::BASEFEE => 0x48,
            Self::BLOBHASH => 0x49,
            Self::BLOBBASEFEE => 0x4a,
            Self::POP => 0x50,
            Self::MLOAD => 0x51,
            Self::MSTORE => 0x52,
            Self::MSTORE8 => 0x53,
            Self::SLOAD => 0x54,
            Self::SSTORE => 0x55,
            Self::JUMP => 0x56,
            Self::JUMPI => 0x57,
            Self::PC => 0x58,
            Self::MSIZE => 0x59,
            Self::GAS => 0x5a,
            Self::JUMPDEST => 0x5b,
            Self::TLOAD => 0x5c,
            Self::TSTORE => 0x5d,
            Self::MCOPY => 0x5e,
            Self::PUSH0 => 0x5f,
            Self::PUSH1 => 0x60,
            Self::PUSH2 => 0x61,
            Self::PUSH3 => 0x62,
            Self::PUSH4 => 0x63,
            Self::PUSH5 => 0x64,
            Self::PUSH6 => 0x65,
            Self::PUSH7 => 0x66,
            Self::PUSH8 => 0x67,
            Self::PUSH9 => 0x68,
            Self::PUSH10 => 0x69,
            Self::PUSH11 => 0x6a,
            Self::PUSH12 => 0x6b,
            Self::PUSH13 => 0x6c,
            Self::PUSH14 => 0x6d,
            Self::PUSH15 => 0x6e,
            Self::PUSH16 => 0x6f,
            Self::PUSH17 => 0x70,
            Self::PUSH18 => 0x71,
            Self::PUSH19 => 0x72,
            Self::PUSH20 => 0x73,
            Self::PUSH21 => 0x74,
            Self::PUSH22 => 0x75,
            Self::PUSH23 => 0x76,
            Self::PUSH24 => 0x77,
            Self::PUSH25 => 0x78,
            Self::PUSH26 => 0x79,
            Self::PUSH27 => 0x7a,
            Self::PUSH28 => 0x7b,
            Self::PUSH29 => 0x7c,
            Self::PUSH30 => 0x7d,
            Self::PUSH31 => 0x7e,
            Self::PUSH32 => 0x7f,
            Self::DUP1 => 0x80,
            Self::DUP2 => 0x81,
            Self::DUP3 => 0x82,
            Self::DUP4 => 0x83,
            Self::DUP5 => 0x84,
            Self::DUP6 => 0x85,
            Self::DUP7 => 0x86,
            Self::DUP8 => 0x87,
            Self::DUP9 => 0x88,
            Self::DUP10 => 0x89,
            Self::DUP11 => 0x8a,
            Self::DUP12 => 0x8b,
            Self::DUP13 => 0x8c,
            Self::DUP14 => 0x8d,
            Self::DUP15 => 0x8e,
            Self::DUP16 => 0x8f,
            Self::SWAP1 => 0x90,
            Self::SWAP2 => 0x91,
            Self::SWAP3 => 0x92,
            Self::SWAP4 => 0x93,
            Self::SWAP5 => 0x94,
            Self::SWAP6 => 0x95,
            Self::SWAP7 => 0x96,
            Self::SWAP8 => 0x97,
            Self::SWAP9 => 0x98,
            Self::SWAP10 => 0x99,
            Self::SWAP11 => 0x9a,
            Self::SWAP12 => 0x9b,
            Self::SWAP13 => 0x9c,
            Self::SWAP14 => 0x9d,
            Self::SWAP15 => 0x9e,
            Self::SWAP16 => 0x9f,
            Self::LOG0 => 0xa0,
            Self::LOG1 => 0xa1,
            Self::LOG2 => 0xa2,
            Self::LOG3 => 0xa3,
            Self::LOG4 => 0xa4,
            Self::CREATE => 0xf0,
            Self::CALL => 0xf1,
            Self::CALLCODE => 0xf2,
            Self::RETURN => 0xf3,
            Self::DELEGATECALL => 0xf4,
            Self::CREATE2 => 0xf5,
            Self::STATICCALL => 0xfa,
            Self::REVERT => 0xfd,
            Self::INVALID => 0xfe,
            Self::SELFDESTRUCT => 0xff,
            Self::Unknown(b) => b,
        }
    }

    /// Number of immediate bytes that follow this opcode in the bytecode
    /// stream.  Only PUSH1–PUSH32 are non-zero.
    pub fn immediate_size(self) -> usize {
        match self {
            Self::PUSH1 => 1,
            Self::PUSH2 => 2,
            Self::PUSH3 => 3,
            Self::PUSH4 => 4,
            Self::PUSH5 => 5,
            Self::PUSH6 => 6,
            Self::PUSH7 => 7,
            Self::PUSH8 => 8,
            Self::PUSH9 => 9,
            Self::PUSH10 => 10,
            Self::PUSH11 => 11,
            Self::PUSH12 => 12,
            Self::PUSH13 => 13,
            Self::PUSH14 => 14,
            Self::PUSH15 => 15,
            Self::PUSH16 => 16,
            Self::PUSH17 => 17,
            Self::PUSH18 => 18,
            Self::PUSH19 => 19,
            Self::PUSH20 => 20,
            Self::PUSH21 => 21,
            Self::PUSH22 => 22,
            Self::PUSH23 => 23,
            Self::PUSH24 => 24,
            Self::PUSH25 => 25,
            Self::PUSH26 => 26,
            Self::PUSH27 => 27,
            Self::PUSH28 => 28,
            Self::PUSH29 => 29,
            Self::PUSH30 => 30,
            Self::PUSH31 => 31,
            Self::PUSH32 => 32,
            _ => 0,
        }
    }

    /// True for JUMP or JUMPI.
    pub fn is_jump(self) -> bool {
        matches!(self, Self::JUMP | Self::JUMPI)
    }

    /// True for JUMPDEST.
    pub fn is_jumpdest(self) -> bool {
        self == Self::JUMPDEST
    }

    /// True if execution cannot fall through past this instruction.
    pub fn is_terminator(self) -> bool {
        matches!(
            self,
            Self::STOP
                | Self::RETURN
                | Self::REVERT
                | Self::INVALID
                | Self::SELFDESTRUCT
                | Self::JUMP
        )
    }

    /// True for CALL, CALLCODE, DELEGATECALL, STATICCALL.
    pub fn is_call(self) -> bool {
        matches!(
            self,
            Self::CALL | Self::CALLCODE | Self::DELEGATECALL | Self::STATICCALL
        )
    }

    /// True for any PUSH variant including PUSH0.
    pub fn is_push(self) -> bool {
        matches!(
            self,
            Self::PUSH0
                | Self::PUSH1
                | Self::PUSH2
                | Self::PUSH3
                | Self::PUSH4
                | Self::PUSH5
                | Self::PUSH6
                | Self::PUSH7
                | Self::PUSH8
                | Self::PUSH9
                | Self::PUSH10
                | Self::PUSH11
                | Self::PUSH12
                | Self::PUSH13
                | Self::PUSH14
                | Self::PUSH15
                | Self::PUSH16
                | Self::PUSH17
                | Self::PUSH18
                | Self::PUSH19
                | Self::PUSH20
                | Self::PUSH21
                | Self::PUSH22
                | Self::PUSH23
                | Self::PUSH24
                | Self::PUSH25
                | Self::PUSH26
                | Self::PUSH27
                | Self::PUSH28
                | Self::PUSH29
                | Self::PUSH30
                | Self::PUSH31
                | Self::PUSH32
        )
    }

    /// Human-readable mnemonic string.
    pub fn mnemonic(self) -> &'static str {
        match self {
            Self::STOP => "STOP",
            Self::ADD => "ADD",
            Self::MUL => "MUL",
            Self::SUB => "SUB",
            Self::DIV => "DIV",
            Self::SDIV => "SDIV",
            Self::MOD => "MOD",
            Self::SMOD => "SMOD",
            Self::ADDMOD => "ADDMOD",
            Self::MULMOD => "MULMOD",
            Self::EXP => "EXP",
            Self::SIGNEXTEND => "SIGNEXTEND",
            Self::LT => "LT",
            Self::GT => "GT",
            Self::SLT => "SLT",
            Self::SGT => "SGT",
            Self::EQ => "EQ",
            Self::ISZERO => "ISZERO",
            Self::AND => "AND",
            Self::OR => "OR",
            Self::XOR => "XOR",
            Self::NOT => "NOT",
            Self::BYTE => "BYTE",
            Self::SHL => "SHL",
            Self::SHR => "SHR",
            Self::SAR => "SAR",
            Self::SHA3 => "SHA3",
            Self::ADDRESS => "ADDRESS",
            Self::BALANCE => "BALANCE",
            Self::ORIGIN => "ORIGIN",
            Self::CALLER => "CALLER",
            Self::CALLVALUE => "CALLVALUE",
            Self::CALLDATALOAD => "CALLDATALOAD",
            Self::CALLDATASIZE => "CALLDATASIZE",
            Self::CALLDATACOPY => "CALLDATACOPY",
            Self::CODESIZE => "CODESIZE",
            Self::CODECOPY => "CODECOPY",
            Self::GASPRICE => "GASPRICE",
            Self::EXTCODESIZE => "EXTCODESIZE",
            Self::EXTCODECOPY => "EXTCODECOPY",
            Self::RETURNDATASIZE => "RETURNDATASIZE",
            Self::RETURNDATACOPY => "RETURNDATACOPY",
            Self::EXTCODEHASH => "EXTCODEHASH",
            Self::BLOCKHASH => "BLOCKHASH",
            Self::COINBASE => "COINBASE",
            Self::TIMESTAMP => "TIMESTAMP",
            Self::NUMBER => "NUMBER",
            Self::DIFFICULTY => "DIFFICULTY",
            Self::GASLIMIT => "GASLIMIT",
            Self::CHAINID => "CHAINID",
            Self::SELFBALANCE => "SELFBALANCE",
            Self::BASEFEE => "BASEFEE",
            Self::BLOBHASH => "BLOBHASH",
            Self::BLOBBASEFEE => "BLOBBASEFEE",
            Self::POP => "POP",
            Self::MLOAD => "MLOAD",
            Self::MSTORE => "MSTORE",
            Self::MSTORE8 => "MSTORE8",
            Self::SLOAD => "SLOAD",
            Self::SSTORE => "SSTORE",
            Self::JUMP => "JUMP",
            Self::JUMPI => "JUMPI",
            Self::PC => "PC",
            Self::MSIZE => "MSIZE",
            Self::GAS => "GAS",
            Self::JUMPDEST => "JUMPDEST",
            Self::TLOAD => "TLOAD",
            Self::TSTORE => "TSTORE",
            Self::MCOPY => "MCOPY",
            Self::PUSH0 => "PUSH0",
            Self::PUSH1 => "PUSH1",
            Self::PUSH2 => "PUSH2",
            Self::PUSH3 => "PUSH3",
            Self::PUSH4 => "PUSH4",
            Self::PUSH5 => "PUSH5",
            Self::PUSH6 => "PUSH6",
            Self::PUSH7 => "PUSH7",
            Self::PUSH8 => "PUSH8",
            Self::PUSH9 => "PUSH9",
            Self::PUSH10 => "PUSH10",
            Self::PUSH11 => "PUSH11",
            Self::PUSH12 => "PUSH12",
            Self::PUSH13 => "PUSH13",
            Self::PUSH14 => "PUSH14",
            Self::PUSH15 => "PUSH15",
            Self::PUSH16 => "PUSH16",
            Self::PUSH17 => "PUSH17",
            Self::PUSH18 => "PUSH18",
            Self::PUSH19 => "PUSH19",
            Self::PUSH20 => "PUSH20",
            Self::PUSH21 => "PUSH21",
            Self::PUSH22 => "PUSH22",
            Self::PUSH23 => "PUSH23",
            Self::PUSH24 => "PUSH24",
            Self::PUSH25 => "PUSH25",
            Self::PUSH26 => "PUSH26",
            Self::PUSH27 => "PUSH27",
            Self::PUSH28 => "PUSH28",
            Self::PUSH29 => "PUSH29",
            Self::PUSH30 => "PUSH30",
            Self::PUSH31 => "PUSH31",
            Self::PUSH32 => "PUSH32",
            Self::DUP1 => "DUP1",
            Self::DUP2 => "DUP2",
            Self::DUP3 => "DUP3",
            Self::DUP4 => "DUP4",
            Self::DUP5 => "DUP5",
            Self::DUP6 => "DUP6",
            Self::DUP7 => "DUP7",
            Self::DUP8 => "DUP8",
            Self::DUP9 => "DUP9",
            Self::DUP10 => "DUP10",
            Self::DUP11 => "DUP11",
            Self::DUP12 => "DUP12",
            Self::DUP13 => "DUP13",
            Self::DUP14 => "DUP14",
            Self::DUP15 => "DUP15",
            Self::DUP16 => "DUP16",
            Self::SWAP1 => "SWAP1",
            Self::SWAP2 => "SWAP2",
            Self::SWAP3 => "SWAP3",
            Self::SWAP4 => "SWAP4",
            Self::SWAP5 => "SWAP5",
            Self::SWAP6 => "SWAP6",
            Self::SWAP7 => "SWAP7",
            Self::SWAP8 => "SWAP8",
            Self::SWAP9 => "SWAP9",
            Self::SWAP10 => "SWAP10",
            Self::SWAP11 => "SWAP11",
            Self::SWAP12 => "SWAP12",
            Self::SWAP13 => "SWAP13",
            Self::SWAP14 => "SWAP14",
            Self::SWAP15 => "SWAP15",
            Self::SWAP16 => "SWAP16",
            Self::LOG0 => "LOG0",
            Self::LOG1 => "LOG1",
            Self::LOG2 => "LOG2",
            Self::LOG3 => "LOG3",
            Self::LOG4 => "LOG4",
            Self::CREATE => "CREATE",
            Self::CALL => "CALL",
            Self::CALLCODE => "CALLCODE",
            Self::RETURN => "RETURN",
            Self::DELEGATECALL => "DELEGATECALL",
            Self::CREATE2 => "CREATE2",
            Self::STATICCALL => "STATICCALL",
            Self::REVERT => "REVERT",
            Self::INVALID => "INVALID",
            Self::SELFDESTRUCT => "SELFDESTRUCT",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

impl std::fmt::Display for Opcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.mnemonic())
    }
}

// ---------------------------------------------------------------------------
// Instruction — a decoded opcode with its PC and immediate bytes
// ---------------------------------------------------------------------------

/// A single decoded EVM instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    /// Byte offset of this instruction in the (original) bytecode.
    pub pc: usize,
    /// The decoded opcode.
    pub opcode: Opcode,
    /// Immediate payload (non-empty only for PUSH1–PUSH32).
    pub immediate: Vec<u8>,
}

impl Instruction {
    /// Total byte length of this instruction (1 opcode byte + immediates).
    pub fn byte_len(&self) -> usize {
        1 + self.immediate.len()
    }

    /// For PUSH instructions: return the immediate as a 32-byte big-endian
    /// array, zero-padded on the left.
    pub fn immediate_as_u256(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let offset = 32usize.saturating_sub(self.immediate.len());
        out[offset..].copy_from_slice(&self.immediate);
        out
    }

    /// Convenience: parse the immediate as a `usize` (safe for jump targets
    /// since contracts are ≤ 24 KB).
    pub fn immediate_as_usize(&self) -> usize {
        let mut val = 0usize;
        for &b in &self.immediate {
            val = (val << 8) | (b as usize);
        }
        val
    }
}

impl std::fmt::Display for Instruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.immediate.is_empty() {
            write!(f, "0x{:04x}: {}", self.pc, self.opcode)
        } else {
            write!(
                f,
                "0x{:04x}: {} 0x{}",
                self.pc,
                self.opcode,
                hex::encode(&self.immediate)
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_defined_opcodes() {
        // Every non-Unknown variant should round-trip through to_byte/from_byte.
        let samples: &[(u8, Opcode)] = &[
            (0x00, Opcode::STOP),
            (0x01, Opcode::ADD),
            (0x56, Opcode::JUMP),
            (0x57, Opcode::JUMPI),
            (0x5b, Opcode::JUMPDEST),
            (0x60, Opcode::PUSH1),
            (0x7f, Opcode::PUSH32),
            (0x80, Opcode::DUP1),
            (0x8f, Opcode::DUP16),
            (0x90, Opcode::SWAP1),
            (0x9f, Opcode::SWAP16),
            (0xf1, Opcode::CALL),
            (0xff, Opcode::SELFDESTRUCT),
        ];
        for &(byte, expected) in samples {
            assert_eq!(Opcode::from_byte(byte), expected);
            assert_eq!(expected.to_byte(), byte);
        }
    }

    #[test]
    fn push_immediate_sizes() {
        for n in 1u8..=32 {
            let op = Opcode::from_byte(0x5f + n);
            assert_eq!(op.immediate_size(), n as usize);
        }
        assert_eq!(Opcode::PUSH0.immediate_size(), 0);
    }

    #[test]
    fn is_terminator() {
        assert!(Opcode::STOP.is_terminator());
        assert!(Opcode::RETURN.is_terminator());
        assert!(Opcode::REVERT.is_terminator());
        assert!(Opcode::JUMP.is_terminator());
        assert!(!Opcode::JUMPI.is_terminator());
        assert!(!Opcode::ADD.is_terminator());
    }

    #[test]
    fn instruction_display() {
        let ins = Instruction {
            pc: 0x0010,
            opcode: Opcode::PUSH2,
            immediate: vec![0x0a, 0x00],
        };
        assert_eq!(format!("{ins}"), "0x0010: PUSH2 0x0a00");
    }
}
