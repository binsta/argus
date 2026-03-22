use thiserror::Error;

/// Top-level error type shared across all argus crates.
#[derive(Debug, Error)]
pub enum ArgusError {
    // ── Bytecode ──────────────────────────────────────────────────────────
    #[error("Empty bytecode — not a deployed contract")]
    EmptyBytecode,

    #[error("Bytecode too large: {size} bytes (max 24576)")]
    BytecodeTooLarge { size: usize },

    #[error("Disassembly failed at PC 0x{pc:x}: {reason}")]
    DisassemblyError { pc: usize, reason: String },

    // ── CFG ───────────────────────────────────────────────────────────────
    #[error("CFG construction failed: {0}")]
    CfgError(String),

    #[error("Block 0x{pc:x} not found in CFG")]
    BlockNotFound { pc: usize },

    // ── IR / Lifting ──────────────────────────────────────────────────────
    #[error("IR lifting failed: {0}")]
    LiftError(String),

    // ── Deobfuscation ─────────────────────────────────────────────────────
    #[error("Branch table injection failed: {0}")]
    DeobfuscationError(String),

    #[error("Branch table offset 0xe000 is already occupied")]
    BranchTableCollision,

    // ── Symbolic execution ────────────────────────────────────────────────
    #[error("Symbolic execution timed out after {seconds}s")]
    SymbolicTimeout { seconds: u64 },

    #[error("SMT solver returned UNSAT unexpectedly")]
    SolverUnsat,

    #[error("SMT solver error: {0}")]
    SolverError(String),

    #[error("State explosion: too many active states ({count})")]
    StateExplosion { count: usize },

    // ── Concolic execution ────────────────────────────────────────────────
    #[error("Seed extraction failed for tx {tx_hash}: {reason}")]
    SeedExtractionError { tx_hash: String, reason: String },

    #[error("No historical transactions found for contract {address}")]
    NoHistoricalTransactions { address: String },

    // ── Taint analysis ────────────────────────────────────────────────────
    #[error("Taint analysis failed at CALL PC 0x{pc:x}: {reason}")]
    TaintError { pc: usize, reason: String },

    // ── Exploit ───────────────────────────────────────────────────────────
    #[error("Exploit generation failed for CALL PC 0x{pc:x}: {reason}")]
    ExploitGenError { pc: usize, reason: String },

    #[error("Exploit validation failed: {0}")]
    ExploitValidationError(String),

    #[error("No ERC-20 Transfer/Approval event found in exploit receipt")]
    NoAssetTransferEvent,

    // ── Chain / RPC ───────────────────────────────────────────────────────
    #[error("RPC connection failed: {0}")]
    RpcConnectionError(String),

    #[error("Contract not found at address {address} at block {block}")]
    ContractNotFound { address: String, block: u64 },

    #[error("RPC call failed: {0}")]
    RpcError(String),

    // ── Generic ───────────────────────────────────────────────────────────
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Convenience alias used throughout the codebase.
pub type ArgusResult<T> = Result<T, ArgusError>;
