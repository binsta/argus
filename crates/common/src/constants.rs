use crate::types::{Address, Selector};

// ---------------------------------------------------------------------------
// EVM limits
// ---------------------------------------------------------------------------

/// Maximum deployed bytecode size in bytes (EIP-170).
pub const MAX_BYTECODE_SIZE: usize = 24_576;

/// Maximum calldata size we allow during symbolic execution.
pub const MAX_CALLDATA_SIZE: usize = 1_024;

/// The branch table is injected at this fixed offset in the patched bytecode
/// (mirrors SKANF's choice of 0xe000).
pub const BRANCH_TABLE_OFFSET: usize = 0xe000;

/// Intermediate gadget block offset (clean-up jumps after branch table match).
pub const BRANCH_TABLE_GADGET_OFFSET: usize = 0xf000;

/// Maximum number of branch-table visits allowed per execution path before
/// the path limiter prunes the state (prevents cyclic exploration).
pub const MAX_BRANCH_TABLE_VISITS: usize = 2;

// ---------------------------------------------------------------------------
// Symbolic execution limits
// ---------------------------------------------------------------------------

/// Default per-contract analysis timeout in seconds.
pub const DEFAULT_ANALYSIS_TIMEOUT_SECS: u64 = 600; // 10 minutes

/// Solver timeout per query in seconds.
pub const SOLVER_TIMEOUT_SECS: u64 = 120;

/// Maximum number of active states in the SimManager before we abort.
pub const MAX_ACTIVE_STATES: usize = 100_000;

/// Maximum SHA3 input size we attempt to concretise symbolically.
pub const MAX_SHA3_SIZE: usize = 300;

// ---------------------------------------------------------------------------
// Well-known ERC-20 token addresses (Ethereum mainnet)
// ---------------------------------------------------------------------------

/// Wrapped Ether
pub const WETH: Address = Address([
    0xC0, 0x2a, 0xaA, 0x39, 0xb2, 0x23, 0xFE, 0x8D, 0x0A, 0x0e, 0x5C, 0x4F, 0x27, 0xeA, 0xD9, 0x08,
    0x3C, 0x75, 0x6C, 0xc2,
]);

/// Tether USD
pub const USDT: Address = Address([
    0xdA, 0xC1, 0x7F, 0x95, 0x8D, 0x2e, 0xe5, 0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45, 0x97, 0xC1,
    0x3D, 0x83, 0x1e, 0xc7,
]);

/// USD Coin
pub const USDC: Address = Address([
    0xA0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1, 0x9D, 0x4a, 0x2e, 0x9E, 0xb0, 0xcE,
    0x36, 0x06, 0xeB, 0x48,
]);

/// Wrapped Bitcoin
pub const WBTC: Address = Address([
    0x22, 0x60, 0xFA, 0xC5, 0xE5, 0x54, 0x2a, 0x77, 0x3A, 0xa4, 0x4f, 0xBC, 0xfe, 0xDf, 0x7C, 0x19,
    0x3b, 0xc2, 0xC5, 0x99,
]);

/// Dai Stablecoin
pub const DAI: Address = Address([
    0x6B, 0x17, 0x54, 0x74, 0xE8, 0x90, 0x94, 0xC4, 0x4D, 0xa9, 0x8b, 0x95, 0x4E, 0xed, 0xeA, 0xC4,
    0x95, 0x27, 0x1d, 0x0F,
]);

/// Uniswap governance token
pub const UNI: Address = Address([
    0x1f, 0x98, 0x40, 0xa8, 0x5d, 0x5a, 0xF5, 0xbf, 0x1D, 0x17, 0x62, 0xF9, 0x25, 0xBD, 0xAD, 0xdC,
    0x42, 0x01, 0xF9, 0x84,
]);

/// Chainlink token
pub const LINK: Address = Address([
    0x51, 0x49, 0x10, 0x77, 0x1A, 0xF9, 0xCa, 0x65, 0x6a, 0xf8, 0x40, 0xdf, 0xf8, 0x3E, 0x82, 0x64,
    0xEc, 0xF9, 0x86, 0xCA,
]);

/// All seven major ERC-20 tokens tracked for loss estimation
/// (mirrors the paper's Table 1).
pub const SENSITIVE_TOKENS: [Address; 7] = [WETH, USDT, USDC, WBTC, DAI, UNI, LINK];

// ---------------------------------------------------------------------------
// Well-known ERC-20 event topic hashes
// ---------------------------------------------------------------------------

/// keccak256("Transfer(address,address,uint256)")
pub const TRANSFER_TOPIC: [u8; 32] = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];

/// keccak256("Approval(address,address,uint256)")
pub const APPROVAL_TOPIC: [u8; 32] = [
    0x8c, 0x5b, 0xe1, 0xe5, 0xeb, 0xec, 0x7d, 0x5b, 0xd1, 0x4f, 0x71, 0x42, 0x7d, 0x1e, 0x84, 0xf3,
    0xdd, 0x03, 0x14, 0xc0, 0xf7, 0xb2, 0x29, 0x1e, 0x5b, 0x20, 0x0a, 0xc8, 0xc7, 0xc3, 0xb9, 0x25,
];

// ---------------------------------------------------------------------------
// Well-known ABI selectors
// ---------------------------------------------------------------------------

/// ERC-20 `transfer(address,uint256)`
pub const SELECTOR_TRANSFER: Selector = Selector::TRANSFER;

/// ERC-20 `transferFrom(address,address,uint256)`
pub const SELECTOR_TRANSFER_FROM: Selector = Selector::TRANSFER_FROM;

/// ERC-20 `approve(address,uint256)`
pub const SELECTOR_APPROVE: Selector = Selector::APPROVE;

/// All sensitive selectors checked by the vulnerability oracle.
pub const SENSITIVE_SELECTORS: [Selector; 3] =
    [SELECTOR_TRANSFER, SELECTOR_TRANSFER_FROM, SELECTOR_APPROVE];

// ---------------------------------------------------------------------------
// Test / adversary addresses
// ---------------------------------------------------------------------------

/// Default adversary / test sender address used during analysis
/// (mirrors SKANF's TEST_SENDER constant).
pub const TEST_SENDER: Address = Address([
    0x9d, 0x93, 0xda, 0x30, 0xc9, 0xc2, 0x1d, 0x45, 0x3e, 0x28, 0x22, 0x6f, 0x7f, 0x90, 0x09, 0xd7,
    0xaa, 0xb9, 0xaf, 0xda,
]);
