use ruint::aliases::U256;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

// ---------------------------------------------------------------------------
// EVM word
// ---------------------------------------------------------------------------

/// A 256-bit EVM stack word.  We use `ruint::U256` throughout because it is
/// `Copy`, `const`-constructible, and has fast arithmetic without heap
/// allocation.
pub type EvmWord = U256;

/// Convenience constructor — wraps a `u64` into an `EvmWord`.
pub fn word_from_u64(v: u64) -> EvmWord {
    U256::from(v)
}

/// Convenience constructor — wraps a `u128` into an `EvmWord`.
pub fn word_from_u128(v: u128) -> EvmWord {
    U256::from(v)
}

/// Parse a `0x`-prefixed or bare hex string into an `EvmWord`.
pub fn word_from_hex(s: &str) -> Result<EvmWord, ruint::ParseError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    U256::from_str_radix(s, 16)
}

// ---------------------------------------------------------------------------
// Program counter
// ---------------------------------------------------------------------------

/// A program counter value (byte offset in the bytecode).
pub type Pc = usize;

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

/// A raw 20-byte Ethereum address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub const ZERO: Self = Self([0u8; 20]);

    /// Parse a `0x`-prefixed 40-char hex string.
    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)?;
        if bytes.len() != 20 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Return the address as a lower-case `0x`-prefixed hex string.
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Represent the address as a 256-bit EVM word (zero-padded on the left).
    pub fn as_word(&self) -> EvmWord {
        let mut buf = [0u8; 32];
        buf[12..].copy_from_slice(&self.0);
        U256::from_be_bytes(buf)
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// Raw calldata
// ---------------------------------------------------------------------------

/// EVM calldata as a plain byte vector.
pub type Calldata = Vec<u8>;

/// Parse a `0x`-prefixed or bare hex string into `Calldata`.
pub fn calldata_from_hex(s: &str) -> Result<Calldata, hex::FromHexError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s)
}

// ---------------------------------------------------------------------------
// Function selector
// ---------------------------------------------------------------------------

/// A 4-byte ABI function selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Selector(pub [u8; 4]);

impl Selector {
    /// Known ERC-20 `transfer(address,uint256)` selector.
    pub const TRANSFER: Self = Self([0xa9, 0x05, 0x9c, 0xbb]);

    /// Known ERC-20 `transferFrom(address,address,uint256)` selector.
    pub const TRANSFER_FROM: Self = Self([0x23, 0xb8, 0x72, 0xdd]);

    /// Known ERC-20 `approve(address,uint256)` selector.
    pub const APPROVE: Self = Self([0x09, 0x5e, 0xa7, 0xb3]);

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 4 {
            return None;
        }
        Some(Self([b[0], b[1], b[2], b[3]]))
    }

    pub fn as_u32(&self) -> u32 {
        u32::from_be_bytes(self.0)
    }
}

impl std::fmt::Display for Selector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

// ---------------------------------------------------------------------------
// Block reference
// ---------------------------------------------------------------------------

/// A block number or the "latest" sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockRef {
    Number(u64),
    Latest,
}

impl BlockRef {
    pub fn number(n: u64) -> Self {
        Self::Number(n)
    }

    /// Returns the inner block number, or `u64::MAX` for `Latest`.
    pub fn as_u64(&self) -> u64 {
        match self {
            Self::Number(n) => *n,
            Self::Latest => u64::MAX,
        }
    }
}

impl std::fmt::Display for BlockRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::Latest => write!(f, "latest"),
        }
    }
}

impl std::str::FromStr for BlockRef {
    type Err = std::num::ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "latest" {
            Ok(Self::Latest)
        } else {
            Ok(Self::Number(s.parse()?))
        }
    }
}

// ---------------------------------------------------------------------------
// Byte buffer — stack-allocated for small payloads
// ---------------------------------------------------------------------------

/// A byte buffer that stores up to 32 bytes on the stack before spilling to
/// the heap.  Used for immediate values and short calldatas.
pub type ByteBuf = SmallVec<[u8; 32]>;
