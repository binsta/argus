//! High-level chain interaction helpers built on top of [`Provider`].
//!
//! This module provides two categories of helpers:
//!
//! **Bytecode fetching** — [`fetch_contract_bytecode`] retrieves and
//! validates the deployed bytecode of a contract at a specific block,
//! returning an error if the address is not a contract.
//!
//! **Token balance queries** — [`fetch_token_balance`] calls the ERC-20
//! `balanceOf(address)` function via `eth_call` to determine how many
//! tokens a contract holds, which is used by the exploit generator to
//! set the transfer amount to the maximum possible value.
#![allow(unused_imports, unused_variables)]
use ruint::aliases::U256;
use tracing::{debug, instrument};

use argus_common::constants::SENSITIVE_TOKENS;
use argus_common::error::{ArgusError, ArgusResult};
use argus_common::types::Address;

use crate::provider::Provider;

// ---------------------------------------------------------------------------
// ERC-20 balanceOf ABI encoding
// ---------------------------------------------------------------------------

/// ABI-encode a `balanceOf(address)` call for `owner`.
///
/// Layout: `selector (4 bytes) | address (32 bytes, left-padded with zeros)`
fn encode_balance_of(owner: &str) -> String {
    // balanceOf(address) selector = keccak256("balanceOf(address)")[0..4]
    // = 0x70a08231
    let selector = "70a08231";

    // Normalise owner address to 40 hex chars (no 0x prefix).
    let owner_stripped = owner.strip_prefix("0x").unwrap_or(owner);
    // Left-pad to 64 hex chars (32 bytes).
    let padded = format!("{owner_stripped:0>64}");

    format!("0x{selector}{padded}")
}

/// Decode the 32-byte big-endian return value of `balanceOf` into a `U256`.
fn decode_balance(data: &[u8]) -> U256 {
    if data.len() < 32 {
        return U256::ZERO;
    }
    let bytes: [u8; 32] = data[..32].try_into().unwrap_or([0u8; 32]);
    U256::from_be_bytes(bytes)
}

// ---------------------------------------------------------------------------
// Bytecode fetching
// ---------------------------------------------------------------------------

/// Fetch and return the deployed bytecode of `address` at `block`.
///
/// Returns [`ArgusError::ContractNotFound`] if the address has no code
/// (i.e. it is an EOA or has been self-destructed).
pub async fn fetch_contract_bytecode(
    provider: &Provider,
    address: &str,
    block: u64,
) -> ArgusResult<Vec<u8>> {
    let block = provider.resolve_block(block).await?;

    debug!(address, block, "Fetching bytecode");

    let bytecode = provider.get_code(address, block).await?;

    if bytecode.is_empty() {
        return Err(ArgusError::ContractNotFound {
            address: address.to_string(),
            block,
        });
    }

    Ok(bytecode)
}

// ---------------------------------------------------------------------------
// Token balance queries
// ---------------------------------------------------------------------------

/// Query the ERC-20 `balanceOf(contract_address)` for `token` at `block`.
///
/// Returns `U256::ZERO` if the call fails or returns no data (e.g. the
/// token does not implement ERC-20 properly).
pub async fn fetch_token_balance(
    provider: &Provider,
    token_address: &str,
    contract_address: &str,
    block: u64,
) -> ArgusResult<U256> {
    let block = provider.resolve_block(block).await?;
    let calldata = encode_balance_of(contract_address);

    debug!(
        token = token_address,
        owner = contract_address,
        block,
        "Querying token balance"
    );

    let return_data = provider
        .eth_call(token_address, &calldata, block)
        .await
        .unwrap_or_default();

    Ok(decode_balance(&return_data))
}

/// Query balances of all [`SENSITIVE_TOKENS`] held by `contract_address`
/// at `block`.
///
/// Returns a `Vec` of `(token_address_hex, balance)` pairs sorted by
/// balance descending (highest balance first — the exploit generator
/// targets the most valuable token first).
pub async fn fetch_all_token_balances(
    provider: &Provider,
    contract_address: &str,
    block: u64,
) -> ArgusResult<Vec<(String, U256)>> {
    let block = provider.resolve_block(block).await?;
    let mut balances: Vec<(String, U256)> = Vec::new();

    for token in &SENSITIVE_TOKENS {
        let token_hex = token.to_hex();
        let balance = fetch_token_balance(provider, &token_hex, contract_address, block)
            .await
            .unwrap_or(U256::ZERO);

        if balance > U256::ZERO {
            balances.push((token_hex, balance));
        }
    }

    // Sort by balance descending — target the most valuable token first.
    balances.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(balances)
}

// ---------------------------------------------------------------------------
// Block number helpers
// ---------------------------------------------------------------------------

/// Resolve a block reference string (`"latest"` or a decimal / hex number)
/// to a concrete `u64` block number.
///
/// * `"latest"` → calls `eth_blockNumber`.
/// * `"0x..."` → parsed as hex.
/// * Decimal string → parsed as decimal.
pub async fn resolve_block_ref(provider: &Provider, block_ref: &str) -> ArgusResult<u64> {
    match block_ref {
        "latest" => provider.block_number().await,
        s if s.starts_with("0x") => u64::from_str_radix(s.strip_prefix("0x").unwrap(), 16)
            .map_err(|e| ArgusError::RpcError(format!("invalid hex block: {e}"))),
        s => s
            .parse::<u64>()
            .map_err(|e| ArgusError::RpcError(format!("invalid block number: {e}"))),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── encode_balance_of ────────────────────────────────────────────────────

    #[test]
    fn encode_balance_of_correct_selector() {
        let calldata = encode_balance_of("0x9d93da30c9c21d453e28226f7f9009d7aab9afda");
        // Must start with balanceOf selector 0x70a08231.
        assert!(calldata.starts_with("0x70a08231"));
    }

    #[test]
    fn encode_balance_of_pads_address_to_32_bytes() {
        let calldata = encode_balance_of("0x9d93da30c9c21d453e28226f7f9009d7aab9afda");
        // Total = "0x" + 8 (selector) + 64 (address) = 74 chars.
        assert_eq!(calldata.len(), 74);
    }

    #[test]
    fn encode_balance_of_without_prefix() {
        let with = encode_balance_of("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        let without = encode_balance_of("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        assert_eq!(with, without);
    }

    // ── decode_balance ────────────────────────────────────────────────────────

    #[test]
    fn decode_balance_full_32_bytes() {
        // 1 ether = 1e18 = 0xde0b6b3a7640000
        let mut data = [0u8; 32];
        let val: u64 = 1_000_000_000_000_000_000;
        data[24..].copy_from_slice(&val.to_be_bytes());
        let result = decode_balance(&data);
        assert_eq!(result, U256::from(val));
    }

    #[test]
    fn decode_balance_zero() {
        let data = [0u8; 32];
        assert_eq!(decode_balance(&data), U256::ZERO);
    }

    #[test]
    fn decode_balance_too_short_returns_zero() {
        let data = [0xffu8; 4]; // only 4 bytes
        assert_eq!(decode_balance(&data), U256::ZERO);
    }

    #[test]
    fn decode_balance_empty_returns_zero() {
        assert_eq!(decode_balance(&[]), U256::ZERO);
    }

    // ── resolve_block_ref ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn resolve_block_ref_decimal() {
        let p = Provider::new("http://localhost:8545").unwrap();
        let block = resolve_block_ref(&p, "20000000").await.unwrap();
        assert_eq!(block, 20_000_000);
    }

    #[tokio::test]
    async fn resolve_block_ref_hex() {
        let p = Provider::new("http://localhost:8545").unwrap();
        let block = resolve_block_ref(&p, "0x1312d00").await.unwrap();
        assert_eq!(block, 20_000_000);
    }

    #[tokio::test]
    async fn resolve_block_ref_invalid_errors() {
        let p = Provider::new("http://localhost:8545").unwrap();
        let res = resolve_block_ref(&p, "not_a_number").await;
        assert!(res.is_err());
    }

    // ── fetch_contract_bytecode returns error for empty code ──────────────────

    #[test]
    fn empty_bytecode_triggers_contract_not_found() {
        // Simulate the check logic without a live node.
        let bytecode: Vec<u8> = vec![];
        let result: ArgusResult<Vec<u8>> = if bytecode.is_empty() {
            Err(ArgusError::ContractNotFound {
                address: "0xdead".into(),
                block: 1,
            })
        } else {
            Ok(bytecode)
        };
        assert!(matches!(result, Err(ArgusError::ContractNotFound { .. })));
    }

    // ── sensitive tokens list is non-empty ────────────────────────────────────

    #[test]
    fn sensitive_tokens_non_empty() {
        assert!(!SENSITIVE_TOKENS.is_empty());
    }

    // ── balances sorted descending ────────────────────────────────────────────

    #[test]
    fn balance_sort_descending() {
        let mut balances: Vec<(String, U256)> = vec![
            ("0xtoken1".into(), U256::from(100u64)),
            ("0xtoken2".into(), U256::from(500u64)),
            ("0xtoken3".into(), U256::from(200u64)),
        ];
        balances.sort_by(|a, b| b.1.cmp(&a.1));
        assert_eq!(balances[0].1, U256::from(500u64));
        assert_eq!(balances[1].1, U256::from(200u64));
        assert_eq!(balances[2].1, U256::from(100u64));
    }
}
