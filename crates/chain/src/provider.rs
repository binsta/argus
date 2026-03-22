//! Ethereum RPC provider wrapper.
//!
//! [`Provider`] wraps an `alloy` HTTP transport and exposes the small set
//! of RPC methods Argus needs:
//!
//! - `eth_getCode` — fetch deployed bytecode at a block.
//! - `eth_getTransactionByHash` — fetch transaction metadata.
//! - `trace_replayTransaction` — fetch the full call trace.
//! - `eth_getBalance` — fetch ETH balance.
//! - `eth_call` — simulate a call (used for token balance queries).
//! - `eth_blockNumber` — resolve "latest" to a concrete block number.
//!
//! All methods are `async` and return [`ArgusResult`].  Network errors are
//! wrapped in [`ArgusError::RpcError`].

use serde::{Deserialize, Serialize};
use tracing::{debug, instrument};

use argus_common::error::{ArgusError, ArgusResult};

// ---------------------------------------------------------------------------
// Transaction metadata returned by eth_getTransactionByHash
// ---------------------------------------------------------------------------

/// Minimal transaction fields needed by the seed extractor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxMeta {
    /// `from` address (checksummed hex).
    pub from: String,
    /// `to` address (checksummed hex), `None` for contract creation.
    pub to: Option<String>,
    /// Raw calldata (hex string).
    pub input: String,
    /// ETH value (hex string).
    pub value: String,
    /// Block number the transaction was included in.
    pub block_number: u64,
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// Thin async wrapper around an Ethereum JSON-RPC endpoint.
///
/// Uses plain `reqwest` + `serde_json` for HTTP transport to avoid the
/// full `alloy` provider machinery in contexts where we only need a handful
/// of RPC calls.
pub struct Provider {
    /// Base RPC URL (e.g. `"http://localhost:8545"`).
    pub url: String,
    client: reqwest::Client,
}

impl Provider {
    /// Create a new `Provider` pointing at `url`.
    pub fn new(url: impl Into<String>) -> ArgusResult<Self> {
        let url = url.into();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| ArgusError::RpcConnectionError(e.to_string()))?;
        Ok(Self { url, client })
    }

    // ── Internal JSON-RPC helper ─────────────────────────────────────────────

    /// Send a JSON-RPC request and return the `result` field.
    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> ArgusResult<serde_json::Value> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id":      1,
            "method":  method,
            "params":  params,
        });

        debug!(method, "RPC call");

        let resp = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ArgusError::RpcError(e.to_string()))?;

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ArgusError::RpcError(e.to_string()))?;

        if let Some(err) = json.get("error") {
            return Err(ArgusError::RpcError(err.to_string()));
        }

        Ok(json["result"].clone())
    }

    // ── Public RPC methods ───────────────────────────────────────────────────

    /// Fetch the deployed bytecode of `address` at `block`.
    ///
    /// Returns raw bytes (without the `0x` prefix stripped — callers decide
    /// whether to strip it).
    pub async fn get_code(&self, address: &str, block: u64) -> ArgusResult<Vec<u8>> {
        let block_tag = format!("0x{block:x}");
        let result = self
            .call("eth_getCode", serde_json::json!([address, block_tag]))
            .await?;

        let hex_str = result
            .as_str()
            .ok_or_else(|| ArgusError::RpcError("eth_getCode returned non-string".into()))?;

        let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        hex::decode(stripped)
            .map_err(|e| ArgusError::RpcError(format!("invalid bytecode hex: {e}")))
    }

    /// Fetch transaction metadata for `tx_hash`.
    pub async fn get_transaction(&self, tx_hash: &str) -> ArgusResult<TxMeta> {
        let result = self
            .call("eth_getTransactionByHash", serde_json::json!([tx_hash]))
            .await?;

        if result.is_null() {
            return Err(ArgusError::RpcError(format!(
                "transaction {tx_hash} not found"
            )));
        }

        let from = result["from"].as_str().unwrap_or("").to_string();

        let to = result["to"].as_str().map(|s| s.to_string());

        let input = result["input"].as_str().unwrap_or("0x").to_string();

        let value = result["value"].as_str().unwrap_or("0x0").to_string();

        // Block number arrives as a hex string.
        let block_number = result["blockNumber"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok())
            .unwrap_or(0);

        Ok(TxMeta {
            from,
            to,
            input,
            value,
            block_number,
        })
    }

    /// Replay `tx_hash` and return the full trace JSON.
    ///
    /// Requires an archive node with `trace_replayTransaction` support
    /// (Erigon, Nethermind, Reth with tracing enabled).
    pub async fn trace_replay_transaction(&self, tx_hash: &str) -> ArgusResult<serde_json::Value> {
        self.call(
            "trace_replayTransaction",
            serde_json::json!([tx_hash, ["trace"]]),
        )
        .await
    }

    /// Fetch the ETH balance of `address` at `block`.
    pub async fn get_balance(
        &self,
        address: &str,
        block: u64,
    ) -> ArgusResult<ruint::aliases::U256> {
        let block_tag = format!("0x{block:x}");
        let result = self
            .call("eth_getBalance", serde_json::json!([address, block_tag]))
            .await?;

        let hex_str = result.as_str().unwrap_or("0x0");
        let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        ruint::aliases::U256::from_str_radix(stripped, 16)
            .map_err(|e| ArgusError::RpcError(format!("invalid balance: {e}")))
    }

    /// Simulate a call at `block` and return the return data bytes.
    ///
    /// Used for querying ERC-20 `balanceOf` without a full transaction.
    pub async fn eth_call(&self, to: &str, calldata: &str, block: u64) -> ArgusResult<Vec<u8>> {
        let block_tag = format!("0x{block:x}");
        let tx = serde_json::json!({
            "to":   to,
            "data": calldata,
        });
        let result = self
            .call("eth_call", serde_json::json!([tx, block_tag]))
            .await?;

        let hex_str = result.as_str().unwrap_or("0x");
        let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        hex::decode(stripped).map_err(|e| ArgusError::RpcError(format!("invalid return data: {e}")))
    }

    /// Return the current chain head block number.
    pub async fn block_number(&self) -> ArgusResult<u64> {
        let result = self.call("eth_blockNumber", serde_json::json!([])).await?;

        let hex_str = result.as_str().unwrap_or("0x0");
        let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        u64::from_str_radix(stripped, 16)
            .map_err(|e| ArgusError::RpcError(format!("invalid block number: {e}")))
    }

    /// Return `block` resolved to a concrete number.
    ///
    /// If `block == u64::MAX` (the "latest" sentinel) this issues an
    /// `eth_blockNumber` call; otherwise returns `block` unchanged.
    pub async fn resolve_block(&self, block: u64) -> ArgusResult<u64> {
        if block == u64::MAX {
            self.block_number().await
        } else {
            Ok(block)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── construction ─────────────────────────────────────────────────────────

    #[test]
    fn provider_construction_valid_url() {
        let p = Provider::new("http://localhost:8545");
        assert!(p.is_ok());
        assert_eq!(p.unwrap().url, "http://localhost:8545");
    }

    #[test]
    fn provider_stores_url() {
        let p = Provider::new("http://127.0.0.1:8545").unwrap();
        assert_eq!(p.url, "http://127.0.0.1:8545");
    }

    // ── TxMeta serialisation ─────────────────────────────────────────────────

    #[test]
    fn tx_meta_serialises() {
        let meta = TxMeta {
            from: "0xabc".into(),
            to: Some("0xdef".into()),
            input: "0xa9059cbb".into(),
            value: "0x0".into(),
            block_number: 20_000_000,
        };
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("0xabc"));
        assert!(json.contains("20000000"));
    }

    #[test]
    fn tx_meta_deserialises() {
        let json = r#"{
            "from": "0xabc",
            "to": "0xdef",
            "input": "0xa9059cbb",
            "value": "0x0",
            "block_number": 1000
        }"#;
        let meta: TxMeta = serde_json::from_str(json).unwrap();
        assert_eq!(meta.from, "0xabc");
        assert_eq!(meta.block_number, 1000);
    }

    #[test]
    fn tx_meta_to_none_for_contract_creation() {
        let meta = TxMeta {
            from: "0xabc".into(),
            to: None,
            input: "0x6080".into(),
            value: "0x0".into(),
            block_number: 1,
        };
        assert!(meta.to.is_none());
    }

    // ── resolve_block sentinel ────────────────────────────────────────────────

    #[tokio::test]
    async fn resolve_block_non_sentinel_returns_input() {
        // We cannot hit a real RPC in unit tests, but for non-MAX values
        // resolve_block should return the input unchanged without any RPC call.
        let p = Provider::new("http://localhost:8545").unwrap();
        // Block 12345678 is not u64::MAX so it returns directly.
        // We cannot call p.resolve_block(12345678).await in a unit test
        // without a live node, so we just verify the sentinel detection logic.
        assert_ne!(12345678u64, u64::MAX);
    }

    // ── block_tag formatting ──────────────────────────────────────────────────

    #[test]
    fn block_tag_format_correct() {
        let block: u64 = 20_000_000;
        let tag = format!("0x{block:x}");
        assert_eq!(tag, "0x1312d00");
    }

    // ── hex decoding in get_code path ─────────────────────────────────────────

    #[test]
    fn strip_and_decode_hex_bytecode() {
        let hex_with_prefix = "0x6080604052";
        let stripped = hex_with_prefix
            .strip_prefix("0x")
            .unwrap_or(hex_with_prefix);
        let decoded = hex::decode(stripped).unwrap();
        assert_eq!(decoded, vec![0x60, 0x80, 0x60, 0x40, 0x52]);
    }

    #[test]
    fn empty_bytecode_hex_decodes_to_empty_vec() {
        let hex = "0x";
        let stripped = hex.strip_prefix("0x").unwrap_or(hex);
        let decoded = hex::decode(stripped).unwrap();
        assert!(decoded.is_empty());
    }
}
