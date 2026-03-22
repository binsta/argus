//! Seed input extraction from historical on-chain transactions.
//!
//! Fetches the trace of a transaction via `trace_replayTransaction` and
//! extracts every internal CALL directed at the target contract.  Each
//! call becomes a [`ConcreteCall`] seed that the concolic executor uses
//! to pre-fill calldata, dramatically reducing the symbolic search space.
//!
//! # Why historical transactions?
//!
//! Real transactions represent paths that the contract actually executes
//! in production.  Using them as seeds means the concolic executor
//! explores those same paths first — exactly the paths most likely to
//! reach asset-management CALL instructions.
//!
//! # Data source
//!
//! We rely on the `trace_replayTransaction` RPC method (available on
//! archive nodes running Erigon, Nethermind, or Reth with tracing enabled).
//! Each trace entry exposes `from`, `to`, `input`, and `value` fields.
#![allow(unused_imports, unused_variables)]
#[allow(dead_code)]
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use argus_chain::provider::Provider;
use argus_common::error::{ArgusError, ArgusResult};

// ---------------------------------------------------------------------------
// ConcreteCall
// ---------------------------------------------------------------------------

/// One concrete external call extracted from a historical transaction trace.
///
/// Used as a seed input for the concolic executor:
/// * `calldata` pre-fills the symbolic calldata array with known bytes.
/// * `origin` and `caller` override the default adversary addresses so the
///   symbolic engine explores paths that were actually reachable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcreteCall {
    /// `tx.origin` — the EOA that initiated the outer transaction.
    pub origin: String,
    /// `msg.sender` — the immediate caller of this internal call.
    pub caller: String,
    /// Target contract address (checksummed hex).
    pub to_addr: String,
    /// Raw calldata bytes as a `0x`-prefixed hex string.
    pub calldata: String,
    /// ETH value transferred (hex string).
    pub value: String,
    /// Block number at which the transaction was mined.
    pub block_number: u64,
}

impl ConcreteCall {
    /// Decode `calldata` as raw bytes.
    ///
    /// Returns an empty `Vec` if the hex string is malformed.
    pub fn calldata_bytes(&self) -> Vec<u8> {
        let s = self.calldata.strip_prefix("0x").unwrap_or(&self.calldata);
        hex::decode(s).unwrap_or_default()
    }

    /// Return the 4-byte function selector, if calldata is long enough.
    pub fn selector(&self) -> Option<[u8; 4]> {
        let bytes = self.calldata_bytes();
        if bytes.len() >= 4 {
            Some([bytes[0], bytes[1], bytes[2], bytes[3]])
        } else {
            None
        }
    }

    /// True iff calldata is non-empty (filters out plain ETH transfers).
    pub fn has_calldata(&self) -> bool {
        self.calldata_bytes().len() > 0
    }
}

// ---------------------------------------------------------------------------
// Raw RPC types
// ---------------------------------------------------------------------------

/// Raw JSON structure returned by `trace_replayTransaction`.
#[derive(Debug, Deserialize)]
struct TraceReplayResult {
    result: TraceReplayInner,
}

#[derive(Debug, Deserialize)]
struct TraceReplayInner {
    trace: Vec<TraceEntry>,
}

/// One entry in the flat trace list.
#[derive(Debug, Deserialize)]
struct TraceEntry {
    #[serde(rename = "type")]
    kind: String,
    action: TraceAction,
}

/// The `action` field of a trace entry.
#[derive(Debug, Deserialize)]
struct TraceAction {
    #[serde(rename = "callType")]
    call_type: Option<String>,
    from: Option<String>,
    to: Option<String>,
    input: Option<String>,
    value: Option<String>,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Extract [`ConcreteCall`] seeds from the trace of `tx_hash`.
///
/// Only internal calls that:
/// 1. Are of type `call` (not `create` or `suicide`).
/// 2. Have `callType == "call"` (not `delegatecall` or `staticcall`).
/// 3. Are directed **to** `contract_addr`.
/// 4. Carry non-empty calldata.
///
/// are returned.  The list is sorted by calldata length (shorter first) to
/// match SKANF's original ordering heuristic — shorter calldata tends to
/// exercise simpler code paths and produces faster symbolic execution.
pub async fn extract_seeds(
    provider: &Provider,
    tx_hash: &str,
    contract_addr: &str,
) -> ArgusResult<Vec<ConcreteCall>> {
    // ── Fetch transaction metadata ────────────────────────────────────────────
    let tx =
        provider
            .get_transaction(tx_hash)
            .await
            .map_err(|e| ArgusError::SeedExtractionError {
                tx_hash: tx_hash.to_string(),
                reason: e.to_string(),
            })?;

    let origin = tx.from.clone();
    let block_number = tx.block_number;

    // ── Replay the transaction to get the call trace ──────────────────────────
    let trace_result: serde_json::Value = provider
        .trace_replay_transaction(tx_hash)
        .await
        .map_err(|e| ArgusError::SeedExtractionError {
            tx_hash: tx_hash.to_string(),
            reason: e.to_string(),
        })?;

    // ── Parse trace entries ───────────────────────────────────────────────────
    let trace_array = match trace_result
        .get("result")
        .and_then(|r| r.get("trace"))
        .and_then(|t| t.as_array())
    {
        Some(arr) => arr.clone(),
        None => {
            warn!(
                tx = tx_hash,
                "trace_replayTransaction returned no trace array"
            );
            return Ok(vec![]);
        }
    };

    let target = normalise_addr(contract_addr);
    let mut seeds: Vec<ConcreteCall> = Vec::new();

    for entry in &trace_array {
        // Only interested in `call` type entries.
        let kind = entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if kind != "call" {
            continue;
        }

        let action = match entry.get("action") {
            Some(a) => a,
            None => continue,
        };

        // Only standard `call` (not delegatecall / staticcall).
        let call_type = action
            .get("callType")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if call_type != "call" {
            continue;
        }

        let to = action
            .get("to")
            .and_then(|v| v.as_str())
            .map(normalise_addr)
            .unwrap_or_default();

        if to != target {
            continue;
        }

        let input = action
            .get("input")
            .and_then(|v| v.as_str())
            .unwrap_or("0x")
            .to_string();

        // Filter out plain ETH transfers (empty calldata).
        if input == "0x" || input.is_empty() {
            continue;
        }

        let from = action
            .get("from")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let value = action
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("0x0")
            .to_string();

        debug!(
            tx      = tx_hash,
            from    = %from,
            to      = %to,
            input   = %&input[..input.len().min(18)],
            "seed extracted"
        );

        seeds.push(ConcreteCall {
            origin: origin.clone(),
            caller: from,
            to_addr: to,
            calldata: input,
            value,
            block_number,
        });
    }

    if seeds.is_empty() {
        warn!(
            tx = tx_hash,
            contract = contract_addr,
            "no qualifying internal calls found in trace"
        );
    }

    // Sort by calldata length ascending (shorter = simpler path first).
    seeds.sort_by_key(|s| s.calldata_bytes().len());

    Ok(seeds)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Normalise an Ethereum address to lower-case without `0x` prefix for
/// comparison purposes.
fn normalise_addr(addr: &str) -> String {
    addr.strip_prefix("0x").unwrap_or(addr).to_lowercase()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── ConcreteCall helpers ─────────────────────────────────────────────────

    #[test]
    fn calldata_bytes_decodes_hex() {
        let call = ConcreteCall {
            origin: "0xabc".into(),
            caller: "0xdef".into(),
            to_addr: "0x123".into(),
            calldata: "0xa9059cbb00000000".into(),
            value: "0x0".into(),
            block_number: 1,
        };
        let bytes = call.calldata_bytes();
        assert_eq!(bytes[0], 0xa9);
        assert_eq!(bytes[1], 0x05);
        assert_eq!(bytes[2], 0x9c);
        assert_eq!(bytes[3], 0xbb);
    }

    #[test]
    fn selector_extracts_first_four_bytes() {
        let call = ConcreteCall {
            origin: "0x0".into(),
            caller: "0x0".into(),
            to_addr: "0x0".into(),
            calldata: "0xa9059cbbdeadbeef".into(),
            value: "0x0".into(),
            block_number: 1,
        };
        assert_eq!(call.selector(), Some([0xa9, 0x05, 0x9c, 0xbb]));
    }

    #[test]
    fn selector_none_when_calldata_too_short() {
        let call = ConcreteCall {
            origin: "0x0".into(),
            caller: "0x0".into(),
            to_addr: "0x0".into(),
            calldata: "0xaabb".into(),
            value: "0x0".into(),
            block_number: 1,
        };
        assert_eq!(call.selector(), None);
    }

    #[test]
    fn has_calldata_true_and_false() {
        let with_data = ConcreteCall {
            origin: "0x0".into(),
            caller: "0x0".into(),
            to_addr: "0x0".into(),
            calldata: "0xa9059cbb".into(),
            value: "0x0".into(),
            block_number: 1,
        };
        let empty = ConcreteCall {
            calldata: "0x".into(),
            ..with_data.clone()
        };
        assert!(with_data.has_calldata());
        assert!(!empty.has_calldata());
    }

    #[test]
    fn calldata_bytes_empty_on_invalid_hex() {
        let call = ConcreteCall {
            origin: "0x0".into(),
            caller: "0x0".into(),
            to_addr: "0x0".into(),
            calldata: "0xZZZZ".into(),
            value: "0x0".into(),
            block_number: 1,
        };
        assert!(call.calldata_bytes().is_empty());
    }

    // ── normalise_addr ───────────────────────────────────────────────────────

    #[test]
    fn normalise_strips_prefix_and_lowercases() {
        assert_eq!(normalise_addr("0xABCDEF"), "abcdef");
        assert_eq!(normalise_addr("abcdef"), "abcdef");
        assert_eq!(normalise_addr("0xAbCd"), "abcd");
    }

    // ── sort by calldata length ──────────────────────────────────────────────

    #[test]
    fn seeds_sorted_by_calldata_length() {
        let make = |cd: &str| ConcreteCall {
            origin: "0x0".into(),
            caller: "0x0".into(),
            to_addr: "0x0".into(),
            calldata: cd.into(),
            value: "0x0".into(),
            block_number: 1,
        };

        let mut seeds = vec![
            make("0xa9059cbbdeadbeefdeadbeef"), // 12 bytes
            make("0xa9059cbb"),                 // 4 bytes
            make("0xa9059cbbdeadbeef"),         // 8 bytes
        ];

        seeds.sort_by_key(|s| s.calldata_bytes().len());

        let lengths: Vec<usize> = seeds.iter().map(|s| s.calldata_bytes().len()).collect();
        assert_eq!(lengths, vec![4, 8, 12]);
    }
}
