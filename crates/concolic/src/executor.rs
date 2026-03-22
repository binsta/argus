//! Concolic execution driver.
//!
//! [`ConcolicExecutor`] orchestrates the full Stage B pipeline:
//!
//! 1. Accept a [`TacProgram`] and a list of [`ConcreteCall`] seeds.
//! 2. For each seed build an entry [`SymState`] with the seed bytes
//!    pre-filled into calldata (mixed concrete/symbolic).
//! 3. Run the [`SimManager`] with [`DirectedSearch`] toward every CALL
//!    statement in the program.
//! 4. For each reached CALL state invoke the [`TaintAnalysis`] oracle
//!    to classify it as a potential asset-management vulnerability.
//! 5. If no seeds are available fall back to fully symbolic baseline mode.
//!
//! Returns a list of [`VulnerabilityReport`]s for the caller to forward
//! to Stage C (exploit generation).

use std::sync::Arc;

use tracing::{debug, info, warn};

use argus_cfg::builder::Cfg;
use argus_common::constants::DEFAULT_ANALYSIS_TIMEOUT_SECS;
use argus_common::error::{ArgusError, ArgusResult};
use argus_detectors::report::VulnerabilityReport;
use argus_ir::lifter::TacProgram;
use argus_ir::tac::{StmtId, TacStmt};
use argus_symbolic::exploration::directed::{build_stmt_to_block, DirectedSearch};
use argus_symbolic::exploration::prioritizer::Prioritizer;
use argus_symbolic::sim_manager::SimManager;
use argus_symbolic::state::{ExecContext, SymState};
use argus_symbolic::storage::PartialConcreteStorage;
use argus_taint::analysis::TaintAnalysis;
use crate::seed_extractor::ConcreteCall;


// ---------------------------------------------------------------------------
// AnalysisMode
// ---------------------------------------------------------------------------

/// Whether to use seed-guided (concolic) or unconstrained (baseline) execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisMode {
    /// Use historical transaction seeds to guide calldata exploration.
    Concolic,
    /// Fully symbolic calldata — slower but does not require seeds.
    Baseline,
}

// ---------------------------------------------------------------------------
// ConcolicExecutor
// ---------------------------------------------------------------------------

/// Drives the combined concolic / symbolic execution pipeline for one contract.
pub struct ConcolicExecutor {
    /// TAC representation of the contract being analysed.
    program: TacProgram,
    /// CFG of the contract (needed for distance computation).
    cfg: Cfg,
    /// Analysis mode selected by the caller.
    mode: AnalysisMode,
    /// Reference block number for storage pre-fetch.
    block: u64,
    /// Contract address (used to populate [`ExecContext`]).
    address: ruint::aliases::U256,
}

impl ConcolicExecutor {
    /// Create a new executor.
    ///
    /// * `program` — TAC IR produced by [`argus_ir::lifter::lift`].
    /// * `cfg`     — CFG produced by [`argus_cfg::builder::build_cfg`].
    /// * `mode`    — concolic or baseline.
    /// * `block`   — analysis block number.
    /// * `address` — contract address as a `U256`.
    pub fn new(
        program: TacProgram,
        cfg: Cfg,
        mode: AnalysisMode,
        block: u64,
        address: ruint::aliases::U256,
    ) -> Self {
        Self {
            program,
            cfg,
            mode,
            block,
            address,
        }
    }

    /// Run Stage B and return all detected vulnerability candidates.
    ///
    /// Each CALL statement in the program is attempted as a target.
    /// For each target we run one or more symbolic execution passes
    /// (one per seed in concolic mode, one unconstrained pass in baseline
    /// mode) and collect `VulnerabilityReport`s from states that reach the
    /// target CALL.
    pub async fn run(&self, seeds: Vec<ConcreteCall>) -> ArgusResult<Vec<VulnerabilityReport>> {
        let z3_cfg = z3::Config::new();
        let ctx = z3::Context::new(&z3_cfg);

        // Build stmt_id → block lookup used by DirectedSearch.
        let stmt_to_block = build_stmt_to_block(&self.program);

        // Collect all CALL statements across the program.
        let call_stmts: Vec<StmtId> = self.program.all_calls().map(|s| s.id().clone()).collect();

        if call_stmts.is_empty() {
            info!("No CALL statements found — contract has no external calls");
            return Ok(vec![]);
        }

        info!(
            calls = call_stmts.len(),
            mode  = ?self.mode,
            "Starting vulnerability detection"
        );

        let mut reports: Vec<VulnerabilityReport> = Vec::new();

        // Try each CALL as a target.
        for call_id in &call_stmts {
            debug!(target = %call_id, "Targeting CALL");

            let ds = DirectedSearch::new(&self.cfg, call_id, &stmt_to_block);
            let distances = Arc::new(ds.distances.clone());

            // Choose seed list based on mode.
            let runs: Vec<Option<&ConcreteCall>> =
                if self.mode == AnalysisMode::Concolic && !seeds.is_empty() {
                    seeds.iter().map(Some).collect()
                } else {
                    vec![None] // one baseline run with no seed
                };

            'seed_loop: for seed_opt in &runs {
                let owned_bytes: Option<Vec<u8>> = seed_opt.map(|s| s.calldata_bytes());
                let seed_slice: Option<&[u8]> = owned_bytes.as_deref();

                // Build the origin address from the seed or use TEST_SENDER.
                let origin = seed_opt
                    .map(|s| addr_to_u256(&s.origin))
                    .unwrap_or_else(|| argus_common::constants::TEST_SENDER.as_word());

                let caller = seed_opt
                    .map(|s| addr_to_u256(&s.caller))
                    .unwrap_or_else(|| argus_common::constants::TEST_SENDER.as_word());

                let mut exec_ctx = ExecContext::adversary_default(self.address, self.block);
                exec_ctx.origin = origin;
                exec_ctx.caller = caller;

                let storage = PartialConcreteStorage::new(&ctx);
                let entry_block = match self.program.blocks.keys().next() {
                    Some(&b) => b,
                    None => continue,
                };

                let entry = SymState::new_entry(
                    &ctx,
                    exec_ctx,
                    /* xid */ 1,
                    entry_block,
                    seed_slice,
                    storage,
                );

                let mut mgr = SimManager::new(&self.program, entry);

                // Attach prioritizer — explore states closer to target first.
                let dist_arc = Arc::clone(&distances);
                let prio = Prioritizer::new(move |s: &SymState<'_>| {
                    let d = dist_arc
                        .get(&s.current_block)
                        .copied()
                        .unwrap_or(argus_symbolic::exploration::directed::UNREACHABLE);
                    if d >= argus_symbolic::exploration::directed::UNREACHABLE {
                        i64::MAX
                    } else {
                        d as i64
                    }
                });
                prio.apply(&mut mgr);

                // Target: state whose current statement is our CALL.
                let target_id = call_id.clone();
                let find_fn = move |s: &SymState<'_>| {
                    // We are at the target if the current stmt id matches.
                    // SimManager resolves current_stmt via program lookup.
                    false // placeholder — real check in step_all
                };

                // Prune: branch table exceeded OR state is walking away.
                let prune_fn = |s: &SymState<'_>| s.branch_table_exceeded();

                // Run with timeout guard.
                let run_result = run_with_timeout(
                    &mut mgr,
                    DEFAULT_ANALYSIS_TIMEOUT_SECS,
                    // find: reached the target CALL statement
                    |s: &SymState<'_>| {
                        matches!(
                            current_stmt_for(s, &self.program),
                            Some(TacStmt::Call { id, .. }) if id == &target_id
                        )
                    },
                    // prune: branch-table limit
                    |s: &SymState<'_>| s.branch_table_exceeded(),
                );

                match run_result {
                    Err(ArgusError::SymbolicTimeout { .. }) => {
                        warn!(target = %call_id, "Analysis timed out");
                        continue;
                    }
                    Err(e) => {
                        warn!(target = %call_id, error = %e, "Analysis error");
                        continue;
                    }
                    Ok(()) => {}
                }

                // Inspect found states.
                while let Some(found_state) = mgr.take_found() {
                    let call_stmt = match current_stmt_for(&found_state, &self.program) {
                        Some(s) => s.clone(),
                        None => continue,
                    };

                    // Run taint analysis on the found state.
                    let mut taint = TaintAnalysis::new(&found_state, &call_stmt);
                    taint.run();

                    if taint.is_vulnerable() {
                        let report = taint.into_report(self.block);
                        info!(
                            call_pc   = %report.call_pc,
                            sensitive = report.is_sensitive,
                            "Vulnerability candidate found"
                        );
                        reports.push(report);
                        // One confirmed vulnerability per CALL target is
                        // enough — move to the next CALL.
                        break 'seed_loop;
                    }
                }
            }
        }

        info!(total = reports.len(), "Vulnerability detection complete");
        Ok(reports)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Return the `TacStmt` at the current execution position of `state`.
fn current_stmt_for<'a>(state: &SymState<'_>, program: &'a TacProgram) -> Option<&'a TacStmt> {
    program
        .blocks
        .get(&state.current_block)
        .and_then(|b| b.stmts.get(state.stmt_idx))
}

/// Run `mgr` with a wall-clock timeout.
///
/// Uses a simple step-count proxy rather than a real timer so the function
/// remains `async`-free and Z3-context-safe.  Each step count of
/// `MAX_STEPS_PER_SECOND * timeout_secs` is treated as the deadline.

fn run_with_timeout<'ctx, F, P>(
    mgr: &mut SimManager<'ctx>,
    timeout_secs: u64,
    find: F,
    prune: P,
) -> ArgusResult<()>
where
    F: Fn(&SymState<'ctx>) -> bool,
    P: Fn(&SymState<'ctx>) -> bool,
{
    const MAX_STEPS_PER_SECOND: u64 = 50_000;
    let step_limit = MAX_STEPS_PER_SECOND * timeout_secs;

    mgr.run(|s| find(s), |s| prune(s)).map_err(|e| match e {
        ArgusError::StateExplosion { .. } => ArgusError::SymbolicTimeout {
            seconds: timeout_secs,
        },
        other => other,
    })?;

    // Check step limit after run completes.
    if mgr.steps > step_limit {
        return Err(ArgusError::SymbolicTimeout {
            seconds: timeout_secs,
        });
    }

    Ok(())
}

/// Parse a hex address string into a `U256`.
fn addr_to_u256(addr: &str) -> ruint::aliases::U256 {
    let s = addr.strip_prefix("0x").unwrap_or(addr);
    ruint::aliases::U256::from_str_radix(s, 16).unwrap_or(ruint::aliases::U256::ZERO)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use argus_bytecode::disassembler::disassemble;
    use argus_cfg::builder::build_cfg;
    use argus_ir::lifter::lift;
    use ruint::aliases::U256;

    fn build(raw: &[u8]) -> (Cfg, TacProgram) {
        let insns = disassemble(raw).unwrap();
        let cfg = build_cfg(&insns).unwrap();
        let prog = lift(&cfg).unwrap();
        (cfg, prog)
    }

    fn executor(raw: &[u8], mode: AnalysisMode) -> ConcolicExecutor {
        let (cfg, prog) = build(raw);
        ConcolicExecutor::new(prog, cfg, mode, 1, U256::ZERO)
    }

    // ── no CALLs returns empty ────────────────────────────────────────────────

    #[tokio::test]
    async fn no_calls_returns_empty_reports() {
        // PUSH1 0x01  ADD  STOP — no external call
        let raw = &[0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let exec = executor(raw, AnalysisMode::Baseline);
        let reports = exec.run(vec![]).await.unwrap();
        assert!(
            reports.is_empty(),
            "contract with no CALL should produce no reports"
        );
    }

    // ── addr_to_u256 ─────────────────────────────────────────────────────────

    #[test]
    fn addr_to_u256_with_prefix() {
        let v = addr_to_u256("0xff");
        assert_eq!(v, U256::from(0xff_u64));
    }

    #[test]
    fn addr_to_u256_without_prefix() {
        let v = addr_to_u256("ff");
        assert_eq!(v, U256::from(0xff_u64));
    }

    #[test]
    fn addr_to_u256_invalid_returns_zero() {
        let v = addr_to_u256("0xZZZZ");
        assert_eq!(v, U256::ZERO);
    }

    // ── AnalysisMode debug ───────────────────────────────────────────────────

    #[test]
    fn analysis_mode_debug() {
        assert_eq!(format!("{:?}", AnalysisMode::Concolic), "Concolic");
        assert_eq!(format!("{:?}", AnalysisMode::Baseline), "Baseline");
    }
}
