//! Argus — command-line entry point.
//!
//! Wires together all analysis stages into a single pipeline:
//!
//! ```text
//! Stage A: Deobfuscation  →  Stage B: Vulnerability Detection
//!                         →  Stage C: Exploit Generation + Validation
//! ```
//!
//! # Usage
//!
//! ```text
//! argus analyze --address 0xDEAD...BEEF --block 20000000 --rpc http://localhost:8545
//! argus analyze --address 0xDEAD...BEEF --block 20000000 --rpc http://localhost:8545 \
//!               --tx 0xabc...123
//! ```

use std::time::Instant;

use clap::{Parser, Subcommand};
use tracing::{error, info, warn};
use tracing_subscriber::prelude::*;
use argus_common::error::ArgusError;
use tracing_subscriber::fmt;
use tracing_subscriber::EnvFilter;

use argus_bytecode::disassembler::disassemble;
use argus_cfg::builder::build_cfg;
use argus_cfg::call_graph::build_call_graph;
use argus_chain::provider::Provider;
use argus_chain::transaction::{
    fetch_all_token_balances, fetch_contract_bytecode, resolve_block_ref,
};
use argus_common::constants::TEST_SENDER;
use argus_common::error::ArgusResult;
use argus_concolic::executor::{AnalysisMode, ConcolicExecutor};
use argus_concolic::seed_extractor::extract_seeds;
use argus_deobfuscation::branch_table::deobfuscate;
use argus_deobfuscation::detector::detect_indirect_jumps;
use argus_detectors::report::AnalysisOutput;
use argus_exploit::generator::ExploitGenerator;
use argus_exploit::validator::ExploitValidator;
use argus_ir::lifter::lift;

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

/// Argus: automated EVM bytecode vulnerability scanner.
#[derive(Parser, Debug)]
#[command(
    name    = "argus",
    version = env!("CARGO_PKG_VERSION"),
    about   = "Automated EVM bytecode vulnerability scanner",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Analyse a deployed contract for asset-management vulnerabilities.
    Analyze(AnalyzeArgs),

    /// Deobfuscate a contract's bytecode and print the branch table info.
    Deobfuscate(DeobfuscateArgs),

    /// Print the disassembly of a contract's bytecode.
    Disasm(DisasmArgs),
}

// ── Analyze ──────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
struct AnalyzeArgs {
    /// Target contract address (checksummed or lower-case hex, with 0x).
    #[arg(long, env = "ARGUS_ADDRESS")]
    address: String,

    /// Reference block number or "latest".
    #[arg(long, env = "ARGUS_BLOCK", default_value = "latest")]
    block: String,

    /// Ethereum archive-node RPC endpoint.
    #[arg(long, env = "ARGUS_RPC", default_value = "http://127.0.0.1:8545")]
    rpc: String,

    /// Seed transaction hash (enables concolic mode when provided).
    #[arg(long)]
    tx: Option<String>,

    /// Analysis mode: "concolic" or "baseline".
    /// Defaults to "concolic" if --tx is given, otherwise "baseline".
    #[arg(long)]
    mode: Option<String>,

    /// Output file path for the JSON results.
    #[arg(long, default_value = "output.json")]
    output: String,

    /// Skip exploit generation (vulnerability detection only).
    #[arg(long, default_value_t = false)]
    no_exploit: bool,
}

// ── Deobfuscate ───────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
struct DeobfuscateArgs {
    /// Target contract address.
    #[arg(long, env = "ARGUS_ADDRESS")]
    address: String,

    /// Reference block number or "latest".
    #[arg(long, default_value = "latest")]
    block: String,

    /// Ethereum RPC endpoint.
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,
}

// ── Disasm ────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
struct DisasmArgs {
    /// Target contract address.
    #[arg(long, env = "ARGUS_ADDRESS")]
    address: String,

    /// Reference block number or "latest".
    #[arg(long, default_value = "latest")]
    block: String,

    /// Ethereum RPC endpoint.
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    // Initialise structured logging — respect RUST_LOG env var.
    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    let result = match cli.command {
        Command::Analyze(args) => run_analyze(args).await,
        Command::Deobfuscate(args) => run_deobfuscate(args).await,
        Command::Disasm(args) => run_disasm(args).await,
    };

    if let Err(e) = result {
        error!("Fatal error: {e}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Analyze command
// ---------------------------------------------------------------------------

async fn run_analyze(args: AnalyzeArgs) -> ArgusResult<()> {
    let start = Instant::now();

    info!(address = %args.address, block = %args.block, "Starting analysis");

    // ── Setup ─────────────────────────────────────────────────────────────────
    let provider = Provider::new(&args.rpc)?;
    let block_num = resolve_block_ref(&provider, &args.block).await?;

    let mode = match args.mode.as_deref() {
        Some("baseline") => AnalysisMode::Baseline,
        Some("concolic") | None if args.tx.is_some() => AnalysisMode::Concolic,
        _ => AnalysisMode::Baseline,
    };

    info!(block = block_num, ?mode, "Resolved analysis parameters");

    // ── Stage 0: Fetch bytecode ───────────────────────────────────────────────
    let bytecode = fetch_contract_bytecode(&provider, &args.address, block_num).await?;
    info!(bytes = bytecode.len(), "Bytecode fetched");

    // ── Stage A: Deobfuscation ────────────────────────────────────────────────
    let insns = disassemble(&bytecode)?;
    let cfg = build_cfg(&insns)?;

    let indirect_jumps = detect_indirect_jumps(&cfg);
    let (working_bytecode, _table_info) = if indirect_jumps.is_empty() {
        info!("No indirect jumps — skipping deobfuscation");
        (bytecode.clone(), None)
    } else {
        info!(
            count = indirect_jumps.len(),
            "Indirect jumps detected — inserting branch table"
        );
        let result = deobfuscate(&bytecode, &indirect_jumps)?;
        info!(
            entries = result.table_info.entry_count(),
            redirected = result.table_info.redirected_count,
            "Branch table inserted"
        );
        (result.patched_bytecode, Some(result.table_info))
    };

    // Re-build CFG and IR on the (possibly patched) bytecode.
    let patched_insns = disassemble(&working_bytecode)?;
    let patched_cfg = build_cfg(&patched_insns)?;
    let call_graph = build_call_graph(&patched_cfg)?;
    let program = lift(&patched_cfg)?;

    info!(
        blocks = program.block_count(),
        functions = call_graph.function_count(),
        calls = program.all_calls().count(),
        "TAC IR built"
    );

    // ── Stage B: Seed extraction + vulnerability detection ───────────────────
    let seeds = if let Some(tx_hash) = &args.tx {
        info!(tx = %tx_hash, "Extracting seeds from transaction trace");
        extract_seeds(&provider, tx_hash, &args.address)
            .await
            .unwrap_or_else(|e| {
                warn!(error = %e, "Seed extraction failed — falling back to baseline");
                vec![]
            })
    } else {
        vec![]
    };

    info!(seeds = seeds.len(), "Seeds ready");

    let address_u256 = addr_to_u256(&args.address);
    let executor =
        ConcolicExecutor::new(program, patched_cfg.clone(), mode, block_num, address_u256);

    let vulnerabilities = executor.run(seeds).await?;
    info!(
        found = vulnerabilities.len(),
        "Vulnerability detection complete"
    );

    // ── Stage C: Exploit generation + validation ──────────────────────────────
    let mut output = AnalysisOutput {
        process_time: start.elapsed().as_secs_f64(),
        ..Default::default()
    };

    if args.no_exploit {
        // Skip exploit generation — put everything in unverified.
        output.unverified = vulnerabilities;
    } else {
        // Fetch token balances for exploit generation.
        let token_balances = fetch_all_token_balances(&provider, &args.address, block_num)
            .await
            .unwrap_or_default();

        let z3_cfg = z3::Config::new();
        let z3_ctx = z3::Context::new(&z3_cfg);
        let validator = ExploitValidator::new(&args.rpc);

        // Re-build program for the generator (ownership moved to executor above).
        let patched_insns2 = disassemble(&working_bytecode)?;
        let patched_cfg2 = build_cfg(&patched_insns2)?;
        let program2 = lift(&patched_cfg2)?;

        for vuln in vulnerabilities {
            // Try each token with a non-zero balance.
            let mut generated = false;
            for (token_addr, balance) in &token_balances {
                let generator = ExploitGenerator::new(
                    &z3_ctx,
                    &program2,
                    &patched_cfg2,
                    block_num,
                    address_u256,
                );

                match generator.generate(&vuln, token_addr, *balance, &TEST_SENDER.to_hex()) {
                    Ok(exploit) => {
                        info!(
                            call_pc = %format!("0x{:x}", exploit.vulnerability.call_pc),
                            token   = %token_addr,
                            "Exploit generated — validating"
                        );

                        let validated = validator.validate(&exploit).await?;

                        if validated.validated {
                            info!("✅ Exploit validated");
                            output.exploits.push(validated);
                            output.verified.push(vuln.clone());
                        } else {
                            output.unverified.push(vuln.clone());
                        }
                        generated = true;
                        break;
                    }
                    Err(e) => {
                        info!(
                            error = %e,
                            token = %token_addr,
                            "Exploit generation failed for token"
                        );
                    }
                }
            }

            if !generated {
                output.unverified.push(vuln);
            }
        }

        // If no token balances available, keep everything as unverified.
        if token_balances.is_empty() {
            warn!("No token balances found — all vulnerabilities remain unverified");
        }
    }

    // Update process time.
    output.process_time = start.elapsed().as_secs_f64();

    // ── Write output ──────────────────────────────────────────────────────────
    let json = serde_json::to_string_pretty(&output).map_err(|e| ArgusError::Other(e.into()))?;
    std::fs::write(&args.output, &json).map_err(|e| ArgusError::Other(e.into()))?;

    info!(
        path       = %args.output,
        verified   = output.verified.len(),
        unverified = output.unverified.len(),
        exploits   = output.exploits.len(),
        elapsed    = format!("{:.1}s", output.process_time),
        "Analysis complete"
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Deobfuscate command
// ---------------------------------------------------------------------------

async fn run_deobfuscate(args: DeobfuscateArgs) -> ArgusResult<()> {
    let provider = Provider::new(&args.rpc)?;
    let block_num = resolve_block_ref(&provider, &args.block).await?;
    let bytecode = fetch_contract_bytecode(&provider, &args.address, block_num).await?;

    let insns = disassemble(&bytecode)?;
    let cfg = build_cfg(&insns)?;

    let indirect_jumps = detect_indirect_jumps(&cfg);

    if indirect_jumps.is_empty() {
        println!("No indirect jumps detected — contract is not obfuscated.");
        return Ok(());
    }

    println!("Detected {} indirect jump(s):", indirect_jumps.len());
    for ij in &indirect_jumps {
        println!(
            "  PC 0x{:x}  block=0x{:x}  conditional={}  source={:?}",
            ij.jump_pc, ij.block_id, ij.is_conditional, ij.source
        );
    }

    let result = deobfuscate(&bytecode, &indirect_jumps)?;
    println!(
        "\nBranch table inserted at 0x{:x}",
        result.table_info.table_offset
    );
    println!("  Entries   : {}", result.table_info.entry_count());
    println!("  Redirected: {}", result.table_info.redirected_count);
    println!("  JUMPDESTs : {:?}", result.table_info.jumpdest_entries);

    Ok(())
}

// ---------------------------------------------------------------------------
// Disasm command
// ---------------------------------------------------------------------------

async fn run_disasm(args: DisasmArgs) -> ArgusResult<()> {
    let provider = Provider::new(&args.rpc)?;
    let block_num = resolve_block_ref(&provider, &args.block).await?;
    let bytecode = fetch_contract_bytecode(&provider, &args.address, block_num).await?;
    let insns = disassemble(&bytecode)?;

    println!(
        "Disassembly of {} ({} bytes, {} instructions):\n",
        args.address,
        bytecode.len(),
        insns.len()
    );

    for ins in &insns {
        println!("{ins}");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn addr_to_u256(addr: &str) -> ruint::aliases::U256 {
    let s = addr.strip_prefix("0x").unwrap_or(addr);
    ruint::aliases::U256::from_str_radix(s, 16).unwrap_or(ruint::aliases::U256::ZERO)
}
