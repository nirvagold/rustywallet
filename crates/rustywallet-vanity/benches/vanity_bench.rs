//! Reproducible throughput benchmarks for `rustywallet-vanity`.
//!
//! Run with: `cargo bench -p rustywallet-vanity`

use rustywallet_vanity::prelude::*;
use std::time::{Duration, Instant};

fn bench_scan_rate(
    name: &str,
    addr_type: AddressType,
    pattern: &str,
    attempts: u64,
    rounds: usize,
) {
    // Warmup
    let _ = VanityGenerator::new()
        .pattern(pattern)
        .address_type(addr_type)
        .max_attempts(attempts / 10)
        .search_parallel();

    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        let _ = VanityGenerator::new()
            .pattern(pattern)
            .address_type(addr_type)
            .max_attempts(attempts)
            .search_parallel();
        samples.push(start.elapsed());
    }
    samples.sort();
    let median: Duration = samples[samples.len() / 2];
    let secs = median.as_secs_f64();
    let rate = attempts as f64 / secs;
    println!(
        "{:<42} | {:>12.0} addr/s | {:>7.2} ms for {} attempts (median of {})",
        name,
        rate,
        secs * 1e3,
        attempts,
        rounds
    );
}

fn main() {
    let threads = rayon::current_num_threads();
    println!(
        "=== rustywallet-vanity benchmarks (release, {} threads, EC P+=G + batch inv) ===",
        threads
    );

    // Impossible patterns force full exact scan of `attempts` addresses.
    bench_scan_rate(
        "Vanity P2WPKH parallel scan (bc1q)",
        AddressType::P2WPKH,
        "bc1qzzzzzzz",
        200_000,
        5,
    );
    bench_scan_rate(
        "Vanity P2PKH  parallel scan (1...)",
        AddressType::P2PKH,
        "1ZZZZZZZ",
        200_000,
        5,
    );
    bench_scan_rate(
        "Vanity P2TR   parallel scan (bc1p)",
        AddressType::P2TR,
        "bc1pzzzzzzz",
        100_000,
        5,
    );
    bench_scan_rate(
        "Vanity ETH    parallel scan (0x...)",
        AddressType::Ethereum,
        "0xdeadbeef",
        200_000,
        5,
    );
}
