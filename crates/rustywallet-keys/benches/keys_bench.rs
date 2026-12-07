//! Reproducible micro-benchmarks for `rustywallet-keys`.
//!
//! Run with: `cargo bench -p rustywallet-keys`

use rand::rngs::StdRng;
use rand::SeedableRng;
use rustywallet_keys::prelude::*;
use std::hint::black_box;
use std::time::{Duration, Instant};

fn bench<F: FnMut()>(name: &str, iters_per_round: usize, rounds: usize, mut f: F) {
    // Warmup
    let warmup = (iters_per_round / 10).max(100);
    for _ in 0..warmup {
        f();
    }

    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        for _ in 0..iters_per_round {
            f();
        }
        samples.push(start.elapsed());
    }
    samples.sort();
    let median: Duration = samples[samples.len() / 2];
    let secs = median.as_secs_f64();
    let ops_per_sec = iters_per_round as f64 / secs;
    let ns_per_op = (secs * 1e9) / iters_per_round as f64;
    println!(
        "{:<36} | {:>12.0} ops/s | {:>9.2} ns/op (median of {}x{})",
        name, ops_per_sec, ns_per_op, rounds, iters_per_round
    );
}

fn main() {
    println!("=== rustywallet-keys benchmarks (release) ===");

    bench("PrivateKey::random (OsRng)", 50_000, 5, || {
        black_box(PrivateKey::random());
    });

    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF_CAFE_BABEu64);
    bench("PrivateKey::random_with_rng", 500_000, 5, || {
        black_box(PrivateKey::random_with_rng(&mut rng));
    });

    let key = PrivateKey::random();
    let key_bytes = key.to_bytes();

    bench("PrivateKey::is_valid (CT)", 2_000_000, 5, || {
        black_box(PrivateKey::is_valid(black_box(&key_bytes)));
    });

    bench("PrivateKey::public_key (secp256k1)", 10_000, 5, || {
        black_box(black_box(&key).public_key());
    });

    bench("PrivateKey::to_hex (LUT)", 500_000, 5, || {
        black_box(black_box(&key).to_hex());
    });

    bench("PrivateKey::to_wif (Mainnet)", 50_000, 5, || {
        black_box(black_box(&key).to_wif(Network::Mainnet));
    });
}
