//! Reproducible throughput benchmarks for `rustywallet-batch`.
//!
//! Run with: `cargo bench -p rustywallet-batch`

use rustywallet_address::Network;
use rustywallet_batch::prelude::*;
use rustywallet_keys::private_key::PrivateKey;
use std::hint::black_box;
use std::time::{Duration, Instant};

fn bench_throughput<F: FnMut() -> usize>(name: &str, rounds: usize, mut f: F) {
    // Warmup
    black_box(f());

    let mut samples: Vec<(Duration, usize)> = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        let n = black_box(f());
        samples.push((start.elapsed(), n));
    }
    samples.sort_by_key(|(d, _)| *d);
    let (median, count) = samples[samples.len() / 2];
    let secs = median.as_secs_f64();
    let ops_per_sec = count as f64 / secs;
    println!(
        "{:<46} | {:>12.0} ops/s | {:>7.2} ms for {} items (median of {})",
        name,
        ops_per_sec,
        secs * 1e3,
        count,
        rounds
    );
}

fn main() {
    let threads = rayon::current_num_threads();
    println!(
        "=== rustywallet-batch benchmarks (release, {} threads, SIMD={}) ===",
        threads,
        SimdBatchProcessor::feature_name()
    );

    // 1. Cryptographically independent random PrivateKeys (ChaCha20 CSPRNG, parallel)
    bench_throughput("FastKeyGenerator (CSPRNG privkeys, parallel)", 5, || {
        let keys = FastKeyGenerator::new(1_000_000).parallel(true).generate();
        keys.len()
    });

    // 2. Cryptographically independent random PrivateKeys (sequential)
    bench_throughput("FastKeyGenerator (CSPRNG privkeys, 1 thread)", 5, || {
        let keys = FastKeyGenerator::new(500_000).parallel(false).generate();
        keys.len()
    });

    // 3. Genuine secp256k1 EC keypairs via P += G + Montgomery batch Z-inversion (parallel)
    let base =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap();
    bench_throughput("BatchKeypairGenerator (EC P+=G + batch inv)", 5, || {
        let pairs = BatchKeypairGenerator::from_key(&base, 200_000)
            .parallel(true)
            .generate_compressed();
        pairs.len()
    });

    // 4. Genuine secp256k1 compressed pubkeys only (EC P+=G + Montgomery batch inv, parallel)
    bench_throughput("BatchKeypairGenerator (pubkeys only, par)", 5, || {
        let pks = BatchKeypairGenerator::from_key(&base, 200_000)
            .parallel(true)
            .generate_pubkeys_only();
        pks.len()
    });

    // 5. Incremental Bitcoin P2WPKH addresses via EC P+=G + Montgomery batch inv (parallel)
    let p2wpkh = BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet);
    bench_throughput("BatchAddressGenerator P2WPKH (EC batch inv)", 5, || {
        let addrs = p2wpkh.generate_incremental_vec(&base, 100_000).unwrap();
        addrs.len()
    });

    // 6. Incremental Bitcoin P2PKH addresses via EC P+=G + Montgomery batch inv (parallel)
    let p2pkh = BatchAddressGenerator::new(BatchAddressType::P2PKH, Network::BitcoinMainnet);
    bench_throughput("BatchAddressGenerator P2PKH  (EC batch inv)", 5, || {
        let addrs = p2pkh.generate_incremental_vec(&base, 100_000).unwrap();
        addrs.len()
    });

    // 7. Independent random P2WPKH addresses (full scalar mult + HASH160 + Bech32, parallel)
    bench_throughput("BatchAddressGenerator P2WPKH (independent)", 5, || {
        let addrs = p2wpkh.generate_vec(20_000).unwrap();
        addrs.len()
    });

    // 8. Independent random P2TR addresses (full scalar mult + TapTweak + Bech32m, parallel)
    let p2tr = BatchAddressGenerator::new(BatchAddressType::P2TR, Network::BitcoinMainnet);
    bench_throughput("BatchAddressGenerator P2TR   (independent)", 5, || {
        let addrs = p2tr.generate_vec(20_000).unwrap();
        addrs.len()
    });
}
