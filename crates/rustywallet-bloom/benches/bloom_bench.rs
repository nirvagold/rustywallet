//! Reproducible zero-dependency benchmark comparing `BloomFilter`,
//! `BlockedBloomFilter`, and `CountingBloomFilter` insert and lookup throughput
//! on 1,000,000 items.

use std::hint::black_box;
use std::time::Instant;

use rustywallet_bloom::{BlockedBloomFilter, BloomFilter, CountingBloomFilter};

const NUM_ITEMS: usize = 1_000_000;
const TARGET_FPR: f64 = 0.01;

/// Deterministic splitmix64 PRNG so benchmark keys are 100% reproducible.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Generate `count` fixed 34-byte synthetic Bitcoin-address-sized keys.
fn generate_keys(seed: u64, count: usize) -> Vec<[u8; 34]> {
    const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut state = seed;
    let mut keys = Vec::with_capacity(count);

    for _ in 0..count {
        let mut key = [0u8; 34];
        key[0] = b'1';
        let mut i = 1;
        while i < 34 {
            let mut r = splitmix64(&mut state);
            for _ in 0..8 {
                if i >= 34 {
                    break;
                }
                key[i] = BASE58[(r as usize) % 58];
                r >>= 8;
                i += 1;
            }
        }
        keys.push(key);
    }
    keys
}

struct BenchResult {
    name: &'static str,
    memory_bytes: usize,
    num_hashes: usize,
    insert_ops_per_sec: f64,
    hit_ops_per_sec: f64,
    miss_ops_per_sec: f64,
    measured_fpr: f64,
}

fn bench_standard(present: &[[u8; 34]], absent: &[[u8; 34]]) -> BenchResult {
    let mut filter = BloomFilter::new(NUM_ITEMS, TARGET_FPR);

    let t0 = Instant::now();
    for key in present {
        filter.insert(key);
    }
    let insert_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut hits = 0usize;
    for key in present {
        if black_box(filter.contains(key)) {
            hits += 1;
        }
    }
    let hit_secs = t1.elapsed().as_secs_f64();
    assert_eq!(
        hits, NUM_ITEMS,
        "BloomFilter must have zero false negatives"
    );

    let t2 = Instant::now();
    let mut false_positives = 0usize;
    for key in absent {
        if black_box(filter.contains(key)) {
            false_positives += 1;
        }
    }
    let miss_secs = t2.elapsed().as_secs_f64();

    BenchResult {
        name: "BloomFilter",
        memory_bytes: filter.memory_usage(),
        num_hashes: filter.num_hashes(),
        insert_ops_per_sec: NUM_ITEMS as f64 / insert_secs,
        hit_ops_per_sec: NUM_ITEMS as f64 / hit_secs,
        miss_ops_per_sec: NUM_ITEMS as f64 / miss_secs,
        measured_fpr: false_positives as f64 / NUM_ITEMS as f64,
    }
}

fn bench_blocked(present: &[[u8; 34]], absent: &[[u8; 34]]) -> BenchResult {
    let mut filter = BlockedBloomFilter::new(NUM_ITEMS, TARGET_FPR);

    let t0 = Instant::now();
    for key in present {
        filter.insert(key);
    }
    let insert_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut hits = 0usize;
    for key in present {
        if black_box(filter.contains(key)) {
            hits += 1;
        }
    }
    let hit_secs = t1.elapsed().as_secs_f64();
    assert_eq!(
        hits, NUM_ITEMS,
        "BlockedBloomFilter must have zero false negatives"
    );

    let t2 = Instant::now();
    let mut false_positives = 0usize;
    for key in absent {
        if black_box(filter.contains(key)) {
            false_positives += 1;
        }
    }
    let miss_secs = t2.elapsed().as_secs_f64();

    BenchResult {
        name: "BlockedBloomFilter",
        memory_bytes: filter.memory_usage(),
        num_hashes: filter.num_hashes(),
        insert_ops_per_sec: NUM_ITEMS as f64 / insert_secs,
        hit_ops_per_sec: NUM_ITEMS as f64 / hit_secs,
        miss_ops_per_sec: NUM_ITEMS as f64 / miss_secs,
        measured_fpr: false_positives as f64 / NUM_ITEMS as f64,
    }
}

fn bench_counting(present: &[[u8; 34]], absent: &[[u8; 34]]) -> BenchResult {
    let mut filter = CountingBloomFilter::new(NUM_ITEMS, TARGET_FPR);

    let t0 = Instant::now();
    for key in present {
        filter.insert(key);
    }
    let insert_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut hits = 0usize;
    for key in present {
        if black_box(filter.contains(key)) {
            hits += 1;
        }
    }
    let hit_secs = t1.elapsed().as_secs_f64();
    assert_eq!(
        hits, NUM_ITEMS,
        "CountingBloomFilter must have zero false negatives"
    );

    let t2 = Instant::now();
    let mut false_positives = 0usize;
    for key in absent {
        if black_box(filter.contains(key)) {
            false_positives += 1;
        }
    }
    let miss_secs = t2.elapsed().as_secs_f64();

    BenchResult {
        name: "CountingBloomFilter",
        memory_bytes: filter.memory_usage(),
        num_hashes: filter.num_hashes(),
        insert_ops_per_sec: NUM_ITEMS as f64 / insert_secs,
        hit_ops_per_sec: NUM_ITEMS as f64 / hit_secs,
        miss_ops_per_sec: NUM_ITEMS as f64 / miss_secs,
        measured_fpr: false_positives as f64 / NUM_ITEMS as f64,
    }
}

fn main() {
    println!(
        "rustywallet-bloom benchmark: {} items (34-byte keys), target FPR = {:.2}%",
        NUM_ITEMS,
        TARGET_FPR * 100.0
    );

    let present = generate_keys(0x0123_4567_89ab_cdef, NUM_ITEMS);
    let absent = generate_keys(0xfedc_ba98_7654_3210, NUM_ITEMS);

    let results = [
        bench_standard(&present, &absent),
        bench_blocked(&present, &absent),
        bench_counting(&present, &absent),
    ];

    println!();
    println!(
        "{:<22} {:>9} {:>4} {:>14} {:>14} {:>14} {:>9}",
        "Filter", "Memory", "k", "Insert (M/s)", "Hit (M/s)", "Miss (M/s)", "FPR"
    );
    println!("{}", "-".repeat(92));
    for r in &results {
        println!(
            "{:<22} {:>7.2}MB {:>4} {:>14.2} {:>14.2} {:>14.2} {:>8.3}%",
            r.name,
            r.memory_bytes as f64 / (1024.0 * 1024.0),
            r.num_hashes,
            r.insert_ops_per_sec / 1_000_000.0,
            r.hit_ops_per_sec / 1_000_000.0,
            r.miss_ops_per_sec / 1_000_000.0,
            r.measured_fpr * 100.0,
        );
    }
}
