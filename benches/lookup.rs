use constmap::{ConstMap, VerifiedConstMap};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use std::collections::HashMap;

const N: usize = 1_000_000;

fn make_data(n: usize) -> (Vec<String>, Vec<u64>) {
    let keys: Vec<String> = (0..n).map(|i| format!("key-{}", i)).collect();
    let values: Vec<u64> = (0..n).map(|i| i as u64).collect();
    (keys, values)
}

fn bench_lookups(c: &mut Criterion) {
    let (keys, values) = make_data(N);
    let key_refs: Vec<&str> = keys.iter().map(|s| s.as_str()).collect();

    // Build all three maps
    let cm = ConstMap::new(&key_refs, &values).unwrap();
    let vm = VerifiedConstMap::new(&key_refs, &values).unwrap();
    let mut std_map = HashMap::with_capacity(N);
    for (k, v) in keys.iter().zip(values.iter()) {
        std_map.insert(k.as_str().to_owned(), *v);
    }

    let mut group = c.benchmark_group("lookup_1M");

    group.bench_function("constmap", |b| {
        let mut i = 0usize;
        b.iter(|| {
            let val = cm.get(black_box(&keys[i % N]));
            black_box(val);
            i += 1;
        });
    });

    group.bench_function("verified_constmap", |b| {
        let mut i = 0usize;
        b.iter(|| {
            let val = vm.get(black_box(&keys[i % N]));
            black_box(val);
            i += 1;
        });
    });

    group.bench_function("std_hashmap", |b| {
        let mut i = 0usize;
        b.iter(|| {
            let val = std_map.get(black_box(&keys[i % N]));
            black_box(val);
            i += 1;
        });
    });

    group.finish();

    // Memory comparison
    let cm_bytes = cm.data_len() * 8;
    let std_bytes = N * 56; // rough estimate for HashMap
    eprintln!("\nMemory (approximate):");
    eprintln!("  ConstMap:     {} bytes ({:.1} bytes/key)", cm_bytes, cm_bytes as f64 / N as f64);
    eprintln!("  std HashMap:  ~{} bytes (~56 bytes/key)", std_bytes);
}

criterion_group!(benches, bench_lookups);
criterion_main!(benches);
