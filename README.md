# constmap-rs

A fast, compact, immutable map from strings to `u64` values in Rust. Port of Daniel Lemire's [constmap](https://github.com/lemire/constmap) Go library.

Uses the binary fuse filter construction to store key-value pairs in a compact array where lookup requires only **one hash computation, three array accesses, and two XOR operations**.

The data structure is ideal when you have a known set of string keys at construction time and need fast, memory-efficient lookups afterward.

## Performance

Benchmarked on Apple Silicon with 1,000,000 keys:

| Data Structure | Lookup Time | Memory | vs std HashMap |
|---|---|---|---|
| **ConstMap** | **6.8 ns** | 9 bytes/key | **6.8x faster** |
| **VerifiedConstMap** | **13.1 ns** | 18 bytes/key | **3.5x faster** |
| std HashMap | 46 ns | ~56 bytes/key | baseline |

### Compared to the Go version

| | Rust | Go |
|---|---|---|
| ConstMap lookup | **6.8 ns** | 7.6 ns |
| VerifiedConstMap lookup | **13.1 ns** | 13 ns |
| std map lookup | 46 ns | 23 ns |
| Speedup vs std | **6.8x** | 3.0x |
| Memory per key | 9 bytes | 9 bytes |

The Rust port is ~12% faster on raw lookup. The larger speedup over `std` (6.8x vs 3x) comes from Rust's `HashMap` using SipHash by default (cryptographic, slower) while Go's native map uses a faster non-cryptographic hash. The ConstMap advantage is therefore more pronounced in Rust.

Both implementations use identical key/value types: `&str` → `u64`.

## Reference

Based on the binary fuse filter algorithm described in:

> Thomas Mueller Graf and Daniel Lemire, [Binary Fuse Filters: Fast and Smaller Than Xor Filters](https://arxiv.org/abs/2201.01174), *ACM Journal of Experimental Algorithmics*, Volume 27, 2022. DOI: [10.1145/3510449](https://doi.org/10.1145/3510449)

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
constmap = { git = "https://github.com/dahankzter/constmap-rs" }
```

## Usage

```rust
use constmap::ConstMap;

let keys = vec!["apple", "banana", "cherry"];
let values = vec![100, 200, 300];

let map = ConstMap::new(&keys, &values).unwrap();

assert_eq!(map.get("banana"), 200);
```

The `keys` and `values` slices must have equal length, and keys must be unique. After construction, the `ConstMap` is immutable. Looking up a key that was not in the original set returns an undefined value.

### Verified Lookups

If you need to detect missing keys, use `VerifiedConstMap`. It stores an additional fingerprint per key and returns `NOT_FOUND` for keys not in the original set:

```rust
use constmap::{VerifiedConstMap, NOT_FOUND};

let keys = vec!["apple", "banana", "cherry"];
let values = vec![100, 200, 300];

let map = VerifiedConstMap::new(&keys, &values).unwrap();

assert_eq!(map.get("banana"), 200);
assert_eq!(map.get("grape"), NOT_FOUND);
```

This doubles memory usage (~18 bytes/key instead of ~9) but lookup remains fast. The false positive probability is approximately 2⁻⁶⁴.

## Running Tests

```bash
cargo test
```

## Benchmarks

The benchmark suite compares `ConstMap` and `VerifiedConstMap` against Rust's `std::collections::HashMap` using 1,000,000 keys:

```bash
cargo bench
```

Three benchmarks are included:

- **constmap** — lookup throughput for `ConstMap::get()`
- **verified_constmap** — lookup throughput for `VerifiedConstMap::get()`
- **std_hashmap** — lookup throughput for `HashMap::get()`

## How It Works

Given *n* key-value pairs, the algorithm:

1. Hashes each key (using [xxhash](https://github.com/DoumanAsh/xxhash-rust)) and maps it to three positions in an array of size ~1.125n using overlapping segments.
2. Uses a **peeling process** to find an ordering where each key can be assigned to one of its three positions uniquely.
3. Walks the ordering in reverse, setting each array cell so that `data[h0] XOR data[h1] XOR data[h2] == value` for every key.

Lookup computes the same three positions and XORs the three array cells to recover the value. This gives O(1) lookup with minimal memory overhead.

## Limitations

- **Immutable**: the map cannot be modified after construction.
- **String keys only**: maps `&str` → `u64`.
- **Values are `u64`**: the XOR construction requires fixed-width values.
- **Construction is expensive**: building the map requires multiple iterations of hashing and peeling. This is a one-time cost, traded for fast lookups.
- **Keys must exist** (for `ConstMap`): querying a key not in the original set returns a random value, not an error. Use `VerifiedConstMap` if you need to detect missing keys.

## Differences from the Go version

- **No serialization** (yet): the Go version supports `SaveToFile` / `LoadFromFile` with FNV-1a checksums. This can be added if there's demand.
- **Same algorithm**: the construction and lookup logic is a direct port. The hash functions (xxhash, murmur64 finalizer, splitmix64) are identical.
- **Same key/value types**: both map `string` → `uint64` / `&str` → `u64`.

## License

Apache License 2.0.
