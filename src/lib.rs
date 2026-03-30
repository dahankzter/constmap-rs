//! A fast immutable string-to-u64 map using binary fuse filter construction.
//!
//! Given a set of (key, value) pairs, builds a compact array such that for any
//! key in the set, `data[h0] XOR data[h1] XOR data[h2] == value`.
//!
//! Lookup is extremely fast: one xxhash call, three array reads, two XORs.
//! The data structure is immutable after construction.
//!
//! Based on the binary fuse filter technique by Thomas Mueller Graf and
//! Daniel Lemire (2022).
//!
//! # Example
//!
//! ```
//! use constmap::ConstMap;
//!
//! let keys = vec!["apple", "banana", "cherry"];
//! let values = vec![100, 200, 300];
//!
//! let map = ConstMap::new(&keys, &values).unwrap();
//! assert_eq!(map.get("apple"), 100);
//! assert_eq!(map.get("banana"), 200);
//! ```

use xxhash_rust::xxh64;

/// Sentinel value returned by [`VerifiedConstMap::get`] when the key is not found.
pub const NOT_FOUND: u64 = u64::MAX;

// ── Hash helpers ────────────────────────────────────────────────────

#[inline(always)]
fn murmur64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^= h >> 33;
    h
}

#[inline(always)]
fn mixsplit(key: u64, seed: u64) -> u64 {
    murmur64(key.wrapping_add(seed))
}

fn splitmix64(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9E3779B97F4A7C15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

#[inline(always)]
fn fingerprint(hash: u64) -> u64 {
    hash ^ (hash >> 32)
}

// ── Segment parameters ──────────────────────────────────────────────

fn calculate_segment_length(size: u32) -> u32 {
    if size == 0 {
        return 4;
    }
    1u32 << ((size as f64).ln() / 3.33f64.ln() + 2.25).floor() as u32
}

fn calculate_size_factor(size: u32) -> f64 {
    f64::max(
        1.125,
        0.875 + 0.25 * (1_000_000f64).ln() / (size as f64).ln(),
    )
}

// ── ConstMap ────────────────────────────────────────────────────────

/// An immutable map from strings to `u64` values.
///
/// Uses binary fuse filter construction for compact storage (~9 bytes/key)
/// and fast lookup (3 array reads + 2 XORs).
///
/// **Warning**: Looking up a key that was not in the original set returns
/// an undefined value, not an error. Use [`VerifiedConstMap`] if you need
/// to detect missing keys.
#[derive(Debug)]
pub struct ConstMap {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count: u32,
    segment_count_length: u32,
    data: Vec<u64>,
}

impl ConstMap {
    /// Build a `ConstMap` from parallel slices of keys and values.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `keys` and `values` have different lengths
    /// - Construction fails after 100 iterations (likely duplicate keys)
    pub fn new(keys: &[&str], values: &[u64]) -> Result<Self, ConstMapError> {
        if keys.len() != values.len() {
            return Err(ConstMapError::LengthMismatch);
        }
        if keys.is_empty() {
            return Ok(Self {
                seed: 0,
                segment_length: 0,
                segment_length_mask: 0,
                segment_count: 0,
                segment_count_length: 0,
                data: Vec::new(),
            });
        }

        let n = keys.len();
        let hashed: Vec<u64> = keys.iter().map(|k| xxh64::xxh64(k.as_bytes(), 0)).collect();

        let size = n as u32;
        let mut cm = Self::with_parameters(size);
        let capacity = cm.data.len() as u32;

        let mut rng_counter: u64 = 1;
        cm.seed = splitmix64(&mut rng_counter);

        let mut alone = vec![0u32; capacity as usize];
        let mut t2count = vec![0u8; capacity as usize];
        let mut t2hash = vec![0u64; capacity as usize];
        let mut reverse_h = vec![0u8; n];
        let mut reverse_order = vec![0u64; n + 1];
        reverse_order[n] = 1;

        let mut hash_to_value = std::collections::HashMap::with_capacity(n);

        for iterations in 0..=MAX_ITERATIONS {
            if iterations > MAX_ITERATIONS {
                return Err(ConstMapError::ConstructionFailed);
            }

            if size > 4 && size < 1_000_000 {
                match iterations % 4 {
                    2 => {
                        cm.segment_length /= 2;
                        cm.segment_length_mask = cm.segment_length - 1;
                        cm.segment_count = cm.segment_count * 2 + 2;
                        cm.segment_count_length = cm.segment_count * cm.segment_length;
                    }
                    3 => {
                        cm.segment_length *= 2;
                        cm.segment_length_mask = cm.segment_length - 1;
                        cm.segment_count = cm.segment_count / 2 - 1;
                        cm.segment_count_length = cm.segment_count * cm.segment_length;
                    }
                    _ => {}
                }
            }

            let mut block_bits = 1u32;
            while (1u32 << block_bits) < cm.segment_count {
                block_bits += 1;
            }
            let block_count = 1usize << block_bits;
            let mut start_pos = vec![0u32; block_count];
            for (i, sp) in start_pos.iter_mut().enumerate() {
                *sp = ((i as u64 * size as u64) >> block_bits) as u32;
            }

            for &key in &hashed {
                let hash = mixsplit(key, cm.seed);
                let mut segment_index = (hash >> (64 - block_bits)) as usize;
                while reverse_order[start_pos[segment_index] as usize] != 0 {
                    segment_index += 1;
                    segment_index &= block_count - 1;
                }
                reverse_order[start_pos[segment_index] as usize] = hash;
                start_pos[segment_index] += 1;
            }

            let mut has_error = false;
            for i in 0..size {
                let hash = reverse_order[i as usize];
                let (i1, i2, i3) = cm.get_hash_from_hash(hash);
                t2count[i1 as usize] += 4;
                t2hash[i1 as usize] ^= hash;
                t2count[i2 as usize] += 4;
                t2count[i2 as usize] ^= 1;
                t2hash[i2 as usize] ^= hash;
                t2count[i3 as usize] += 4;
                t2count[i3 as usize] ^= 2;
                t2hash[i3 as usize] ^= hash;

                if t2hash[i1 as usize] & t2hash[i2 as usize] & t2hash[i3 as usize] == 0
                    && ((t2hash[i1 as usize] == 0 && t2count[i1 as usize] == 8)
                        || (t2hash[i2 as usize] == 0 && t2count[i2 as usize] == 8)
                        || (t2hash[i3 as usize] == 0 && t2count[i3 as usize] == 8))
                {
                    return Err(ConstMapError::DuplicateHash);
                }
                if t2count[i1 as usize] < 4 || t2count[i2 as usize] < 4 || t2count[i3 as usize] < 4
                {
                    has_error = true;
                }
            }

            if has_error {
                for v in reverse_order[..n].iter_mut() {
                    *v = 0;
                }
                for v in t2count[..capacity as usize].iter_mut() {
                    *v = 0;
                }
                for v in t2hash[..capacity as usize].iter_mut() {
                    *v = 0;
                }
                cm.seed = splitmix64(&mut rng_counter);
                continue;
            }

            // Peeling
            let mut q_size = 0usize;
            for i in 0..capacity {
                alone[q_size] = i;
                if (t2count[i as usize] >> 2) == 1 {
                    q_size += 1;
                }
            }

            let mut stack_size = 0u32;
            let seg_len = cm.segment_length;
            let seg_len_to_minus_seg_len_x2 = seg_len ^ (0u32.wrapping_sub(2 * seg_len));

            while q_size > 0 {
                q_size -= 1;
                let index = alone[q_size];
                if (t2count[index as usize] >> 2) == 1 {
                    let hash = t2hash[index as usize];
                    let found = t2count[index as usize] & 3;
                    reverse_h[stack_size as usize] = found;
                    reverse_order[stack_size as usize] = hash;
                    stack_size += 1;

                    let h01 = (hash >> 18) as u32 & cm.segment_length_mask;
                    let h02 = hash as u32 & cm.segment_length_mask;

                    let is0 = 0u32.wrapping_sub((found.wrapping_sub(1)) as u32 >> 7);
                    let is1 = 0u32.wrapping_sub((found & 1) as u32);
                    let is2 = 0u32.wrapping_sub((found >> 1) as u32);

                    let other1 = index.wrapping_add(seg_len ^ (seg_len_to_minus_seg_len_x2 & is2));
                    let other2 = index.wrapping_sub(seg_len ^ (seg_len_to_minus_seg_len_x2 & is0));

                    let other1 = other1 ^ ((h01 & !is2) ^ (h02 & !is0));
                    let other2 = other2 ^ ((h01 & !is0) ^ (h02 & !is1));

                    let f1 = (is0 & 1 | is1 & 2) as u8;
                    let f2 = (is0 & 2 | is2 & 1) as u8;

                    alone[q_size] = other1;
                    if (t2count[other1 as usize] >> 2) == 2 {
                        q_size += 1;
                    }
                    t2count[other1 as usize] -= 4;
                    t2count[other1 as usize] ^= f1;
                    t2hash[other1 as usize] ^= hash;

                    alone[q_size] = other2;
                    if (t2count[other2 as usize] >> 2) == 2 {
                        q_size += 1;
                    }
                    t2count[other2 as usize] -= 4;
                    t2count[other2 as usize] ^= f2;
                    t2hash[other2 as usize] ^= hash;
                }
            }

            if stack_size == size {
                hash_to_value.clear();
                for i in 0..n {
                    hash_to_value.insert(mixsplit(hashed[i], cm.seed), values[i]);
                }
                break;
            }

            for v in reverse_order[..n].iter_mut() {
                *v = 0;
            }
            for v in t2count[..capacity as usize].iter_mut() {
                *v = 0;
            }
            for v in t2hash[..capacity as usize].iter_mut() {
                *v = 0;
            }
            cm.seed = splitmix64(&mut rng_counter);
        }

        // Assignment phase
        let mut h012 = [0u32; 5];
        for i in (0..size as usize).rev() {
            let hash = reverse_order[i];
            let val = hash_to_value[&hash];
            let (i1, i2, i3) = cm.get_hash_from_hash(hash);
            let found = reverse_h[i] as usize;
            h012[0] = i1;
            h012[1] = i2;
            h012[2] = i3;
            h012[3] = h012[0];
            h012[4] = h012[1];
            cm.data[h012[found] as usize] =
                val ^ cm.data[h012[found + 1] as usize] ^ cm.data[h012[found + 2] as usize];
        }

        Ok(cm)
    }

    /// Look up the value for a key.
    ///
    /// **The key must have been in the original set.** If it wasn't, the
    /// return value is undefined. Use [`VerifiedConstMap`] to detect missing keys.
    #[inline]
    pub fn get(&self, key: &str) -> u64 {
        let hash = mixsplit(xxh64::xxh64(key.as_bytes(), 0), self.seed);
        let (h0, h1, h2) = self.get_hash_from_hash(hash);
        self.data[h0 as usize] ^ self.data[h1 as usize] ^ self.data[h2 as usize]
    }

    /// Number of u64 entries in the backing array.
    pub fn data_len(&self) -> usize {
        self.data.len()
    }

    fn with_parameters(size: u32) -> Self {
        let mut segment_length = calculate_segment_length(size);
        if segment_length > 262144 {
            segment_length = 262144;
        }
        let segment_length_mask = segment_length - 1;
        let mut capacity = 0u32;
        if size > 1 {
            let size_factor = calculate_size_factor(size);
            capacity = (size as f64 * size_factor).round() as u32;
        }
        let mut total_segment_count = (capacity + segment_length - 1) / segment_length;
        if total_segment_count < 3 {
            total_segment_count = 3;
        }
        let segment_count = total_segment_count - 2;
        let segment_count_length = segment_count * segment_length;
        let data = vec![0u64; (total_segment_count * segment_length) as usize];

        Self {
            seed: 0,
            segment_length,
            segment_length_mask,
            segment_count,
            segment_count_length,
            data,
        }
    }

    #[inline(always)]
    fn get_hash_from_hash(&self, hash: u64) -> (u32, u32, u32) {
        let hi = ((hash as u128 * self.segment_count_length as u128) >> 64) as u32;
        let h0 = hi;
        let mut h1 = h0 + self.segment_length;
        let mut h2 = h1 + self.segment_length;
        h1 ^= (hash >> 18) as u32 & self.segment_length_mask;
        h2 ^= hash as u32 & self.segment_length_mask;
        (h0, h1, h2)
    }
}

// ── VerifiedConstMap ────────────────────────────────────────────────

/// Like [`ConstMap`] but additionally stores verification fingerprints.
///
/// On lookup, the fingerprint is checked. If it doesn't match, [`NOT_FOUND`]
/// is returned. This detects missing keys with ~2^-64 false positive probability,
/// at the cost of doubling memory (~18 bytes/key instead of ~9).
pub struct VerifiedConstMap {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count: u32,
    segment_count_length: u32,
    data: Vec<u64>,
    checks: Vec<u64>,
}

impl VerifiedConstMap {
    /// Build a `VerifiedConstMap` from parallel slices of keys and values.
    pub fn new(keys: &[&str], values: &[u64]) -> Result<Self, ConstMapError> {
        if keys.len() != values.len() {
            return Err(ConstMapError::LengthMismatch);
        }
        if keys.is_empty() {
            return Ok(Self {
                seed: 0,
                segment_length: 0,
                segment_length_mask: 0,
                segment_count: 0,
                segment_count_length: 0,
                data: Vec::new(),
                checks: Vec::new(),
            });
        }

        // Build the base ConstMap first, then reconstruct with checks.
        let n = keys.len();
        let hashed: Vec<u64> = keys.iter().map(|k| xxh64::xxh64(k.as_bytes(), 0)).collect();

        let size = n as u32;
        let mut segment_length = calculate_segment_length(size);
        if segment_length > 262144 {
            segment_length = 262144;
        }
        let segment_length_mask = segment_length - 1;
        let mut cap = 0u32;
        if size > 1 {
            cap = (size as f64 * calculate_size_factor(size)).round() as u32;
        }
        let mut total = (cap + segment_length - 1) / segment_length;
        if total < 3 {
            total = 3;
        }
        let segment_count = total - 2;
        let segment_count_length = segment_count * segment_length;
        let array_len = (total * segment_length) as usize;

        let mut vm = Self {
            seed: 0,
            segment_length,
            segment_length_mask,
            segment_count,
            segment_count_length,
            data: vec![0u64; array_len],
            checks: vec![0u64; array_len],
        };

        let capacity = array_len as u32;
        let mut rng_counter: u64 = 1;
        vm.seed = splitmix64(&mut rng_counter);

        let mut alone = vec![0u32; array_len];
        let mut t2count = vec![0u8; array_len];
        let mut t2hash = vec![0u64; array_len];
        let mut reverse_h = vec![0u8; n];
        let mut reverse_order = vec![0u64; n + 1];
        reverse_order[n] = 1;

        let mut hash_to_value = std::collections::HashMap::with_capacity(n);

        for iterations in 0..=MAX_ITERATIONS {
            if iterations > MAX_ITERATIONS {
                return Err(ConstMapError::ConstructionFailed);
            }

            if size > 4 && size < 1_000_000 {
                match iterations % 4 {
                    2 => {
                        vm.segment_length /= 2;
                        vm.segment_length_mask = vm.segment_length - 1;
                        vm.segment_count = vm.segment_count * 2 + 2;
                        vm.segment_count_length = vm.segment_count * vm.segment_length;
                    }
                    3 => {
                        vm.segment_length *= 2;
                        vm.segment_length_mask = vm.segment_length - 1;
                        vm.segment_count = vm.segment_count / 2 - 1;
                        vm.segment_count_length = vm.segment_count * vm.segment_length;
                    }
                    _ => {}
                }
            }

            let mut block_bits = 1u32;
            while (1u32 << block_bits) < vm.segment_count {
                block_bits += 1;
            }
            let block_count = 1usize << block_bits;
            let mut start_pos = vec![0u32; block_count];
            for (i, sp) in start_pos.iter_mut().enumerate() {
                *sp = ((i as u64 * size as u64) >> block_bits) as u32;
            }

            for &key in &hashed {
                let hash = mixsplit(key, vm.seed);
                let mut seg_idx = (hash >> (64 - block_bits)) as usize;
                while reverse_order[start_pos[seg_idx] as usize] != 0 {
                    seg_idx += 1;
                    seg_idx &= block_count - 1;
                }
                reverse_order[start_pos[seg_idx] as usize] = hash;
                start_pos[seg_idx] += 1;
            }

            let mut has_error = false;
            for i in 0..size {
                let hash = reverse_order[i as usize];
                let (i1, i2, i3) = vm.get_hash_from_hash(hash);
                t2count[i1 as usize] += 4;
                t2hash[i1 as usize] ^= hash;
                t2count[i2 as usize] += 4;
                t2count[i2 as usize] ^= 1;
                t2hash[i2 as usize] ^= hash;
                t2count[i3 as usize] += 4;
                t2count[i3 as usize] ^= 2;
                t2hash[i3 as usize] ^= hash;

                if t2hash[i1 as usize] & t2hash[i2 as usize] & t2hash[i3 as usize] == 0
                    && ((t2hash[i1 as usize] == 0 && t2count[i1 as usize] == 8)
                        || (t2hash[i2 as usize] == 0 && t2count[i2 as usize] == 8)
                        || (t2hash[i3 as usize] == 0 && t2count[i3 as usize] == 8))
                {
                    return Err(ConstMapError::DuplicateHash);
                }
                if t2count[i1 as usize] < 4 || t2count[i2 as usize] < 4 || t2count[i3 as usize] < 4
                {
                    has_error = true;
                }
            }

            if has_error {
                for v in reverse_order[..n].iter_mut() {
                    *v = 0;
                }
                for v in t2count[..capacity as usize].iter_mut() {
                    *v = 0;
                }
                for v in t2hash[..capacity as usize].iter_mut() {
                    *v = 0;
                }
                vm.seed = splitmix64(&mut rng_counter);
                continue;
            }

            let mut q_size = 0usize;
            for i in 0..capacity {
                alone[q_size] = i;
                if (t2count[i as usize] >> 2) == 1 {
                    q_size += 1;
                }
            }

            let mut stack_size = 0u32;
            let seg_len = vm.segment_length;
            let seg_len_to_minus = seg_len ^ (0u32.wrapping_sub(2 * seg_len));

            while q_size > 0 {
                q_size -= 1;
                let index = alone[q_size];
                if (t2count[index as usize] >> 2) == 1 {
                    let hash = t2hash[index as usize];
                    let found = t2count[index as usize] & 3;
                    reverse_h[stack_size as usize] = found;
                    reverse_order[stack_size as usize] = hash;
                    stack_size += 1;

                    let h01 = (hash >> 18) as u32 & vm.segment_length_mask;
                    let h02 = hash as u32 & vm.segment_length_mask;

                    let is0 = 0u32.wrapping_sub((found.wrapping_sub(1)) as u32 >> 7);
                    let is1 = 0u32.wrapping_sub((found & 1) as u32);
                    let is2 = 0u32.wrapping_sub((found >> 1) as u32);

                    let other1 = index.wrapping_add(seg_len ^ (seg_len_to_minus & is2));
                    let other2 = index.wrapping_sub(seg_len ^ (seg_len_to_minus & is0));
                    let other1 = other1 ^ ((h01 & !is2) ^ (h02 & !is0));
                    let other2 = other2 ^ ((h01 & !is0) ^ (h02 & !is1));

                    let f1 = (is0 & 1 | is1 & 2) as u8;
                    let f2 = (is0 & 2 | is2 & 1) as u8;

                    alone[q_size] = other1;
                    if (t2count[other1 as usize] >> 2) == 2 {
                        q_size += 1;
                    }
                    t2count[other1 as usize] -= 4;
                    t2count[other1 as usize] ^= f1;
                    t2hash[other1 as usize] ^= hash;

                    alone[q_size] = other2;
                    if (t2count[other2 as usize] >> 2) == 2 {
                        q_size += 1;
                    }
                    t2count[other2 as usize] -= 4;
                    t2count[other2 as usize] ^= f2;
                    t2hash[other2 as usize] ^= hash;
                }
            }

            if stack_size == size {
                hash_to_value.clear();
                for i in 0..n {
                    hash_to_value.insert(mixsplit(hashed[i], vm.seed), values[i]);
                }
                break;
            }

            for v in reverse_order[..n].iter_mut() {
                *v = 0;
            }
            for v in t2count[..capacity as usize].iter_mut() {
                *v = 0;
            }
            for v in t2hash[..capacity as usize].iter_mut() {
                *v = 0;
            }
            vm.seed = splitmix64(&mut rng_counter);
        }

        // Assignment phase with fingerprints
        let mut h012 = [0u32; 5];
        for i in (0..size as usize).rev() {
            let hash = reverse_order[i];
            let val = hash_to_value[&hash];
            let fp = fingerprint(hash);
            let (i1, i2, i3) = vm.get_hash_from_hash(hash);
            let found = reverse_h[i] as usize;
            h012[0] = i1;
            h012[1] = i2;
            h012[2] = i3;
            h012[3] = h012[0];
            h012[4] = h012[1];
            vm.data[h012[found] as usize] =
                val ^ vm.data[h012[found + 1] as usize] ^ vm.data[h012[found + 2] as usize];
            vm.checks[h012[found] as usize] =
                fp ^ vm.checks[h012[found + 1] as usize] ^ vm.checks[h012[found + 2] as usize];
        }

        Ok(vm)
    }

    /// Look up the value for a key. Returns [`NOT_FOUND`] if the key was not
    /// in the original set.
    #[inline]
    pub fn get(&self, key: &str) -> u64 {
        if self.data.is_empty() {
            return NOT_FOUND;
        }
        let hash = mixsplit(xxh64::xxh64(key.as_bytes(), 0), self.seed);
        let (h0, h1, h2) = self.get_hash_from_hash(hash);
        let fp = self.checks[h0 as usize] ^ self.checks[h1 as usize] ^ self.checks[h2 as usize];
        if fp != fingerprint(hash) {
            return NOT_FOUND;
        }
        self.data[h0 as usize] ^ self.data[h1 as usize] ^ self.data[h2 as usize]
    }

    #[inline(always)]
    fn get_hash_from_hash(&self, hash: u64) -> (u32, u32, u32) {
        let hi = ((hash as u128 * self.segment_count_length as u128) >> 64) as u32;
        let h0 = hi;
        let mut h1 = h0 + self.segment_length;
        let mut h2 = h1 + self.segment_length;
        h1 ^= (hash >> 18) as u32 & self.segment_length_mask;
        h2 ^= hash as u32 & self.segment_length_mask;
        (h0, h1, h2)
    }
}

// ── Error ───────────────────────────────────────────────────────────

const MAX_ITERATIONS: u32 = 100;

/// Errors that can occur during [`ConstMap`] or [`VerifiedConstMap`] construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstMapError {
    /// Keys and values slices have different lengths.
    LengthMismatch,
    /// Construction failed after maximum iterations (likely duplicate keys).
    ConstructionFailed,
    /// Two keys produced the same hash (extremely unlikely with good keys).
    DuplicateHash,
}

impl std::fmt::Display for ConstMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LengthMismatch => write!(f, "keys and values must have equal length"),
            Self::ConstructionFailed => write!(f, "failed to construct map after 100 iterations"),
            Self::DuplicateHash => write!(f, "duplicate key hash detected"),
        }
    }
}

impl std::error::Error for ConstMapError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let keys = vec!["apple", "banana", "cherry", "date", "elderberry"];
        let values = vec![100, 200, 300, 400, 500];
        let cm = ConstMap::new(&keys, &values).unwrap();
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(cm.get(k), values[i], "key={}", k);
        }
    }

    #[test]
    fn empty() {
        let cm = ConstMap::new(&[], &[]).unwrap();
        assert_eq!(cm.data_len(), 0);
    }

    #[test]
    fn large() {
        let n = 100_000;
        let keys: Vec<String> = (0..n).map(|i| format!("key-{}", i)).collect();
        let key_refs: Vec<&str> = keys.iter().map(|s| s.as_str()).collect();
        let values: Vec<u64> = (0..n).map(|i| i as u64 * 7).collect();

        let cm = ConstMap::new(&key_refs, &values).unwrap();
        for (i, k) in key_refs.iter().enumerate() {
            assert_eq!(cm.get(k), values[i], "key={}", k);
        }
    }

    #[test]
    fn mismatched_lengths() {
        let result = ConstMap::new(&["a"], &[1, 2]);
        assert_eq!(result.unwrap_err(), ConstMapError::LengthMismatch);
    }

    #[test]
    fn verified_basic() {
        let keys = vec!["apple", "banana", "cherry"];
        let values = vec![10, 20, 30];
        let vm = VerifiedConstMap::new(&keys, &values).unwrap();
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(vm.get(k), values[i]);
        }
        assert_eq!(vm.get("missing"), NOT_FOUND);
    }

    #[test]
    fn verified_large() {
        let n = 100_000;
        let keys: Vec<String> = (0..n).map(|i| format!("key-{}", i)).collect();
        let key_refs: Vec<&str> = keys.iter().map(|s| s.as_str()).collect();
        let values: Vec<u64> = (0..n).map(|i| i as u64).collect();

        let vm = VerifiedConstMap::new(&key_refs, &values).unwrap();
        for (i, k) in key_refs.iter().enumerate() {
            assert_eq!(vm.get(k), values[i]);
        }
        // Check some keys that weren't in the set
        assert_eq!(vm.get("nonexistent-key-abc"), NOT_FOUND);
        assert_eq!(vm.get("another-missing"), NOT_FOUND);
    }
}
