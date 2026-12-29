//! Branchless, division-free binary search primitives with explicit prefetch hints.
//!
//! Provides `cmov`-friendly branchless binary search algorithms for contiguous slices.
//! Unlike standard library `slice::binary_search`, branchless binary search maintains a power-of-two
//! or halved search stride that avoids data-dependent branch mispredictions (saving ~15-20 cycles per miss)
//! and eliminates all integer divisions.

/// Performs a branchless binary search over a slice of monotonically increasing `u32` keys.
///
/// Returns the index of the greatest element less than or equal to `target`.
/// If all elements are greater than `target`, returns `None`.
#[inline(always)]
pub fn branchless_search_u32(slice: &[u32], target: u32) -> Option<usize> {
    let mut len = slice.len();
    if len == 0 {
        return None;
    }

    let mut base = 0;
    while len > 1 {
        let half = len >> 1;
        let mid = base + half;
        // Inlined hardware prefetch for cacheline anticipation
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let quarter = half >> 1;
            // SAFETY: Hardware prefetch is purely advisory and ignores out-of-bounds hints.
            unsafe {
                crate::reader::prefetch_read_l1(slice.as_ptr().add(base + quarter));
                crate::reader::prefetch_read_l1(slice.as_ptr().add(mid + quarter));
            }
        }

        // SAFETY: Loop invariant guarantees `base + len <= slice.len()` and `half < len`, so `mid < slice.len()`.
        let cmp = unsafe { *slice.get_unchecked(mid) } <= target;
        base = if cmp { mid } else { base };
        len -= half;
    }

    // SAFETY: Loop invariant guarantees `base < slice.len()` (since `slice.len() > 0`).
    if unsafe { *slice.get_unchecked(base) } <= target {
        Some(base)
    } else {
        None
    }
}

/// Performs a branchless binary search over a slice of items using an extractor closure.
///
/// Extracts a `u32` comparison key from each element and finds the greatest element `<= target`.
#[inline(always)]
pub fn branchless_search_by_key_u32<T, F>(slice: &[T], target: u32, mut key_fn: F) -> Option<usize>
where
    F: FnMut(&T) -> u32,
{
    let mut len = slice.len();
    if len == 0 {
        return None;
    }

    let mut base = 0;
    while len > 1 {
        let half = len >> 1;
        let mid = base + half;

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let quarter = half >> 1;
            // SAFETY: Hardware prefetch is purely advisory and ignores out-of-bounds hints.
            unsafe {
                crate::reader::prefetch_read_l1(slice.as_ptr().add(base + quarter));
                crate::reader::prefetch_read_l1(slice.as_ptr().add(mid + quarter));
            }
        }

        // SAFETY: Loop invariant guarantees `mid < slice.len()`.
        let cmp = key_fn(unsafe { slice.get_unchecked(mid) }) <= target;
        base = if cmp { mid } else { base };
        len -= half;
    }

    // SAFETY: Loop invariant guarantees `base < slice.len()`.
    if key_fn(unsafe { slice.get_unchecked(base) }) <= target {
        Some(base)
    } else {
        None
    }
}

/// Performs a branchless binary search over a slice of items using a `u64` extractor closure.
#[inline(always)]
pub fn branchless_search_by_key_u64<T, F>(slice: &[T], target: u64, mut key_fn: F) -> Option<usize>
where
    F: FnMut(&T) -> u64,
{
    let mut len = slice.len();
    if len == 0 {
        return None;
    }

    let mut base = 0;
    while len > 1 {
        let half = len >> 1;
        let mid = base + half;

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let quarter = half >> 1;
            // SAFETY: Hardware prefetch is purely advisory and ignores out-of-bounds hints.
            unsafe {
                crate::reader::prefetch_read_l1(slice.as_ptr().add(base + quarter));
                crate::reader::prefetch_read_l1(slice.as_ptr().add(mid + quarter));
            }
        }

        // SAFETY: Loop invariant guarantees `mid < slice.len()`.
        let cmp = key_fn(unsafe { slice.get_unchecked(mid) }) <= target;
        base = if cmp { mid } else { base };
        len -= half;
    }

    // SAFETY: Loop invariant guarantees `base < slice.len()`.
    if key_fn(unsafe { slice.get_unchecked(base) }) <= target {
        Some(base)
    } else {
        None
    }
}

/// Performs a branchless binary search over a slice of items using a `u128` extractor closure.
#[inline(always)]
pub fn branchless_search_by_key_u128<T, F>(
    slice: &[T],
    target: u128,
    mut key_fn: F,
) -> Option<usize>
where
    F: FnMut(&T) -> u128,
{
    let mut len = slice.len();
    if len == 0 {
        return None;
    }

    let mut base = 0;
    while len > 1 {
        let half = len >> 1;
        let mid = base + half;

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let quarter = half >> 1;
            // SAFETY: Hardware prefetch is purely advisory and ignores out-of-bounds hints.
            unsafe {
                crate::reader::prefetch_read_l1(slice.as_ptr().add(base + quarter));
                crate::reader::prefetch_read_l1(slice.as_ptr().add(mid + quarter));
            }
        }

        // SAFETY: Loop invariant guarantees `mid < slice.len()`.
        let cmp = key_fn(unsafe { slice.get_unchecked(mid) }) <= target;
        base = if cmp { mid } else { base };
        len -= half;
    }

    // SAFETY: Loop invariant guarantees `base < slice.len()`.
    if key_fn(unsafe { slice.get_unchecked(base) }) <= target {
        Some(base)
    } else {
        None
    }
}

/// Performs 4 independent branchless binary searches in lockstep to exploit Memory-Level Parallelism (MLP).
///
/// Overlaps cache-miss latency across 4 queries inside a single `while len > 1` loop.
#[inline]
pub fn branchless_search_u32_batch4(slice: &[u32], targets: [u32; 4]) -> [Option<usize>; 4] {
    let mut len = slice.len();
    if len == 0 {
        return [None; 4];
    }

    let mut base = [0usize; 4];
    while len > 1 {
        let half = len >> 1;
        let mid0 = base[0] + half;
        let mid1 = base[1] + half;
        let mid2 = base[2] + half;
        let mid3 = base[3] + half;

        // SAFETY: Loop invariant guarantees `base[i] + len <= slice.len()` and `half < len`,
        // so every `mid` is strictly `< slice.len()`.
        let c0 = unsafe { *slice.get_unchecked(mid0) } <= targets[0];
        let c1 = unsafe { *slice.get_unchecked(mid1) } <= targets[1];
        let c2 = unsafe { *slice.get_unchecked(mid2) } <= targets[2];
        let c3 = unsafe { *slice.get_unchecked(mid3) } <= targets[3];

        base[0] = if c0 { mid0 } else { base[0] };
        base[1] = if c1 { mid1 } else { base[1] };
        base[2] = if c2 { mid2 } else { base[2] };
        base[3] = if c3 { mid3 } else { base[3] };
        len -= half;
    }

    // SAFETY: Loop invariant guarantees `base[i] < slice.len()` since `slice.len() > 0`.
    [
        if unsafe { *slice.get_unchecked(base[0]) } <= targets[0] {
            Some(base[0])
        } else {
            None
        },
        if unsafe { *slice.get_unchecked(base[1]) } <= targets[1] {
            Some(base[1])
        } else {
            None
        },
        if unsafe { *slice.get_unchecked(base[2]) } <= targets[2] {
            Some(base[2])
        } else {
            None
        },
        if unsafe { *slice.get_unchecked(base[3]) } <= targets[3] {
            Some(base[3])
        } else {
            None
        },
    ]
}

/// Performs 8 independent branchless binary searches in lockstep to exploit Memory-Level Parallelism (MLP).
#[inline]
pub fn branchless_search_u32_batch8(slice: &[u32], targets: [u32; 8]) -> [Option<usize>; 8] {
    let mut len = slice.len();
    if len == 0 {
        return [None; 8];
    }

    let mut base = [0usize; 8];
    while len > 1 {
        let half = len >> 1;
        let mids = [
            base[0] + half,
            base[1] + half,
            base[2] + half,
            base[3] + half,
            base[4] + half,
            base[5] + half,
            base[6] + half,
            base[7] + half,
        ];

        // SAFETY: Loop invariant guarantees `base[i] + len <= slice.len()` and `half < len`.
        for i in 0..8 {
            if unsafe { *slice.get_unchecked(mids[i]) } <= targets[i] {
                base[i] = mids[i];
            }
        }
        len -= half;
    }

    let mut out = [None; 8];
    for i in 0..8 {
        // SAFETY: Loop invariant guarantees `base[i] < slice.len()`.
        if unsafe { *slice.get_unchecked(base[i]) } <= targets[i] {
            out[i] = Some(base[i]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_branchless_search_u32_basic() {
        let values = [10, 20, 30, 40, 50, 60, 70];
        assert_eq!(branchless_search_u32(&values, 5), None);
        assert_eq!(branchless_search_u32(&values, 10), Some(0));
        assert_eq!(branchless_search_u32(&values, 15), Some(0));
        assert_eq!(branchless_search_u32(&values, 20), Some(1));
        assert_eq!(branchless_search_u32(&values, 45), Some(3));
        assert_eq!(branchless_search_u32(&values, 70), Some(6));
        assert_eq!(branchless_search_u32(&values, 100), Some(6));
    }

    #[test]
    fn test_branchless_search_single_and_empty() {
        let empty: [u32; 0] = [];
        assert_eq!(branchless_search_u32(&empty, 10), None);

        let single = [42];
        assert_eq!(branchless_search_u32(&single, 10), None);
        assert_eq!(branchless_search_u32(&single, 42), Some(0));
        assert_eq!(branchless_search_u32(&single, 100), Some(0));
    }

    #[test]
    fn test_branchless_search_batch4_and_batch8_parity() {
        let data: Vec<u32> = (0..10_000u32).map(|i| i * 3 + 10).collect();
        let empty: [u32; 0] = [];
        assert_eq!(branchless_search_u32_batch4(&empty, [0; 4]), [None; 4]);
        assert_eq!(branchless_search_u32_batch8(&empty, [0; 8]), [None; 8]);

        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..250 {
            let mut t8 = [0u32; 8];
            for slot in &mut t8 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *slot = (seed >> 44) as u32 % 31_000;
            }
            let r4 = branchless_search_u32_batch4(&data, [t8[0], t8[1], t8[2], t8[3]]);
            let r8 = branchless_search_u32_batch8(&data, t8);
            for i in 0..4 {
                assert_eq!(r4[i], branchless_search_u32(&data, t8[i]));
            }
            for i in 0..8 {
                assert_eq!(r8[i], branchless_search_u32(&data, t8[i]));
            }
        }
    }
}
