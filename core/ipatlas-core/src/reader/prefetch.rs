//! Cross-platform hardware prefetching hints and memory intrinsics.
//!
//! Re-exports `silicon_kit::streaming::prefetch_read_l1` for zero-cost L1/L2 prefetch.

#[inline(always)]
pub fn prefetch_read_l1<T>(ptr: *const T) {
    silicon_kit::streaming::prefetch_read_l1(ptr);
}
