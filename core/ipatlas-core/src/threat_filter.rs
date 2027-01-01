//! Sparse `/32` & `/128` hostile-IP `O(1)` negative pre-filter backed by `fuse-kit::BinaryFuse16`.
//!
//! Encodes sparse threat blocklists (e.g., 50,000–1,000,000 hostile IPs) into `~2.28–2.50 B/IP`
//! with **0% false negatives** and **~0.0015% false positives** (`1 / 65536`), allowing ingress
//! pipelines to reject 99.9985% of clean traffic in ~5 ns before touching mmap'd GeoIP/Threat tables.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fuse_kit::{BinaryFuse16, BinaryFuse16Buf, FuseError};

use crate::models::GeoRecordRef;
use crate::reader::IpAtlasReader;

/// Domain-separated 64-bit key for IPv4 vs IPv6 so `0.0.0.1` never collides with `::1`.
#[inline(always)]
pub fn canonical_ip_key(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => canonical_ipv4_key(v4),
        IpAddr::V6(v6) => canonical_ipv6_key(v6),
    }
}

/// Canonical 64-bit key for an IPv4 `/32` address (tagged with domain bit 0).
#[inline(always)]
pub const fn canonical_ipv4_key(ip: Ipv4Addr) -> u64 {
    (u32::from_be_bytes(ip.octets()) as u64) | (0x4444_0000u64 << 32)
}

/// Canonical 64-bit key for an IPv6 `/128` address (mixed across both 64-bit halves with domain tag).
#[inline(always)]
pub const fn canonical_ipv6_key(ip: Ipv6Addr) -> u64 {
    let raw = u128::from_be_bytes(ip.octets());
    let hi = (raw >> 64) as u64;
    let lo = raw as u64;
    let mut x = hi ^ lo.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x6666_6666_0000_0000;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Owned, 64-byte aligned `BinaryFuse16` pre-filter for sparse hostile IP feeds.
#[derive(Debug, Clone)]
pub struct SparseThreatPreFilter {
    inner: BinaryFuse16Buf,
}

impl SparseThreatPreFilter {
    /// Builds a 16-bit Binary Fuse threat pre-filter from a slice of hostile IP addresses.
    pub fn build(hostile_ips: &[IpAddr]) -> Result<Self, FuseError> {
        let mut keys: Vec<u64> = hostile_ips.iter().copied().map(canonical_ip_key).collect();
        keys.sort_unstable();
        keys.dedup();
        let inner = BinaryFuse16Buf::build(&keys)?;
        Ok(Self { inner })
    }

    /// Builds a 16-bit Binary Fuse threat pre-filter directly from hostile IPv4 `/32` addresses.
    pub fn build_v4(hostile_v4: &[Ipv4Addr]) -> Result<Self, FuseError> {
        let mut keys: Vec<u64> = hostile_v4.iter().copied().map(canonical_ipv4_key).collect();
        keys.sort_unstable();
        keys.dedup();
        let inner = BinaryFuse16Buf::build(&keys)?;
        Ok(Self { inner })
    }

    /// Returns a zero-copy view over this pre-filter.
    #[inline]
    pub fn view(&self) -> SparseThreatPreFilterView<'_> {
        SparseThreatPreFilterView {
            inner: self.inner.view(),
        }
    }

    /// Returns `true` if `ip` may be in the hostile set (0% false negatives, ~0.0015% FP).
    #[inline(always)]
    pub fn may_be_hostile(&self, ip: IpAddr) -> bool {
        self.inner.view().contains(canonical_ip_key(ip))
    }

    /// Fast-path IPv4 check avoiding `IpAddr` enum dispatch.
    #[inline(always)]
    pub fn may_be_hostile_v4(&self, ip: Ipv4Addr) -> bool {
        self.inner.view().contains(canonical_ipv4_key(ip))
    }

    /// Guards an [`IpAtlasReader::lookup_ref`] call: returns `None` immediately in `O(1)`
    /// for clean IPs, only consulting the authoritative `IpAtlasReader` on rare filter hits.
    #[inline]
    pub fn guarded_lookup_ref<'a>(
        &self,
        reader: &'a IpAtlasReader,
        ip: IpAddr,
    ) -> Option<GeoRecordRef<'a>> {
        if !self.may_be_hostile(ip) {
            return None;
        }
        reader.lookup_ref(ip)
    }

    /// Returns the raw 64-byte aligned serialized container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

/// Zero-copy view over a serialized [`SparseThreatPreFilter`] buffer.
#[derive(Debug, Clone, Copy)]
pub struct SparseThreatPreFilterView<'a> {
    inner: BinaryFuse16<'a>,
}

impl<'a> SparseThreatPreFilterView<'a> {
    /// Validates and mounts a serialized threat pre-filter buffer in zero-copy mode.
    #[inline]
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        Ok(Self {
            inner: BinaryFuse16::from_bytes(bytes)?,
        })
    }

    /// Returns `true` if `ip` may be in the hostile set (0% false negatives, ~0.0015% FP).
    #[inline(always)]
    pub fn may_be_hostile(&self, ip: IpAddr) -> bool {
        self.inner.contains(canonical_ip_key(ip))
    }

    /// Fast-path IPv4 check.
    #[inline(always)]
    pub fn may_be_hostile_v4(&self, ip: Ipv4Addr) -> bool {
        self.inner.contains(canonical_ipv4_key(ip))
    }

    /// Number of unique hostile IPs encoded in this filter.
    #[inline(always)]
    pub const fn hostile_count(&self) -> u64 {
        self.inner.key_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_domain_separation_v4_vs_v6() {
        let v4 = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_ne!(canonical_ip_key(v4), canonical_ip_key(v6));
    }

    #[test]
    fn test_sparse_threat_prefilter_zero_fn_and_low_fp() {
        let mut hostile = Vec::with_capacity(10_000);
        for i in 0..10_000u32 {
            let ip = Ipv4Addr::from(0x0B00_0000u32.wrapping_add(i.wrapping_mul(2654435761)));
            hostile.push(IpAddr::V4(ip));
        }

        let filter = SparseThreatPreFilter::build(&hostile).expect("build filter");
        let view = SparseThreatPreFilterView::from_bytes(filter.as_bytes()).expect("valid view");
        assert_eq!(view.hostile_count(), 10_000);

        // 0% false negatives
        for &ip in &hostile {
            assert!(view.may_be_hostile(ip), "false negative for {ip}");
        }

        // Low false positive rate (< 0.1%) across 50,000 clean IPs
        let hostile_set: HashSet<IpAddr> = hostile.into_iter().collect();
        let mut fp = 0usize;
        let mut clean_tested = 0usize;
        for i in 0..50_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x5E00_0000u32.wrapping_add(i * 17)));
            if !hostile_set.contains(&ip) {
                clean_tested += 1;
                if view.may_be_hostile(ip) {
                    fp += 1;
                }
            }
        }
        let fp_rate = (fp as f64) / (clean_tested as f64);
        assert!(fp_rate < 0.001, "unexpectedly high FP rate: {fp_rate}");

        // 1-bit flip in header seed (offset 24) must be rejected by container checksum
        let mut corrupt = filter.as_bytes().to_vec();
        corrupt[24] ^= 0x01;
        assert!(SparseThreatPreFilterView::from_bytes(&corrupt).is_err());
    }
}
