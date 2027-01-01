use std::collections::HashSet;
use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use ipatlas_core::SparseThreatPreFilter;

fn generate_ips(count: usize, base: u32, stride: u32) -> Vec<Ipv4Addr> {
    (0..count)
        .map(|i| Ipv4Addr::from(base.wrapping_add((i as u32).wrapping_mul(stride))))
        .collect()
}

fn bench_threat_prefilter_skewed_traffic(c: &mut Criterion) {
    const HOSTILE_COUNT: usize = 50_000;
    const PACKETS: usize = 16_384;

    let hostile = generate_ips(HOSTILE_COUNT, 0x2D00_0001, 7919);
    let clean = generate_ips(PACKETS, 0x8EFA_0001, 104_729);

    let filter = SparseThreatPreFilter::build_v4(&hostile).expect("build SparseThreatPreFilter");
    let view = filter.view();
    let authoritative_blocklist: HashSet<Ipv4Addr> = hostile.iter().copied().collect();

    // Realistic ingress workload: 95% clean traffic, 5% hostile IPs
    let mut traffic = Vec::with_capacity(PACKETS);
    for i in 0..PACKETS {
        if i % 20 == 0 {
            traffic.push(hostile[(i * 97) % HOSTILE_COUNT]);
        } else {
            traffic.push(clean[i]);
        }
    }

    // Verify exact parity before timing
    let expected_hits = traffic
        .iter()
        .filter(|ip| authoritative_blocklist.contains(ip))
        .count();
    let guarded_hits = traffic
        .iter()
        .filter(|&&ip| view.may_be_hostile_v4(ip) && authoritative_blocklist.contains(&ip))
        .count();
    assert_eq!(expected_hits, guarded_hits, "0% FN/FP parity failed");

    eprintln!(
        "\n[ipatlas 50k hostile /32] SparseThreatPreFilter = {} B ({:.2} B/IP)",
        filter.as_bytes().len(),
        filter.as_bytes().len() as f64 / HOSTILE_COUNT as f64
    );

    let mut group = c.benchmark_group("ipatlas_threat_prefilter_50k_95pct_clean_16384pkt");
    group.throughput(Throughput::Elements(PACKETS as u64));

    group.bench_function("fuse_kit_prefilter_plus_confirm", |b| {
        b.iter(|| {
            let mut blocked = 0usize;
            for &ip in black_box(&traffic) {
                if view.may_be_hostile_v4(ip) && authoritative_blocklist.contains(&ip) {
                    blocked += 1;
                }
            }
            black_box(blocked)
        })
    });

    group.bench_function("direct_hashset_blocklist", |b| {
        b.iter(|| {
            let mut blocked = 0usize;
            for &ip in black_box(&traffic) {
                if authoritative_blocklist.contains(&ip) {
                    blocked += 1;
                }
            }
            black_box(blocked)
        })
    });

    group.finish();
}

criterion_group!(benches, bench_threat_prefilter_skewed_traffic);
criterion_main!(benches);
