use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use ipatlas_core::reader::branchless::{
    branchless_search_u32, branchless_search_u32_batch4, branchless_search_u32_batch8,
};

fn build_sorted_table(n: usize) -> Vec<u32> {
    (0..n).map(|i| (i as u32).wrapping_mul(17)).collect()
}

fn build_queries(n: usize, max_val: u32) -> Vec<u32> {
    let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
    (0..n)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 32) as u32) % max_val
        })
        .collect()
}

fn bench_batch_mlp(c: &mut Criterion) {
    let table_len = 2_000_000usize; // 8 MiB (exceeds L2 cache)
    let queries_len = 8192usize;
    let table = build_sorted_table(table_len);
    let queries = build_queries(queries_len, (table_len as u32) * 17);

    let mut group = c.benchmark_group("branchless_mlp_2M_8MiB");
    group.throughput(Throughput::Elements(queries_len as u64));

    group.bench_function("serial_1x", |b| {
        b.iter(|| {
            let mut acc = 0usize;
            for &q in &queries {
                if let Some(i) = branchless_search_u32(black_box(&table), black_box(q)) {
                    acc ^= i;
                }
            }
            black_box(acc)
        });
    });

    group.bench_function("interleaved_batch4", |b| {
        b.iter(|| {
            let mut acc = 0usize;
            for chunk in queries.chunks_exact(4) {
                let res = branchless_search_u32_batch4(
                    black_box(&table),
                    [
                        black_box(chunk[0]),
                        black_box(chunk[1]),
                        black_box(chunk[2]),
                        black_box(chunk[3]),
                    ],
                );
                for idx in res.into_iter().flatten() {
                    acc ^= idx;
                }
            }
            black_box(acc)
        });
    });

    group.bench_function("interleaved_batch8", |b| {
        b.iter(|| {
            let mut acc = 0usize;
            for chunk in queries.chunks_exact(8) {
                let res = branchless_search_u32_batch8(
                    black_box(&table),
                    [
                        black_box(chunk[0]),
                        black_box(chunk[1]),
                        black_box(chunk[2]),
                        black_box(chunk[3]),
                        black_box(chunk[4]),
                        black_box(chunk[5]),
                        black_box(chunk[6]),
                        black_box(chunk[7]),
                    ],
                );
                for idx in res.into_iter().flatten() {
                    acc ^= idx;
                }
            }
            black_box(acc)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_batch_mlp);
criterion_main!(benches);
