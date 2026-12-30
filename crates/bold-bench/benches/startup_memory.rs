//! Criterion benchmark measuring cold initialization of Bold's core subsystems.

use bold_engine::{RenderedDocument, Viewport};
use bold_shield::{Shield, ShieldConfig};
use bold_storage::Store;
use criterion::{black_box, criterion_group, criterion_main, Criterion};

fn bench_startup_subsystems(c: &mut Criterion) {
    c.bench_function("shield_baseline_init", |b| {
        b.iter(|| black_box(Shield::new(ShieldConfig::default()).unwrap()));
    });

    c.bench_function("storage_private_open", |b| {
        b.iter(|| black_box(Store::open_private().unwrap()));
    });

    let sample_html = "<!doctype html><html><head><title>Bold</title><style>body{font-size:16px}h1{color:#e8752a}</style></head><body><h1>Bold</h1><p>Fast, lightweight, private browser.</p><a href='https://example.com'>Link</a></body></html>";
    c.bench_function("engine_parse_and_layout_sample", |b| {
        b.iter(|| {
            black_box(RenderedDocument::build(
                sample_html,
                None,
                Viewport::default(),
                &[],
                &[],
            ))
        });
    });
}

criterion_group!(benches, bench_startup_subsystems);
criterion_main!(benches);
