//! Criterion benchmark measuring `bold-shield` request evaluation throughput.

use bold_shield::{ResourceType, Shield, ShieldConfig, ShieldRequest};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use url::Url;

fn bench_shield_evaluate(c: &mut Criterion) {
    let shield = Shield::new(ShieldConfig::default()).expect("baseline shield");
    let source = Url::parse("https://news.example/article").unwrap();
    let sample_urls = [
        ("https://ad.doubleclick.net/ddm/activity/src=1", ResourceType::Image),
        ("https://www.google-analytics.com/analytics.js", ResourceType::Script),
        ("https://connect.facebook.net/en_US/fbevents.js", ResourceType::Script),
        ("https://example.com/assets/app.js", ResourceType::Script),
        ("https://shop.example/item?id=9&utm_source=mail&fbclid=abc", ResourceType::Document),
        ("https://cdn.example.org/photo.webp", ResourceType::Image),
    ];
    let requests: Vec<ShieldRequest> = sample_urls
        .into_iter()
        .map(|(u, rt)| ShieldRequest::get(Url::parse(u).unwrap(), source.clone(), rt))
        .collect();

    c.bench_function("shield_baseline_batch_6_requests", |b| {
        b.iter(|| {
            for req in &requests {
                black_box(shield.evaluate(req));
            }
        });
    });
}

criterion_group!(benches, bench_shield_evaluate);
criterion_main!(benches);
