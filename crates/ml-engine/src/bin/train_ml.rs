use std::path::PathBuf;
use std::time::Instant;

use ml_engine::trainer::train_and_save_model;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("crates/ml-engine/models/shield-mlp-v2.safetensors"));

    let total_samples: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000);

    let epochs: usize = std::env::args()
        .nth(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(45);

    let batch_size: usize = std::env::args()
        .nth(4)
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);

    println!(
        "🧠 Fine-tuning Pure-Rust Candle MLP: samples={total_samples}, epochs={epochs}, batch_size={batch_size} -> {}",
        out_path.display()
    );

    let t0 = Instant::now();
    let report = train_and_save_model(&out_path, total_samples, epochs, batch_size)?;
    let elapsed = t0.elapsed();

    println!(
        "✅ Fine-tuning complete in {:.2}s! warm_started={} | total={} (train={}, val={}) | epochs={} | final_train_loss={:.5} | train_acc={:.2}% | best_val_loss={:.5} | best_val_acc={:.2}%",
        elapsed.as_secs_f64(),
        report.warm_started,
        report.total_samples,
        report.train_samples,
        report.val_samples,
        report.epochs,
        report.final_train_loss,
        report.final_train_accuracy * 100.0,
        report.best_val_loss,
        report.best_val_accuracy * 100.0,
    );
    Ok(())
}
