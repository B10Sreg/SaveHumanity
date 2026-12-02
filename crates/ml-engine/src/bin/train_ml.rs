use std::path::PathBuf;

use ml_engine::trainer::train_and_save_model;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("crates/ml-engine/models/shield-mlp-v2.safetensors"));

    let epochs: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(350);

    println!("🧠 Training 100% Pure Rust Candle MLP ({epochs} epochs) -> {}", out_path.display());
    let report = train_and_save_model(&out_path, epochs)?;
    println!(
        "✅ Training complete! samples={} | epochs={} | final_loss={:.5} | train_accuracy={:.2}%",
        report.samples,
        report.epochs,
        report.final_loss,
        report.train_accuracy * 100.0
    );
    Ok(())
}
