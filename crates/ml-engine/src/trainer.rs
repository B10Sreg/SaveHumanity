use std::path::Path;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::{loss, ops, AdamW, Linear, Optimizer, ParamsAdamW, VarBuilder, VarMap};
use shared_types::{ShieldError, ShieldResult};

use crate::dataset::training_dataset;
use crate::neural::{HIDDEN_1, HIDDEN_2, NUM_CLASSES};
use crate::rules::{FastRuleLayer, FEATURE_DIM};

/// Training metrics returned after Pure-Rust Candle gradient-descent optimization.
#[derive(Debug, Clone)]
pub struct TrainingReport {
    pub epochs: usize,
    pub samples: usize,
    pub final_loss: f32,
    pub train_accuracy: f32,
}

/// Trains the 24 -> 32 -> 16 -> 5 Pure-Rust Candle MLP using `AdamW` + `cross_entropy`
/// over the curated Russian dataset and saves the trained weights to `output_safetensors`.
pub fn train_and_save_model(
    output_safetensors: &Path,
    epochs: usize,
) -> ShieldResult<TrainingReport> {
    let device = Device::Cpu;
    let rules = FastRuleLayer::new()?;
    let samples = training_dataset();
    let n = samples.len();

    let mut x_flat: Vec<f32> = Vec::with_capacity(n * FEATURE_DIM);
    let mut y_labels: Vec<u32> = Vec::with_capacity(n);

    for s in &samples {
        let out = rules.analyze(s.text);
        x_flat.extend_from_slice(&out.features);
        y_labels.push(s.label);
    }

    let x = Tensor::from_vec(x_flat, (n, FEATURE_DIM), &device)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let y = Tensor::from_vec(y_labels.clone(), n, &device)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    let varmap = VarMap::new();
    let vb = VarBuilder::from_varmap(&varmap, DType::F32, &device);

    let fc1: Linear = candle_nn::linear(FEATURE_DIM, HIDDEN_1, vb.pp("fc1"))
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let fc2: Linear = candle_nn::linear(HIDDEN_1, HIDDEN_2, vb.pp("fc2"))
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let fc3: Linear = candle_nn::linear(HIDDEN_2, NUM_CLASSES, vb.pp("fc3"))
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    let mut opt = AdamW::new(
        varmap.all_vars(),
        ParamsAdamW {
            lr: 0.015,
            weight_decay: 0.002,
            ..Default::default()
        },
    )
    .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    let mut final_loss = 0.0_f32;
    for _epoch in 0..epochs {
        let h1 = fc1
            .forward(&x)
            .and_then(|t| t.gelu())
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;
        let h2 = fc2
            .forward(&h1)
            .and_then(|t| t.gelu())
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;
        let logits = fc3
            .forward(&h2)
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let l = loss::cross_entropy(&logits, &y)
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;
        opt.backward_step(&l)
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;
        final_loss = l
            .to_scalar::<f32>()
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    }

    // Compute final training accuracy
    let h1 = fc1
        .forward(&x)
        .and_then(|t| t.gelu())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let h2 = fc2
        .forward(&h1)
        .and_then(|t| t.gelu())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let logits = fc3
        .forward(&h2)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let probs = ops::softmax(&logits, 1)
        .and_then(|t| t.argmax(1))
        .and_then(|t| t.to_vec1::<u32>())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    let correct = probs
        .iter()
        .zip(y_labels.iter())
        .filter(|(p, t)| p == t)
        .count();
    let train_accuracy = (correct as f32) / (n as f32);

    if let Some(parent) = output_safetensors.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ShieldError::MlInference(format!("Create model dir: {e}")))?;
    }
    varmap
        .save(output_safetensors)
        .map_err(|e| ShieldError::MlInference(format!("Save safetensors: {e}")))?;

    Ok(TrainingReport {
        epochs,
        samples: n,
        final_loss,
        train_accuracy,
    })
}
