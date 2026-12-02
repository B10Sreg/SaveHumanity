use std::path::Path;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::{loss, ops, AdamW, Linear, Optimizer, ParamsAdamW, VarBuilder, VarMap};
use shared_types::{ShieldError, ShieldResult};

use crate::dataset::generate_training_dataset;
use crate::neural::{HIDDEN_1, HIDDEN_2, NUM_CLASSES};
use crate::rules::{FastRuleLayer, FEATURE_DIM};

/// Training & validation metrics returned after Pure-Rust Candle mini-batch fine-tuning.
#[derive(Debug, Clone)]
pub struct TrainingReport {
    pub total_samples: usize,
    pub train_samples: usize,
    pub val_samples: usize,
    pub epochs: usize,
    pub batch_size: usize,
    pub warm_started: bool,
    pub best_val_loss: f32,
    pub best_val_accuracy: f32,
    pub final_train_loss: f32,
    pub final_train_accuracy: f32,
}

/// Fine-tunes (or trains from scratch) the 24 -> 32 -> 16 -> 5 Pure-Rust Candle MLP
/// using mini-batch `AdamW` + cosine learning-rate decay + validation checkpointing
/// over `total_samples` (e.g., 10,000 Russian examples) and saves weights to `output_safetensors`.
pub fn train_and_save_model(
    output_safetensors: &Path,
    total_samples: usize,
    epochs: usize,
    batch_size: usize,
) -> ShieldResult<TrainingReport> {
    let device = Device::Cpu;
    let rules = FastRuleLayer::new()?;
    let samples = generate_training_dataset(total_samples, 2026_12_02);
    let n = samples.len();

    // 90% train / 10% validation split
    let val_count = (n / 10).max(50).min(n / 2);
    let train_count = n - val_count;

    let mut train_x_rows: Vec<[f32; FEATURE_DIM]> = Vec::with_capacity(train_count);
    let mut train_y_rows: Vec<u32> = Vec::with_capacity(train_count);
    let mut val_x_flat: Vec<f32> = Vec::with_capacity(val_count * FEATURE_DIM);
    let mut val_y_vec: Vec<u32> = Vec::with_capacity(val_count);

    for (idx, s) in samples.iter().enumerate() {
        let out = rules.analyze(&s.text);
        if idx < train_count {
            train_x_rows.push(out.features);
            train_y_rows.push(s.label);
        } else {
            val_x_flat.extend_from_slice(&out.features);
            val_y_vec.push(s.label);
        }
    }

    let val_x = Tensor::from_vec(val_x_flat, (val_count, FEATURE_DIM), &device)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let val_y = Tensor::from_vec(val_y_vec.clone(), val_count, &device)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    let mut varmap = VarMap::new();
    let vb = VarBuilder::from_varmap(&varmap, DType::F32, &device);

    let fc1: Linear = candle_nn::linear(FEATURE_DIM, HIDDEN_1, vb.pp("fc1"))
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let fc2: Linear = candle_nn::linear(HIDDEN_1, HIDDEN_2, vb.pp("fc2"))
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let fc3: Linear = candle_nn::linear(HIDDEN_2, NUM_CLASSES, vb.pp("fc3"))
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    // Warm-start fine-tuning if existing safetensors checkpoint exists
    let warm_started = if output_safetensors.is_file() {
        varmap.load(output_safetensors).is_ok()
    } else {
        false
    };

    let base_lr = if warm_started { 0.005 } else { 0.012 };
    let mut opt = AdamW::new(
        varmap.all_vars(),
        ParamsAdamW {
            lr: base_lr,
            weight_decay: 0.002,
            ..Default::default()
        },
    )
    .map_err(|e| ShieldError::MlInference(e.to_string()))?;

    let effective_bs = batch_size.clamp(32, train_count.max(32));
    let mut order: Vec<usize> = (0..train_count).collect();
    let mut rng_state: u64 = 0x9e3779b97f4a7c15;

    let mut best_val_loss = f32::INFINITY;
    let mut best_val_accuracy = 0.0_f32;
    let mut final_train_loss = 0.0_f32;

    if let Some(parent) = output_safetensors.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ShieldError::MlInference(format!("Create model dir: {e}")))?;
    }

    for epoch in 0..epochs {
        // Cosine annealing learning rate schedule
        let progress = (epoch as f64) / (epochs.max(1) as f64);
        let lr = base_lr * (0.1 + 0.9 * 0.5 * (1.0 + (std::f64::consts::PI * progress).cos()));
        opt.set_learning_rate(lr);

        // Deterministic Fisher-Yates shuffle each epoch
        for i in (1..order.len()).rev() {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            let j = (rng_state as usize) % (i + 1);
            order.swap(i, j);
        }

        let mut epoch_loss_sum = 0.0_f32;
        let mut batch_count = 0usize;

        for chunk in order.chunks(effective_bs) {
            let bs = chunk.len();
            let mut bx = Vec::with_capacity(bs * FEATURE_DIM);
            let mut by = Vec::with_capacity(bs);
            for &idx in chunk {
                bx.extend_from_slice(&train_x_rows[idx]);
                by.push(train_y_rows[idx]);
            }

            let tx = Tensor::from_vec(bx, (bs, FEATURE_DIM), &device)
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;
            let ty = Tensor::from_vec(by, bs, &device)
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;

            let logits = forward_mlp(&fc1, &fc2, &fc3, &tx)?;
            let l = loss::cross_entropy(&logits, &ty)
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;
            opt.backward_step(&l)
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;

            epoch_loss_sum += l
                .to_scalar::<f32>()
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;
            batch_count += 1;
        }

        final_train_loss = epoch_loss_sum / (batch_count.max(1) as f32);

        // Evaluate validation set every epoch and checkpoint best weights
        let (val_loss, val_acc) = evaluate_split(&fc1, &fc2, &fc3, &val_x, &val_y, &val_y_vec)?;
        if val_loss < best_val_loss {
            best_val_loss = val_loss;
            best_val_accuracy = val_acc;
            varmap
                .save(output_safetensors)
                .map_err(|e| ShieldError::MlInference(format!("Save best safetensors: {e}")))?;
        }
    }

    // Reload best validation checkpoint to measure final train accuracy cleanly
    let _ = varmap.load(output_safetensors);
    let mut full_tx = Vec::with_capacity(train_count * FEATURE_DIM);
    for row in &train_x_rows {
        full_tx.extend_from_slice(row);
    }
    let full_train_x = Tensor::from_vec(full_tx, (train_count, FEATURE_DIM), &device)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let full_train_y = Tensor::from_vec(train_y_rows.clone(), train_count, &device)
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let (_, final_train_accuracy) =
        evaluate_split(&fc1, &fc2, &fc3, &full_train_x, &full_train_y, &train_y_rows)?;

    Ok(TrainingReport {
        total_samples: n,
        train_samples: train_count,
        val_samples: val_count,
        epochs,
        batch_size: effective_bs,
        warm_started,
        best_val_loss,
        best_val_accuracy,
        final_train_loss,
        final_train_accuracy,
    })
}

fn forward_mlp(fc1: &Linear, fc2: &Linear, fc3: &Linear, x: &Tensor) -> ShieldResult<Tensor> {
    let h1 = fc1
        .forward(x)
        .and_then(|t| t.gelu())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let h2 = fc2
        .forward(&h1)
        .and_then(|t| t.gelu())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    fc3.forward(&h2)
        .map_err(|e| ShieldError::MlInference(e.to_string()))
}

fn evaluate_split(
    fc1: &Linear,
    fc2: &Linear,
    fc3: &Linear,
    x: &Tensor,
    y_tensor: &Tensor,
    y_vec: &[u32],
) -> ShieldResult<(f32, f32)> {
    let logits = forward_mlp(fc1, fc2, fc3, x)?;
    let val_loss = loss::cross_entropy(&logits, y_tensor)
        .and_then(|t| t.to_scalar::<f32>())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let preds = ops::softmax(&logits, 1)
        .and_then(|t| t.argmax(1))
        .and_then(|t| t.to_vec1::<u32>())
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;
    let correct = preds
        .iter()
        .zip(y_vec.iter())
        .filter(|(p, t)| p == t)
        .count();
    let acc = (correct as f32) / (y_vec.len().max(1) as f32);
    Ok((val_loss, acc))
}
