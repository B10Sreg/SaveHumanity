use std::path::Path;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::{ops, Linear, VarBuilder};
use candle_transformers::models::bert::{BertModel, Config as BertConfig};
use shared_types::{ShieldError, ShieldResult};
use tokenizers::Tokenizer;
use tracing::{info, warn};

use crate::rules::FEATURE_DIM;

/// Number of output logits: [Safe, HiddenSubscription, MicroloanTrap, PhishingTyposquatting, ManipulativeUi].
pub const NUM_CLASSES: usize = 5;
pub const HIDDEN_1: usize = 32;
pub const HIDDEN_2: usize = 16;

/// Pure-Rust Candle neural inference engine.
/// - If `SHIELD_MODEL_DIR` contains a HuggingFace BERT model (`config.json`, `tokenizer.json`,
///   `model.safetensors`), loads `BertModel` + classification head via `candle-transformers`.
/// - Otherwise loads our Pure-Rust AdamW-trained 24 -> 32 -> 16 -> 5 Candle MLP from safetensors!
pub enum CandleNeuralLayer {
    Bert {
        model: BertModel,
        tokenizer: Tokenizer,
        classifier_head: Linear,
        device: Device,
        model_label: String,
    },
    TrainedMlp {
        fc1: Linear,
        fc2: Linear,
        fc3: Linear,
        device: Device,
        model_label: String,
    },
}

impl CandleNeuralLayer {
    /// Attempts to load a local BERT model from `model_dir` if provided; otherwise loads
    /// the Pure-Rust AdamW-trained `shield-mlp-v2.safetensors` model.
    pub fn load_or_default(model_dir: Option<&Path>) -> ShieldResult<Self> {
        let device = Device::Cpu;
        if let Some(dir) = model_dir {
            match Self::try_load_bert(dir, &device) {
                Ok(bert) => {
                    info!("Loaded Pure-Rust Candle BERT model from {}", dir.display());
                    return Ok(bert);
                }
                Err(err) => {
                    warn!(
                        "Could not load external BERT model from {} ({err}); using trained Candle MLP",
                        dir.display()
                    );
                }
            }
        }
        Self::load_trained_mlp(device)
    }

    /// Loads trained 24 -> 32 -> 16 -> 5 MLP weights from a safetensors byte slice.
    pub fn from_mlp_safetensors_bytes(
        bytes: Vec<u8>,
        device: Device,
        label: &str,
    ) -> ShieldResult<Self> {
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device)
            .map_err(|e| ShieldError::MlInference(format!("Load MLP safetensors: {e}")))?;

        let fc1 = candle_nn::linear(FEATURE_DIM, HIDDEN_1, vb.pp("fc1"))
            .map_err(|e| ShieldError::MlInference(format!("Load fc1: {e}")))?;
        let fc2 = candle_nn::linear(HIDDEN_1, HIDDEN_2, vb.pp("fc2"))
            .map_err(|e| ShieldError::MlInference(format!("Load fc2: {e}")))?;
        let fc3 = candle_nn::linear(HIDDEN_2, NUM_CLASSES, vb.pp("fc3"))
            .map_err(|e| ShieldError::MlInference(format!("Load fc3: {e}")))?;

        Ok(Self::TrainedMlp {
            fc1,
            fc2,
            fc3,
            device,
            model_label: label.to_string(),
        })
    }

    fn load_trained_mlp(device: Device) -> ShieldResult<Self> {
        static EMBEDDED_WEIGHTS: &[u8] = include_bytes!("../models/shield-mlp-v2.safetensors");
        Self::from_mlp_safetensors_bytes(
            EMBEDDED_WEIGHTS.to_vec(),
            device,
            "candle-trained-mlp-v2-safetensors",
        )
    }

    fn try_load_bert(dir: &Path, device: &Device) -> ShieldResult<Self> {
        let config_path = dir.join("config.json");
        let tokenizer_path = dir.join("tokenizer.json");
        let weights_path = dir.join("model.safetensors");

        let config_str = std::fs::read_to_string(&config_path)
            .map_err(|e| ShieldError::MlInference(format!("Read config.json: {e}")))?;
        let config: BertConfig = serde_json::from_str(&config_str)
            .map_err(|e| ShieldError::MlInference(format!("Parse BertConfig: {e}")))?;
        let hidden_size = config.hidden_size;

        let tokenizer = Tokenizer::from_file(&tokenizer_path)
            .map_err(|e| ShieldError::MlInference(format!("Load tokenizer.json: {e}")))?;

        // SAFETY: safetensors mmap is read-only for the lifetime of VarBuilder.
        let vb = unsafe {
            VarBuilder::from_mmaped_safetensors(&[weights_path], DType::F32, device)
                .map_err(|e| ShieldError::MlInference(format!("Load safetensors: {e}")))?
        };

        let model = BertModel::load(vb.clone(), &config)
            .map_err(|e| ShieldError::MlInference(format!("Load BertModel: {e}")))?;

        let classifier_head = candle_nn::linear(hidden_size, NUM_CLASSES, vb.pp("classifier"))
            .or_else(|_| {
                let w = Tensor::zeros((NUM_CLASSES, hidden_size), DType::F32, device)?;
                let b = Tensor::zeros(NUM_CLASSES, DType::F32, device)?;
                Ok::<Linear, candle_core::Error>(Linear::new(w, Some(b)))
            })
            .map_err(|e| ShieldError::MlInference(format!("Init classifier head: {e}")))?;

        let model_label = dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| format!("candle-bert:{n}"))
            .unwrap_or_else(|| "candle-bert-local".to_string());

        Ok(Self::Bert {
            model,
            tokenizer,
            classifier_head,
            device: device.clone(),
            model_label,
        })
    }

    pub fn model_name(&self) -> &str {
        match self {
            Self::Bert { model_label, .. } => model_label,
            Self::TrainedMlp { model_label, .. } => model_label,
        }
    }

    /// Runs Pure-Rust Candle tensor inference and returns softmax probabilities over 5 classes:
    /// `[Safe, HiddenSubscription, MicroloanTrap, PhishingTyposquatting, ManipulativeUi]`.
    pub fn predict_probs(
        &self,
        text: &str,
        feature_vec: [f32; FEATURE_DIM],
    ) -> ShieldResult<[f32; NUM_CLASSES]> {
        match self {
            Self::Bert {
                model,
                tokenizer,
                classifier_head,
                device,
                ..
            } => {
                let encoding = tokenizer
                    .encode(text, true)
                    .map_err(|e| ShieldError::MlInference(format!("Tokenize failed: {e}")))?;
                let mut ids: Vec<u32> = encoding.get_ids().to_vec();
                if ids.is_empty() {
                    ids.push(0);
                }
                if ids.len() > 256 {
                    ids.truncate(256);
                }
                let seq_len = ids.len();
                let token_ids = Tensor::new(ids.as_slice(), device)
                    .and_then(|t| t.unsqueeze(0))
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let token_type_ids = Tensor::zeros((1, seq_len), DType::U32, device)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;

                let hidden = model
                    .forward(&token_ids, &token_type_ids, None)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let cls = hidden
                    .narrow(1, 0, 1)
                    .and_then(|t| t.squeeze(1))
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let logits = classifier_head
                    .forward(&cls)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let probs = ops::softmax(&logits, 1)
                    .and_then(|t| t.squeeze(0))
                    .and_then(|t| t.to_vec1::<f32>())
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;

                let mut out = [0.0_f32; NUM_CLASSES];
                for (i, v) in probs.into_iter().take(NUM_CLASSES).enumerate() {
                    out[i] = v;
                }
                Ok(out)
            }
            Self::TrainedMlp {
                fc1,
                fc2,
                fc3,
                device,
                ..
            } => {
                let input = Tensor::from_slice(&feature_vec, (1, FEATURE_DIM), device)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let h1 = fc1
                    .forward(&input)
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
                    .and_then(|t| t.squeeze(0))
                    .and_then(|t| t.to_vec1::<f32>())
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;

                let mut out = [0.0_f32; NUM_CLASSES];
                for (i, v) in probs.into_iter().take(NUM_CLASSES).enumerate() {
                    out[i] = v;
                }
                Ok(out)
            }
        }
    }
}
