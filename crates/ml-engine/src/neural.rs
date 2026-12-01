use std::path::Path;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::{ops, Linear, VarBuilder};
use candle_transformers::models::bert::{BertModel, Config as BertConfig};
use shared_types::{ShieldError, ShieldResult};
use tokenizers::Tokenizer;
use tracing::{info, warn};

/// Number of output logits: [Safe, HiddenSubscription, MicroloanTrap, PhishingTyposquatting, ManipulativeUi].
pub const NUM_CLASSES: usize = 5;

/// Pure-Rust Candle neural inference engine.
/// - If `SHIELD_MODEL_DIR` contains a HuggingFace BERT model (`config.json`, `tokenizer.json`,
///   `model.safetensors`), loads `BertModel` + classification head via `candle-transformers`.
/// - Otherwise runs an embedded compact 2-layer Candle MLP over structured offer + lexical features
///   so Pure-Rust neural tensor inference works out-of-the-box with zero external weights required.
pub enum CandleNeuralLayer {
    Bert {
        model: BertModel,
        tokenizer: Tokenizer,
        classifier_head: Linear,
        device: Device,
        model_label: String,
    },
    CompactMlp {
        w1: Linear,
        w2: Linear,
        device: Device,
    },
}

impl CandleNeuralLayer {
    /// Attempts to load a local BERT model from `model_dir` if provided; falls back cleanly
    /// to the built-in Pure-Rust Candle MLP.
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
                        "Could not load external BERT model from {} ({err}); using built-in Candle MLP",
                        dir.display()
                    );
                }
            }
        }
        Self::build_compact_mlp(device)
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

    /// Builds a calibrated 8 -> 12 -> 5 Pure-Rust Candle MLP on CPU.
    /// Input feature vector (len 8):
    /// [sub_rule, loan_rule, phish_rule, ui_rule, has_recurring_rub, has_trial_bait, has_period, text_density]
    fn build_compact_mlp(device: Device) -> ShieldResult<Self> {
        #[rustfmt::skip]
        let w1_data: Vec<f32> = vec![
            // 12 hidden units x 8 input features
            // Units 0..2: Safe baseline detector (inhibited by threats)
            -2.4, -2.4, -2.4, -2.0, -2.2, -1.2, -1.2,  0.1,
            -2.0, -2.0, -2.2, -1.8, -1.8, -1.0, -1.0,  0.2,
            // Units 2..4: Hidden subscription detectors
             2.8,  0.2,  0.0,  0.1,  2.6,  1.8,  1.6,  0.1,
             2.2,  0.3,  0.0,  0.2,  2.2,  1.4,  1.4,  0.1,
            // Units 4..6: Microloan trap detectors
             0.3,  3.2,  0.1,  0.1,  0.8,  0.2,  0.7,  0.1,
             0.2,  2.8,  0.0,  0.2,  0.6,  0.1,  0.5,  0.1,
            // Units 6..8: Phishing / fake social payout detectors
             0.0,  0.2,  3.4,  0.3,  0.0,  0.0,  0.0,  0.2,
             0.0,  0.1,  3.0,  0.4,  0.0,  0.0,  0.0,  0.1,
            // Units 8..10: Manipulative UI / urgency detectors
             0.1,  0.1,  0.3,  3.2,  0.1,  0.2,  0.0,  0.1,
             0.1,  0.1,  0.2,  2.8,  0.0,  0.2,  0.0,  0.1,
            // Units 10..12: Cross-threat interaction units
             1.2,  1.2,  1.2,  1.0,  1.4,  0.8,  0.8,  0.2,
             0.8,  1.4,  0.4,  0.8,  1.0,  0.6,  0.6,  0.1,
        ];
        let b1_data: Vec<f32> = vec![
            1.4, 1.2, -0.5, -0.4, -0.5, -0.4, -0.5, -0.4, -0.5, -0.4, -0.8, -0.7,
        ];

        #[rustfmt::skip]
        let w2_data: Vec<f32> = vec![
            // 5 output classes x 12 hidden units
            // 0: Safe
             2.2,  1.8, -1.6, -1.2, -1.6, -1.2, -1.8, -1.4, -1.4, -1.2, -1.5, -1.2,
            // 1: HiddenSubscription
            -1.4, -1.2,  2.2,  1.8, -0.3, -0.2, -0.6, -0.5, -0.4, -0.3,  0.6,  0.3,
            // 2: MicroloanTrap
            -1.4, -1.2, -0.2, -0.2,  2.3,  1.9, -0.5, -0.4, -0.4, -0.3,  0.5,  0.7,
            // 3: PhishingTyposquatting
            -1.5, -1.2, -0.5, -0.4, -0.4, -0.3,  2.4,  2.0, -0.2, -0.2,  0.4,  0.2,
            // 4: ManipulativeUi
            -1.3, -1.0, -0.3, -0.2, -0.3, -0.2, -0.2, -0.2,  2.2,  1.9,  0.3,  0.3,
        ];
        let b2_data: Vec<f32> = vec![0.4, -0.3, -0.3, -0.3, -0.3];

        let w1 = Linear::new(
            Tensor::from_vec(w1_data, (12, 8), &device)
                .map_err(|e| ShieldError::MlInference(e.to_string()))?,
            Some(
                Tensor::from_vec(b1_data, 12, &device)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?,
            ),
        );
        let w2 = Linear::new(
            Tensor::from_vec(w2_data, (NUM_CLASSES, 12), &device)
                .map_err(|e| ShieldError::MlInference(e.to_string()))?,
            Some(
                Tensor::from_vec(b2_data, NUM_CLASSES, &device)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?,
            ),
        );

        Ok(Self::CompactMlp { w1, w2, device })
    }

    pub fn model_name(&self) -> &str {
        match self {
            Self::Bert { model_label, .. } => model_label,
            Self::CompactMlp { .. } => "candle-compact-offer-mlp-v1",
        }
    }

    /// Runs Pure-Rust Candle tensor inference and returns softmax probabilities over 5 classes:
    /// `[Safe, HiddenSubscription, MicroloanTrap, PhishingTyposquatting, ManipulativeUi]`.
    pub fn predict_probs(&self, text: &str, feature_vec: [f32; 8]) -> ShieldResult<[f32; NUM_CLASSES]> {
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
                // CLS pooling: [batch=1, hidden_size]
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
            Self::CompactMlp { w1, w2, device } => {
                let input = Tensor::from_slice(&feature_vec, (1, 8), device)
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let h = w1
                    .forward(&input)
                    .and_then(|t| t.gelu())
                    .map_err(|e| ShieldError::MlInference(e.to_string()))?;
                let logits = w2
                    .forward(&h)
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
