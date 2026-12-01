pub mod neural;
pub mod rules;

use std::path::Path;

use shared_types::{MlClassificationResult, OfferClassifier, ShieldResult};

use crate::neural::CandleNeuralLayer;
use crate::rules::{index_to_category, FastRuleLayer};

/// Two-stage 100% Pure Rust ML engine:
/// 1. Fast layer: `aho-corasick` + `regex` for instant trigger matching and financial extraction.
/// 2. Neural layer: HuggingFace `candle` (`BertModel` when `SHIELD_MODEL_DIR` is supplied, or built-in Candle MLP).
pub struct CandleOfferEngine {
    rules: FastRuleLayer,
    neural: CandleNeuralLayer,
}

impl CandleOfferEngine {
    pub fn new(model_dir: Option<&Path>) -> ShieldResult<Self> {
        let rules = FastRuleLayer::new()?;
        let neural = CandleNeuralLayer::load_or_default(model_dir)?;
        Ok(Self { rules, neural })
    }
}

impl OfferClassifier for CandleOfferEngine {
    fn classify_fragments(&self, fragments: &[String]) -> ShieldResult<MlClassificationResult> {
        let combined = fragments.join("\n");
        if combined.trim().is_empty() {
            return Ok(MlClassificationResult {
                category: None,
                risk_score: 0.0,
                matched_triggers: Vec::new(),
                financial_terms: None,
                model_name: self.neural.model_name().to_string(),
                used_neural_layer: true,
            });
        }

        // Stage 1: Aho-Corasick + Regex financial extraction
        let rule_out = self.rules.analyze(&combined);

        let has_recurring = rule_out
            .financial_terms
            .as_ref()
            .and_then(|f| f.recurring_amount_rub)
            .map_or(0.0_f32, |_| 1.0);
        let has_trial = rule_out
            .financial_terms
            .as_ref()
            .and_then(|f| f.trial_amount_rub)
            .map_or(0.0_f32, |_| 1.0);
        let has_period = rule_out
            .financial_terms
            .as_ref()
            .and_then(|f| f.period_days)
            .map_or(0.0_f32, |_| 1.0);
        let density = (combined.chars().count() as f32 / 1000.0).clamp(0.0, 1.0);

        let features = [
            rule_out.category_scores[0],
            rule_out.category_scores[1],
            rule_out.category_scores[2],
            rule_out.category_scores[3],
            has_recurring,
            has_trial,
            has_period,
            density,
        ];

        // Stage 2: Pure-Rust Candle neural inference
        let probs = self.neural.predict_probs(&combined, features)?;

        // probs[0] = Safe, probs[1..=4] = 4 threat classes
        let mut best_threat_idx = 0usize;
        let mut best_threat_prob = 0.0_f32;
        for (idx, &p) in probs[1..].iter().enumerate() {
            if p > best_threat_prob {
                best_threat_prob = p;
                best_threat_idx = idx;
            }
        }

        let safe_prob = probs[0];
        let rule_peak = rule_out
            .category_scores
            .iter()
            .copied()
            .fold(0.0_f32, f32::max);

        // Blend neural probability with rule evidence while preventing false positives on safe text
        let (category, risk_score) = if safe_prob > 0.65 && rule_peak < 0.35 {
            (None, (1.0 - safe_prob).clamp(0.0, 0.20))
        } else {
            let combined_score = (0.65 * best_threat_prob + 0.35 * rule_peak).clamp(0.0, 0.99);
            (index_to_category(best_threat_idx), combined_score)
        };

        Ok(MlClassificationResult {
            category,
            risk_score,
            matched_triggers: rule_out.matched_triggers,
            financial_terms: rule_out.financial_terms,
            model_name: self.neural.model_name().to_string(),
            used_neural_layer: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use shared_types::ThreatCategory;

    use super::*;

    #[test]
    fn candle_engine_classifies_hidden_subscription() {
        let engine = CandleOfferEngine::new(None).expect("engine initializes");
        let res = engine
            .classify_fragments(&[
                "Пробный период 1 день за 1 ₽, далее автоматическое рекуррентное списание 1990 ₽ каждые 7 дней без дополнительного уведомления.".to_string(),
            ])
            .expect("classification succeeds");

        assert!(res.used_neural_layer);
        assert_eq!(res.category, Some(ThreatCategory::HiddenSubscription));
        assert!(res.risk_score >= 0.75, "score was {}", res.risk_score);
        let ft = res.financial_terms.expect("financial terms extracted");
        assert_eq!(ft.trial_amount_rub, Some(1.0));
        assert_eq!(ft.recurring_amount_rub, Some(1990.0));
        assert_eq!(ft.period_days, Some(7));
    }

    #[test]
    fn candle_engine_classifies_microloan_trap() {
        let engine = CandleOfferEngine::new(None).expect("engine initializes");
        let res = engine
            .classify_fragments(&[
                "Сервис не является МФО, оказывает платные услуги подбора займа. Подключено страхование жизни и СМС-информирование за 499 ₽ каждые 5 дней.".to_string(),
            ])
            .expect("classification succeeds");

        assert!(res.used_neural_layer);
        assert_eq!(res.category, Some(ThreatCategory::MicroloanTrap));
        assert!(res.risk_score >= 0.70, "score was {}", res.risk_score);
    }

    #[test]
    fn candle_engine_keeps_safe_text_safe() {
        let engine = CandleOfferEngine::new(None).expect("engine initializes");
        let res = engine
            .classify_fragments(&[
                "Городская публичная библиотека приглашает читателей на бесплатную выставку книг.".to_string(),
            ])
            .expect("classification succeeds");

        assert!(res.used_neural_layer);
        assert_eq!(res.category, None);
        assert!(res.risk_score < 0.25, "safe score was {}", res.risk_score);
    }
}
