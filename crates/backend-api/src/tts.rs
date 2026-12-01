use std::f32::consts::PI;

use tokio::process::Command;
use tracing::debug;

/// Accessibility local TTS engine for visually impaired users.
/// Uses local Russian `espeak-ng` when installed on the host/container;
/// otherwise synthesizes a calm Pure-Rust 16-bit PCM WAV attention tone fallback.
pub async fn synthesize_russian_wav(text: &str, rate: f32) -> (Vec<u8>, &'static str) {
    let clean_text: String = text.chars().take(600).collect();
    let wpm = ((rate.clamp(0.6, 1.4)) * 155.0).round() as u32;

    if !clean_text.trim().is_empty() {
        if let Ok(output) = Command::new("espeak-ng")
            .args(["-v", "ru", "-s", &wpm.to_string(), "--stdout", &clean_text])
            .output()
            .await
        {
            if output.status.success() && output.stdout.starts_with(b"RIFF") {
                debug!("Synthesized local Russian TTS via espeak-ng ({} bytes)", output.stdout.len());
                return (output.stdout, "espeak-ng-ru");
            }
        }
    }

    (generate_attention_chime_wav(), "pure-rust-chime-fallback")
}

/// Pure-Rust 16-bit mono 22050 Hz PCM WAV synthesizer generating a calm two-tone attention chime.
fn generate_attention_chime_wav() -> Vec<u8> {
    let sample_rate: u32 = 22_050;
    let total_samples: usize = (sample_rate as usize * 7) / 10; // 0.7s
    let mut pcm: Vec<i16> = Vec::with_capacity(total_samples);

    for i in 0..total_samples {
        let t = (i as f32) / (sample_rate as f32);
        let freq = if t < 0.32 { 523.25 } else { 659.25 }; // C5 -> E5 gentle chime
        let local_t = if t < 0.32 { t } else { t - 0.32 };
        let env = (-local_t * 5.5).exp();
        let sample = (2.0 * PI * freq * local_t).sin() * env * 0.35;
        pcm.push((sample * i16::MAX as f32) as i16);
    }

    let data_bytes = (pcm.len() * 2) as u32;
    let riff_size = 36 + data_bytes;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for s in pcm {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}
