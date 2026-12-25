//! Exponentially weighted moving average with an explicit clock.

use carbyne_time::{Duration, Instant};

/// Deterministic Exponentially Weighted Moving Average (zero ambient clock).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ewma {
    alpha: f64,
    value: f64,
    initialized: bool,
    last_update: Option<Instant>,
}

impl Ewma {
    /// Creates an [`Ewma`] with fixed smoothing factor `alpha` clamped to `(0.0, 1.0]`.
    ///
    /// Non-finite (`NaN`, `±∞`) or non-positive values are clamped to `0.001`.
    #[must_use]
    #[inline]
    pub const fn new(alpha: f64) -> Self {
        let clamped = if !alpha.is_finite() || alpha <= 0.0 {
            0.001
        } else if alpha > 1.0 {
            1.0
        } else {
            alpha
        };

        Self {
            alpha: clamped,
            value: 0.0,
            initialized: false,
            last_update: None,
        }
    }

    /// Updates with a new fixed-step observation.
    #[inline]
    #[allow(clippy::suboptimal_flops)]
    pub fn update(&mut self, sample: f64) -> f64 {
        if self.initialized {
            self.value = self.alpha * sample + (1.0 - self.alpha) * self.value;
        } else {
            self.value = sample;
            self.initialized = true;
        }

        self.value
    }

    /// Time-aware update using explicit `now` and decay `window` (approximates `1 - exp(-dt/window)`
    /// cleanly via Padé `dt / (dt + window)` without requiring transcendental math).
    #[inline]
    #[allow(clippy::cast_precision_loss, clippy::suboptimal_flops)]
    pub fn update_at(&mut self, sample: f64, now: Instant, window: Duration) -> f64 {
        if !self.initialized {
            self.value = sample;
            self.initialized = true;
            self.last_update = Some(now);
            return self.value;
        }

        let dt_ns = self
            .last_update
            .map_or(0, |prev| now.saturating_duration_since(prev).as_nanos());
        self.last_update = Some(now);
        let win_ns = window.as_nanos().max(1);
        let w = (dt_ns as f64) / ((dt_ns as f64) + (win_ns as f64));
        self.value = w * sample + (1.0 - w) * self.value;
        self.value
    }

    #[must_use]
    #[inline]
    pub const fn get(&self) -> f64 {
        self.value
    }

    #[must_use]
    #[inline]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    #[inline]
    pub const fn reset(&mut self) {
        self.value = 0.0;
        self.initialized = false;
        self.last_update = None;
    }
}
