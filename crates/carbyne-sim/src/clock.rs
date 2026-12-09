#![forbid(unsafe_code)]

use carbyne_time::{Clock, Instant, UnixTimestamp};

const PPM_SCALE: u128 = 1_000_000;
const MAX_SKEW_PPM: i32 = 250_000; // ±25% upper clamp so clock rate is always strictly positive.

/// Configuration for a simulated node's monotonic hardware oscillator (`SimNodeClock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SimClockConfig {
    /// Initial node-local monotonic boot offset in nanoseconds (e.g. staggered node uptimes).
    pub boot_offset_ns: u64,

    /// Oscillator rate skew in parts-per-million (`-250_000..=+250_000`, `0` = exact `1:1` rate).
    pub skew_ppm: i32,
}

impl Default for SimClockConfig {
    #[inline]
    fn default() -> Self {
        Self {
            boot_offset_ns: 0,
            skew_ppm: 0,
        }
    }
}

/// Per-node virtual monotonic clock with pure 128-bit integer rate skew (zero floating-point drift).
///
/// Maps global cluster reference nanoseconds `global_ns >= anchor_global_ns` to node-local
/// [`Instant`] values monotonically across all target architectures (`x86_64`, `aarch64`, `wasm32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimNodeClock {
    anchor_global_ns: u64,
    anchor_local_ns: u64,
    rate_ppm: u64,
    cur_local_ns: u64,
    total_suspended_ns: u64,
}

impl SimNodeClock {
    #[must_use]
    #[inline]
    #[allow(clippy::cast_sign_loss)]
    pub const fn new(initial_global_ns: u64, cfg: SimClockConfig) -> Self {
        let clamped_skew = if cfg.skew_ppm < -MAX_SKEW_PPM {
            -MAX_SKEW_PPM
        } else if cfg.skew_ppm > MAX_SKEW_PPM {
            MAX_SKEW_PPM
        } else {
            cfg.skew_ppm
        };

        let rate_ppm = (1_000_000i64 + (clamped_skew as i64)) as u64;
        Self {
            anchor_global_ns: initial_global_ns,
            anchor_local_ns: cfg.boot_offset_ns,
            rate_ppm,
            cur_local_ns: cfg.boot_offset_ns,
            total_suspended_ns: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn rate_ppm(&self) -> u64 {
        self.rate_ppm
    }

    #[must_use]
    #[inline]
    pub const fn now_instant(&self) -> Instant {
        Instant::from_nanos(self.cur_local_ns)
    }

    /// Re-anchors oscillator skew at `global` without ever jumping `now_instant()` backward.
    #[inline]
    #[allow(clippy::cast_sign_loss)]
    pub fn set_skew_ppm(&mut self, global: Instant, skew_ppm: i32) {
        let _ = self.sync_global(global);
        let clamped = skew_ppm.clamp(-MAX_SKEW_PPM, MAX_SKEW_PPM);
        self.anchor_global_ns = global.as_nanos().max(self.anchor_global_ns);
        self.anchor_local_ns = self.cur_local_ns;
        self.rate_ppm = (1_000_000i64 + i64::from(clamped)) as u64;
    }

    /// Resets a rebooted node's monotonic clock at `global_ns` with a fresh boot offset and skew.
    #[inline]
    pub const fn reset_on_reboot(&mut self, global_ns: u64, cfg: SimClockConfig) {
        *self = Self::new(global_ns, cfg);
    }

    /// Freezes the node-local monotonic clock across an app-suspension interval of `gap_ns` ending
    /// at `resume_global`, advancing the global anchor and wall-clock suspension offset so
    /// monotonic uptime stays frozen while wall/boot time advances by `gap_ns`.
    #[inline]
    pub const fn apply_suspension(&mut self, resume_global: Instant, gap_ns: u64) {
        let resume_ns = resume_global.as_nanos();
        if resume_ns > self.anchor_global_ns {
            self.anchor_global_ns = resume_ns;
            self.anchor_local_ns = self.cur_local_ns;
        }
        self.total_suspended_ns = self.total_suspended_ns.saturating_add(gap_ns);
    }

    /// Updates and returns the node-local [`Instant`] corresponding to `global`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn sync_global(&mut self, global: Instant) -> Instant {
        let global_ns = global.as_nanos();
        if global_ns > self.anchor_global_ns {
            let delta_global = u128::from(global_ns - self.anchor_global_ns);
            let scaled_local = if self.rate_ppm == 1_000_000 {
                delta_global
            } else {
                (delta_global * u128::from(self.rate_ppm)) / PPM_SCALE
            };

            let candidate = u128::from(self.anchor_local_ns)
                .saturating_add(scaled_local)
                .min(u128::from(u64::MAX)) as u64;
            if candidate > self.cur_local_ns {
                self.cur_local_ns = candidate;
            }
        }

        Instant::from_nanos(self.cur_local_ns)
    }

    /// Computes the earliest `global_ns >= cur_global_ns` at which `sync_global(global_ns)` reaches
    /// `>= target_local`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn local_to_global_ceil(&self, cur_global_ns: u64, target_local: Instant) -> u64 {
        let target_ns = target_local.as_nanos();
        if target_ns <= self.cur_local_ns {
            return cur_global_ns;
        }

        let needed_local = (target_ns.saturating_sub(self.anchor_local_ns)) as u128;
        let global_delta = if self.rate_ppm == 1_000_000 {
            needed_local
        } else {
            // Ceiling division: `ceil(needed_local * 1_000_000 / rate_ppm)` guarantees that
            // `floor(global_delta * rate_ppm / 1_000_000) >= needed_local`.
            let num = needed_local.saturating_mul(PPM_SCALE);
            let r = self.rate_ppm as u128;
            num.saturating_add(r - 1) / r
        };

        let abs_global = (self.anchor_global_ns as u128).saturating_add(global_delta);
        let clamped = if abs_global > (u64::MAX as u128) {
            u64::MAX
        } else {
            abs_global as u64
        };

        if clamped < cur_global_ns {
            cur_global_ns
        } else {
            clamped
        }
    }
}

impl Clock for SimNodeClock {
    #[inline]
    fn now(&self) -> Instant {
        self.now_instant()
    }

    #[inline]
    fn unix_now(&self) -> UnixTimestamp {
        UnixTimestamp::from_unix_nanos(self.cur_local_ns.saturating_add(self.total_suspended_ns))
    }
}
