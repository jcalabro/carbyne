use core::fmt::{self, Write};

use carbyne_sys::ProcessArgs;

use crate::config::PropConfig;
use crate::rng::PropRng;
use crate::shrink::{Shrink, shrink_seq, shrink_seq_with_simplify, shrink_value};

/// Returned when a property fails after printing diagnostics and a one-line replay command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropFailure {
    pub seed: u64,
    pub case: u32,
}

struct StderrWriter;

impl Write for StderrWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = carbyne_sys::write_stderr_all(s.as_bytes());
        Ok(())
    }
}

/// Shared property test runner with seed derivation, scaling, shrinking, and one-line replay.
#[derive(Debug, Clone, Copy)]
pub struct PropRunner {
    config: PropConfig,
    pkg: &'static str,
    suite: &'static str,
    properties_run: u32,
    cases_run: u64,
    failures: u32,
}

impl PropRunner {
    #[must_use]
    pub fn new(args: ProcessArgs, pkg: &'static str, suite: &'static str) -> Self {
        Self::with_config(PropConfig::from_args(args), pkg, suite)
    }

    #[must_use]
    pub const fn with_config(config: PropConfig, pkg: &'static str, suite: &'static str) -> Self {
        Self {
            config,
            pkg,
            suite,
            properties_run: 0,
            cases_run: 0,
            failures: 0,
        }
    }

    #[must_use]
    pub const fn config(&self) -> &PropConfig {
        &self.config
    }

    #[must_use]
    pub const fn base_seed(&self) -> u64 {
        self.config.seed
    }

    #[must_use]
    pub const fn properties_run(&self) -> u32 {
        self.properties_run
    }

    #[must_use]
    pub const fn cases_run(&self) -> u64 {
        self.cases_run
    }

    #[must_use]
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    /// Derives a deterministic RNG for a single-shot randomized check tagged with `name`.
    #[must_use]
    pub const fn rng_for(&self, name: &str) -> PropRng {
        PropRng::derive(self.config.seed, name, 0)
    }

    /// Runs a randomized property `name` across scaled cases.
    ///
    /// On failure, prints the seed, case number, error, and a one-line replay command to stderr.
    pub fn check<E, F>(
        &mut self,
        name: &str,
        default_cases: u32,
        miri_cases: u32,
        mut prop: F,
    ) -> Result<(), PropFailure>
    where
        E: fmt::Debug,
        F: FnMut(&mut PropRng) -> Result<(), E>,
    {
        if !self.config.should_run(name) {
            return Ok(());
        }
        self.properties_run += 1;
        let (start, end) = self.config.case_range(default_cases, miri_cases);
        for case in start..end {
            self.cases_run += 1;
            let mut rng = PropRng::derive(self.config.seed, name, case);
            if let Err(err) = prop(&mut rng) {
                self.failures += 1;
                self.report_failure(name, case, &err);
                return Err(PropFailure {
                    seed: self.config.seed,
                    case,
                });
            }
        }
        Ok(())
    }

    /// Runs a property whose generated input implements [`Shrink`], shrinking on failure.
    pub fn check_shrinking<T, E, G, F>(
        &mut self,
        name: &str,
        default_cases: u32,
        miri_cases: u32,
        mut generate: G,
        mut prop: F,
    ) -> Result<(), PropFailure>
    where
        T: Shrink + fmt::Debug,
        E: fmt::Debug,
        G: FnMut(&mut PropRng) -> T,
        F: FnMut(T) -> Result<(), E>,
    {
        if !self.config.should_run(name) {
            return Ok(());
        }
        self.properties_run += 1;
        let (start, end) = self.config.case_range(default_cases, miri_cases);
        for case in start..end {
            self.cases_run += 1;
            let mut rng = PropRng::derive(self.config.seed, name, case);
            let input = generate(&mut rng);
            if let Err(err) = prop(input) {
                self.failures += 1;
                let (minimal, min_err, trials) =
                    shrink_value(input, err, self.config.shrink_budget, &mut prop);
                self.report_shrunk_value(name, case, &input, &minimal, trials, &min_err);
                return Err(PropFailure {
                    seed: self.config.seed,
                    case,
                });
            }
        }
        Ok(())
    }

    /// Runs a model-based operation-sequence property and shrinks failing sequences via `ddmin`.
    pub fn check_ops<Op, const MAX_OPS: usize, E, G, F>(
        &mut self,
        name: &str,
        default_cases: u32,
        miri_cases: u32,
        default_op: Op,
        mut generate: G,
        mut run: F,
    ) -> Result<(), PropFailure>
    where
        Op: Copy + fmt::Debug,
        E: fmt::Debug,
        G: FnMut(&mut PropRng, &mut [Op; MAX_OPS]) -> usize,
        F: FnMut(&[Op]) -> Result<(), E>,
    {
        if !self.config.should_run(name) {
            return Ok(());
        }
        self.properties_run += 1;
        let (start, end) = self.config.case_range(default_cases, miri_cases);
        let mut ops = [default_op; MAX_OPS];
        let mut scratch = [default_op; MAX_OPS];

        for case in start..end {
            self.cases_run += 1;
            let mut rng = PropRng::derive(self.config.seed, name, case);
            let len = generate(&mut rng, &mut ops).min(MAX_OPS);
            if let Err(err) = run(&ops[..len]) {
                self.failures += 1;
                let out = shrink_seq(
                    &mut ops,
                    &mut scratch,
                    len,
                    err,
                    self.config.shrink_budget,
                    &mut run,
                );
                self.report_shrunk_ops(
                    name,
                    case,
                    out.initial_len,
                    &ops[..out.minimal_len],
                    out.trials,
                    &out.error,
                );
                return Err(PropFailure {
                    seed: self.config.seed,
                    case,
                });
            }
        }
        Ok(())
    }

    /// Runs a model-based operation-sequence property, shrinking both length and op arguments.
    pub fn check_ops_shrinking<Op, const MAX_OPS: usize, E, G, F>(
        &mut self,
        name: &str,
        default_cases: u32,
        miri_cases: u32,
        default_op: Op,
        mut generate: G,
        mut run: F,
    ) -> Result<(), PropFailure>
    where
        Op: Shrink + fmt::Debug,
        E: fmt::Debug,
        G: FnMut(&mut PropRng, &mut [Op; MAX_OPS]) -> usize,
        F: FnMut(&[Op]) -> Result<(), E>,
    {
        if !self.config.should_run(name) {
            return Ok(());
        }
        self.properties_run += 1;
        let (start, end) = self.config.case_range(default_cases, miri_cases);
        let mut ops = [default_op; MAX_OPS];
        let mut scratch = [default_op; MAX_OPS];

        for case in start..end {
            self.cases_run += 1;
            let mut rng = PropRng::derive(self.config.seed, name, case);
            let len = generate(&mut rng, &mut ops).min(MAX_OPS);
            if let Err(err) = run(&ops[..len]) {
                self.failures += 1;
                let out = shrink_seq_with_simplify(
                    &mut ops,
                    &mut scratch,
                    len,
                    err,
                    self.config.shrink_budget,
                    &mut run,
                    Shrink::shrink_step,
                );
                self.report_shrunk_ops(
                    name,
                    case,
                    out.initial_len,
                    &ops[..out.minimal_len],
                    out.trials,
                    &out.error,
                );
                return Err(PropFailure {
                    seed: self.config.seed,
                    case,
                });
            }
        }
        Ok(())
    }

    fn report_failure<E: fmt::Debug>(&self, name: &str, case: u32, err: &E) {
        if self.config.quiet {
            return;
        }
        let mut w = StderrWriter;
        let _ = writeln!(
            w,
            "PROP FAIL [{}::{}] seed={:#018x} case={} err={:?}",
            self.suite, name, self.config.seed, case, err
        );
        self.write_replay_line(&mut w, name, case);
    }

    fn report_shrunk_value<T: fmt::Debug, E: fmt::Debug>(
        &self,
        name: &str,
        case: u32,
        initial: &T,
        minimal: &T,
        trials: u32,
        err: &E,
    ) {
        if self.config.quiet {
            return;
        }
        let mut w = StderrWriter;
        let _ = writeln!(
            w,
            "PROP FAIL [{}::{}] seed={:#018x} case={} (shrunk in {} trials) err={:?}",
            self.suite, name, self.config.seed, case, trials, err
        );
        let _ = writeln!(w, "  initial: {initial:?}");
        let _ = writeln!(w, "  minimal: {minimal:?}");
        self.write_replay_line(&mut w, name, case);
    }

    fn report_shrunk_ops<Op: fmt::Debug, E: fmt::Debug>(
        &self,
        name: &str,
        case: u32,
        initial_len: usize,
        minimal: &[Op],
        trials: u32,
        err: &E,
    ) {
        if self.config.quiet {
            return;
        }
        let mut w = StderrWriter;
        let _ = writeln!(
            w,
            "PROP FAIL [{}::{}] seed={:#018x} case={} (shrunk {} -> {} ops in {} trials) err={:?}",
            self.suite,
            name,
            self.config.seed,
            case,
            initial_len,
            minimal.len(),
            trials,
            err
        );
        let _ = writeln!(w, "  minimal ops: {minimal:?}");
        self.write_replay_line(&mut w, name, case);
    }

    fn write_replay_line(&self, w: &mut StderrWriter, name: &str, case: u32) {
        let _ = writeln!(
            w,
            "  replay: CARBYNE_PROP_SEED={:#018x} CARBYNE_PROP_CASE={} CARBYNE_PROP_FILTER={} cargo test -p {} --test {}",
            self.config.seed, case, name, self.pkg, self.suite
        );
    }
}
