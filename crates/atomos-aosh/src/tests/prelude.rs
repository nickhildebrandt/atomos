// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
use std::collections::HashMap;
use std::env::set_current_dir;
use std::fmt::Debug;
use std::path::PathBuf;

use atomos_aosh_util::get_seeded_rng;
use rand::rngs::SmallRng;

use crate::common::BUILD_DIR;
use crate::env::{EnvMode, EnvVar, EnvVarFlags, Environment};
use crate::locale::set_libc_locales;
use crate::parser::{CancelBehavior, Parser};
use crate::prelude::*;
use crate::signal::signal_reset_handlers;
use crate::wutil::wgetcwd;
use crate::{env::EnvStack, proc::proc_init};

/// What `#[serial]` held before (serial_test): a test that touches the
/// process's shared state -- the environment, the working directory, the
/// global parser -- runs while no other such test does. The guard ends the
/// hold when the test ends, a failed test's included.
pub fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn test_init() {
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        // If we are building with `cargo build` and have build w/ `cmake`, this might not
        // yet exist.
        let mut test_dir = PathBuf::from(BUILD_DIR);
        test_dir.push("fish-test");
        std::fs::create_dir_all(&test_dir).unwrap();
        set_current_dir(&test_dir).unwrap();
        // Safety: all tests that access locale should go through the enclosing function.
        unsafe {
            set_libc_locales(/*log_ok=*/ false)
        };
        crate::topic_monitor::init();
        crate::threads::init();
        proc_init();

        // Set default signal handlers, so we can ctrl-C out of this.
        signal_reset_handlers();

        // Set PWD from getcwd - fixes #5599
        EnvStack::globals().set_pwd_from_getcwd();
    });
}

/// An environment built around an std::map.
#[derive(Clone, Default)]
pub struct TestEnvironment {
    pub vars: HashMap<WString, WString>,
}
impl TestEnvironment {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }
}
impl Environment for TestEnvironment {
    fn getf(&self, name: &wstr, _mode: EnvMode) -> Option<EnvVar> {
        self.vars
            .get(name)
            .map(|value| EnvVar::new(value.clone(), EnvVarFlags::default()))
    }
    fn get_names(&self, _flags: EnvMode) -> Vec<WString> {
        self.vars.keys().cloned().collect()
    }
}

/// A test environment that knows about PWD.
#[derive(Default)]
pub struct PwdEnvironment {
    pub parent: TestEnvironment,
}
impl PwdEnvironment {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }
}
impl Environment for PwdEnvironment {
    fn getf(&self, name: &wstr, mode: EnvMode) -> Option<EnvVar> {
        if name == "PWD" {
            return Some(EnvVar::new(wgetcwd(), EnvVarFlags::default()));
        }
        self.parent.getf(name, mode)
    }

    fn get_names(&self, flags: EnvMode) -> Vec<WString> {
        let mut res = self.parent.get_names(flags);
        if !res.iter().any(|n| n == "PWD") {
            res.push(L!("PWD").to_owned());
        }
        res
    }
}

/// A wrapper around a Parser with some test helpers.
pub struct TestParser {
    pub parser: Parser,
    pub pushed_dirs: Vec<String>,
}

impl TestParser {
    pub fn new() -> TestParser {
        TestParser {
            parser: Parser::new(EnvStack::new(), CancelBehavior::default()),
            pushed_dirs: Vec::new(),
        }
    }

    // Mark that we expect noisy errors to be printed and that these should be suppressed.
    pub fn suppressing_stderr(mut self) -> TestParser {
        self.parser.test_only_suppress_stderr = true;
        self
    }
}

pub trait ParserExt {
    /// Helper to chdir and then update $PWD.
    fn pushd(&self, pushed_dirs: &mut Vec<String>, path: &str);
    fn popd(&self, pushed_dirs: &mut Vec<String>);
}

impl ParserExt for Parser {
    fn pushd(&self, pushed_dirs: &mut Vec<String>, path: &str) {
        let cwd = wgetcwd();
        pushed_dirs.push(cwd.to_string());

        // We might need to create the directory. We don't care if this fails due to the directory
        // already being present.
        std::fs::create_dir_all(path).unwrap();

        std::env::set_current_dir(path).unwrap();
        self.vars().set_pwd_from_getcwd();
    }

    fn popd(&self, pushed_dirs: &mut Vec<String>) {
        let old_cwd = pushed_dirs.pop().unwrap();
        std::env::set_current_dir(old_cwd).unwrap();
        self.vars().set_pwd_from_getcwd();
    }
}

impl std::ops::Deref for TestParser {
    type Target = Parser;
    fn deref(&self) -> &Self::Target {
        &self.parser
    }
}

impl std::ops::DerefMut for TestParser {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.parser
    }
}

/// The number of cases a property test draws: `ATOMOS_PROPTEST_CASES`,
/// 256 where it is unset.
fn cases() -> u64 {
    std::env::var("ATOMOS_PROPTEST_CASES")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(256)
}

/// The seed of a property test's first case: `ATOMOS_PROPTEST_SEED`,
/// or one fixed by the test's `name`, so that a run is repeated by
/// running it again.
fn seed(name: &str) -> u64 {
    std::env::var("ATOMOS_PROPTEST_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
            })
        })
}

/// The property `holds` over cases `draw` makes, each from a generator
/// seeded by the test's seed and the case's number; a case it refuses
/// fails the test with the case, its seed and its number, which
/// `ATOMOS_PROPTEST_SEED` and `ATOMOS_PROPTEST_CASES` repeat.
pub(crate) fn property<Case: Debug>(
    name: &str,
    mut draw: impl FnMut(&mut SmallRng) -> Case,
    mut holds: impl FnMut(&Case) -> Result<(), String>,
) {
    let first = seed(name);
    for number in 0..cases() {
        let seed = first.wrapping_add(number);
        let case = draw(&mut get_seeded_rng(seed));
        if let Err(why) = holds(&case) {
            panic!(
                "{name}: case {number} refused, seed {seed} (ATOMOS_PROPTEST_SEED={first}): \
                 {why}\n{case:#?}"
            );
        }
    }
}
