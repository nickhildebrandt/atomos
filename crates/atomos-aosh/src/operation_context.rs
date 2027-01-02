// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/operation_context.rs`; its names by atomos's
//! rules, its items documented and printable, and its tests added.
//!
//! The context an operation on the Shell's language runs in -- expansion, highlighting,
//! completion and more: where its variables come from, the parser if it runs in the foreground,
//! how many expansions it may produce and how it learns it is cancelled. A module of its own
//! because every one of those operations is handed one.

use std::fmt;

use crate::common::CancelChecker;
use crate::env::EnvDyn;
use crate::env::{EnvStack, Environment};
use crate::parser::Parser;
use crate::proc::JobGroupRef;
use crate::reader::read_generation_count;
use crate::signal::signal_check_cancel;

/// A common helper which always returns false.
#[must_use]
pub fn no_cancel() -> bool {
    false
}

// Default limits for expansion.
/// The default maximum number of items from expansion.
pub const EXPANSION_LIMIT_DEFAULT: usize = 512 * 1024;
/// A smaller limit for background operations like syntax highlighting.
pub const EXPANSION_LIMIT_BACKGROUND: usize = 512;

/// Where an operation's variables come from.
pub enum VariableSource<'a> {
    /// The parser, for a foreground operation; its variables are the parser's.
    Parser(&'a mut Parser),
    /// A set of variables, for a background operation, which has no parser.
    Environment(&'a dyn Environment),
    /// A parser and a set of variables apart from it, as only tests make.
    TestOnly(&'a mut Parser, &'a dyn Environment),
}

impl fmt::Debug for VariableSource<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            VariableSource::Parser(_) => "Parser",
            VariableSource::Environment(_) => "Environment",
            VariableSource::TestOnly(_, _) => "TestOnly",
        })
    }
}

/// An `OperationContext` is a simple property bag which wraps up data needed for highlighting,
/// expansion, completion, and more.
#[expect(
    clippy::partial_pub_fields,
    reason = "the variables' source is read through `vars()` and `parser()` alone, as in fish, \
              so that no caller swaps it after construction; the limits and the job group are \
              set in place by the expander and the executor in other modules"
)]
pub struct OperationContext<'a> {
    /// Where the operation's variables come from, and its parser if it has one.
    variables: VariableSource<'a>,

    /// The limit in the number of expansions which should be produced.
    pub expansion_limit: usize,

    /// The job group of the parental job.
    /// This is used only when expanding command substitutions. If this is set, any jobs created
    /// by the command substitutions should use this tree.
    pub job_group: Option<JobGroupRef>,

    /// A function which may be used to poll for cancellation.
    pub cancel_checker: CancelChecker,
}

impl fmt::Debug for OperationContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OperationContext")
            .field("variables", &self.variables)
            .field("expansion_limit", &self.expansion_limit)
            .field("job_group", &self.job_group)
            .finish_non_exhaustive()
    }
}

impl<'a> OperationContext<'a> {
    /// The variables the operation reads: the parser's, or the set it was made with.
    #[must_use]
    pub fn vars(&self) -> &dyn Environment {
        match &self.variables {
            VariableSource::Parser(parser) => &parser.variables,
            VariableSource::Environment(vars) | VariableSource::TestOnly(_, vars) => *vars,
        }
    }

    /// Return an "empty" context which contains no variables, no parser, and never cancels.
    #[must_use]
    pub fn empty() -> OperationContext<'static> {
        use std::sync::LazyLock;
        static NULL_ENV: LazyLock<EnvStack> = LazyLock::new(EnvStack::new);
        OperationContext::background(&*NULL_ENV, EXPANSION_LIMIT_DEFAULT)
    }

    /// Return an operation context that contains only global variables, no parser, and never
    /// cancels.
    #[must_use]
    pub fn globals() -> OperationContext<'static> {
        OperationContext::background(EnvStack::globals(), EXPANSION_LIMIT_DEFAULT)
    }

    /// Construct from a full set of properties.
    pub fn foreground(
        parser: &'a mut Parser,
        cancel_checker: CancelChecker,
        expansion_limit: usize,
    ) -> OperationContext<'a> {
        OperationContext {
            variables: VariableSource::Parser(parser),
            expansion_limit,
            job_group: None,
            cancel_checker,
        }
    }

    /// A foreground context whose variables are `vars` rather than the parser's, for tests that
    /// run the parser over variables of their own.
    pub fn test_only_foreground(
        parser: &'a mut Parser,
        vars: &'a dyn Environment,
        cancel_checker: CancelChecker,
    ) -> OperationContext<'a> {
        OperationContext {
            variables: VariableSource::TestOnly(parser, vars),
            expansion_limit: EXPANSION_LIMIT_DEFAULT,
            job_group: None,
            cancel_checker,
        }
    }

    /// Construct from vars alone.
    #[must_use]
    pub fn background(vars: &'a dyn Environment, expansion_limit: usize) -> OperationContext<'a> {
        OperationContext {
            variables: VariableSource::Environment(vars),
            expansion_limit,
            job_group: None,
            cancel_checker: Box::new(no_cancel),
        }
    }

    /// A background context over `vars` that polls `cancel_checker` for cancellation.
    #[must_use]
    pub fn background_with_cancel_checker(
        vars: &'a dyn Environment,
        cancel_checker: CancelChecker,
        expansion_limit: usize,
    ) -> OperationContext<'a> {
        OperationContext {
            variables: VariableSource::Environment(vars),
            expansion_limit,
            job_group: None,
            cancel_checker,
        }
    }

    /// A background context over `env` that a signal cancels, such as the interrupt of the
    /// user's ctrl-C, with the background's limit of expansions.
    #[must_use]
    pub fn background_interruptible(env: &dyn Environment) -> OperationContext<'_> {
        OperationContext::background_with_cancel_checker(
            env,
            Box::new(|| signal_check_cancel() != 0),
            EXPANSION_LIMIT_BACKGROUND,
        )
    }

    /// Whether the operation has a parser, which only a foreground operation has.
    #[must_use]
    pub fn has_parser(&self) -> bool {
        matches!(
            self.variables,
            VariableSource::Parser(_) | VariableSource::TestOnly(_, _)
        )
    }

    /// The operation's parser, if it has one.
    pub fn maybe_parser(&mut self) -> Option<&mut Parser> {
        match &mut self.variables {
            VariableSource::Parser(parser) | VariableSource::TestOnly(parser, _) => Some(parser),
            VariableSource::Environment(_) => None,
        }
    }

    /// The operation's parser, for a caller that knows it has one (`has_parser`).
    ///
    /// # Panics
    ///
    /// If the operation has no parser: a background operation has none.
    pub fn parser(&mut self) -> &mut Parser {
        match &mut self.variables {
            VariableSource::Parser(parser) | VariableSource::TestOnly(parser, _) => parser,
            VariableSource::Environment(_) => {
                panic!("the parser of an operation context asked for where it has none")
            }
        }
    }

    /// Invoke the cancel checker. Return if we should cancel.
    #[must_use]
    pub fn check_cancel(&self) -> bool {
        (self.cancel_checker)()
    }
}

/// Return an operation context for a background operation.
/// Crucially the operation context itself does not contain a parser.
/// It is the caller's responsibility to ensure the environment lives as long as the result.
#[must_use]
pub fn get_bg_context(env: &EnvDyn, generation_count: u32) -> OperationContext<'_> {
    let cancel_checker = move || {
        // Cancel if the generation count changed.
        generation_count != read_generation_count()
    };
    OperationContext::background_with_cancel_checker(
        env,
        Box::new(cancel_checker),
        EXPANSION_LIMIT_BACKGROUND,
    )
}

#[cfg(test)]
mod tests {
    mod sources {
        use crate::env::{EnvMode, EnvSetMode, EnvStack, EnvStackSetResult};
        use crate::operation_context::{
            EXPANSION_LIMIT_DEFAULT, OperationContext, VariableSource, no_cancel,
        };
        use crate::prelude::*;
        use crate::tests::prelude::{TestEnvironment, TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-289. Technique: partition. Oracle: observation.
        ///
        /// Each source of an operation's variables prints as its own name, so that a context's
        /// debug output says where its variables come from.
        #[test]
        fn each_variable_source_prints_as_its_own_name() {
            let _serial = serial();
            test_init();
            let mut first = TestParser::new();
            let mut second = TestParser::new();
            let vars = TestEnvironment::new();
            let parser = VariableSource::Parser(&mut first.parser);
            let environment = VariableSource::Environment(&vars);
            let test_only = VariableSource::TestOnly(&mut second.parser, &vars);
            assert_eq!(format!("{parser:?}"), "Parser");
            assert_eq!(format!("{environment:?}"), "Environment");
            assert_eq!(format!("{test_only:?}"), "TestOnly");
        }

        /// Verifies: REQ-SHELL-289. Technique: partition. Oracle: observation.
        ///
        /// A context prints its variables' source, its limit and its job group, and marks the
        /// cancel checker it cannot print as left out.
        #[test]
        fn a_context_prints_its_source_limit_and_job_group() {
            let _serial = serial();
            test_init();
            let mut test_parser = TestParser::new();
            let foreground =
                OperationContext::foreground(&mut test_parser.parser, Box::new(no_cancel), 7);
            assert_eq!(
                format!("{foreground:?}"),
                "OperationContext { variables: Parser, expansion_limit: 7, job_group: None, .. }"
            );
            let vars = TestEnvironment::new();
            let background = OperationContext::background(&vars, 3);
            assert_eq!(
                format!("{background:?}"),
                "OperationContext { variables: Environment, expansion_limit: 3, job_group: None, .. }"
            );
        }

        /// Verifies: REQ-SHELL-289. Technique: partition. Oracle: relation.
        ///
        /// The globals' context reads the global variables, has no parser, takes the default
        /// limit and never cancels.
        #[test]
        fn the_globals_context_reads_the_global_variables() {
            let _serial = serial();
            test_init();
            let name = L!("__operation_context_globals_marker");
            let set = EnvStack::globals().set_one(
                name,
                EnvSetMode::new(EnvMode::GLOBAL, false),
                L!("seen").to_owned(),
            );
            assert_eq!(set, EnvStackSetResult::Ok);
            let context = OperationContext::globals();
            let value = context
                .vars()
                .get(name)
                .expect("the global was just set")
                .as_string();
            assert_eq!(value, "seen");
            assert!(!context.has_parser());
            assert_eq!(context.expansion_limit, EXPANSION_LIMIT_DEFAULT);
            assert!(!context.check_cancel());
        }

        /// Verifies: REQ-SHELL-289. Technique: partition. Oracle: specification.
        ///
        /// A background context has no parser, so asking for one is a caller's fault that
        /// panics rather than hands out a parser that is not there.
        #[test]
        #[should_panic(expected = "the parser of an operation context asked for where it has none")]
        fn asking_a_background_context_for_its_parser_panics() {
            let vars = TestEnvironment::new();
            let mut context = OperationContext::background(&vars, 1);
            assert!(context.maybe_parser().is_none());
            let _parser = context.parser();
        }
    }

    mod cancellation {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::env::EnvStack;
        use crate::operation_context::{
            EXPANSION_LIMIT_BACKGROUND, OperationContext, get_bg_context,
        };
        use crate::reader::read_generation_count;
        use crate::signal::signal_clear_cancel;
        use crate::tests::prelude::{TestEnvironment, serial, test_init};

        /// Verifies: REQ-SHELL-289. Technique: state-transition. Oracle: relation.
        ///
        /// A background context with a cancel checker cancels exactly when its checker says
        /// so, before and after the checker's answer changes, and keeps the limit it is given.
        #[test]
        fn a_background_context_cancels_when_its_checker_says_so() {
            static CANCELLED: AtomicBool = AtomicBool::new(false);
            let vars = TestEnvironment::new();
            let context = OperationContext::background_with_cancel_checker(
                &vars,
                Box::new(|| CANCELLED.load(Ordering::Relaxed)),
                9,
            );
            assert!(!context.check_cancel());
            CANCELLED.store(true, Ordering::Relaxed);
            assert!(context.check_cancel());
            assert!(!context.has_parser());
            assert_eq!(context.expansion_limit, 9);
        }

        /// Verifies: REQ-SHELL-289. Technique: partition. Oracle: relation.
        ///
        /// An interruptible context does not cancel while no cancellation signal is pending
        /// (one received cancels it: the parser's SIGINT test, REQ-SHELL-12), and takes the
        /// background's smaller limit.
        #[test]
        fn an_interruptible_context_goes_on_while_no_signal_is_pending() {
            let _serial = serial();
            test_init();
            signal_clear_cancel();
            let context = OperationContext::background_interruptible(EnvStack::globals());
            assert!(!context.check_cancel());
            assert_eq!(context.expansion_limit, EXPANSION_LIMIT_BACKGROUND);
            assert!(!context.has_parser());
        }

        /// Verifies: REQ-SHELL-289. Technique: decision-table. Oracle: relation.
        ///
        /// A context made for a generation of the command line cancels once the line's
        /// generation is another, and not while it is the same.
        #[test]
        fn a_background_context_cancels_once_the_generation_moves_on() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals().snapshot();
            let current = read_generation_count();
            let same = get_bg_context(&vars, current);
            assert!(!same.check_cancel());
            assert_eq!(same.expansion_limit, EXPANSION_LIMIT_BACKGROUND);
            let stale = get_bg_context(&vars, current.wrapping_add(1));
            assert!(stale.check_cancel());
        }
    }
}
