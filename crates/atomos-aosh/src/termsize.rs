// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/termsize.rs`; its crate paths by atomos's names
//! and its test held by the crate's own lock; and its names, errors,
//! documentation and tests by atomos's rules.
//!
//! The size of the terminal: what the kernel reports for standard input,
//! what `$COLUMNS` and `$LINES` say, and which of the two counts.

use std::mem::MaybeUninit;
use std::num::NonZeroU16;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_aosh_common::assert_sync;

use crate::env::{EnvMode, EnvVar, Environment};
use crate::flog::flog;
use crate::parser::{Parser, ParserEnvSetMode};
use crate::prelude::*;
use crate::wutil::fish_wcstoi;

/// The size of a terminal, in columns and rows, neither of them zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Termsize {
    /// Width of the terminal, in columns.
    width: NonZeroU16,

    /// Height of the terminal, in rows.
    height: NonZeroU16,
}

// A counter which is incremented every SIGWINCH, or when the tty is otherwise invalidated.
static TTY_GENERATION: AtomicU32 = AtomicU32::new(0);

/// Convert an environment variable to an int.
/// The int must be >0 and <`USHRT_MAX` (from `struct winsize`).
fn var_to_int(var: Option<EnvVar>) -> Option<NonZeroU16> {
    var.and_then(|v| fish_wcstoi(&v.as_string()).ok())
        .and_then(|i| u16::try_from(i).ok())
        .and_then(NonZeroU16::new)
}

/// Return a termsize from ioctl, or None on error or if not supported.
fn read_termsize_from_tty() -> Option<Termsize> {
    // Note: historically we've supported libc::winsize not existing.
    let winsize = {
        let mut winsize = MaybeUninit::<libc::winsize>::uninit();
        if unsafe { libc::ioctl(0, libc::TIOCGWINSZ, winsize.as_mut_ptr()) } < 0 {
            return None;
        }
        unsafe { winsize.assume_init() }
    };
    let width = NonZeroU16::new(winsize.ws_col).unwrap_or_else(|| {
        flog!(
            term_support,
            L!("Terminal has 0 columns, falling back to default width")
        );
        Termsize::DEFAULT_WIDTH
    });
    let height = NonZeroU16::new(winsize.ws_row).unwrap_or_else(|| {
        flog!(
            term_support,
            L!("Terminal has 0 rows, falling back to default height")
        );
        Termsize::DEFAULT_HEIGHT
    });
    Some(Termsize::new(width, height))
}

impl Termsize {
    /// The width taken where neither the terminal nor `$COLUMNS` gives one.
    pub const DEFAULT_WIDTH: NonZeroU16 = match NonZeroU16::new(80) {
        Some(width) => width,
        None => panic!("80 is not zero"),
    };
    /// The height taken where neither the terminal nor `$LINES` gives one.
    pub const DEFAULT_HEIGHT: NonZeroU16 = match NonZeroU16::new(24) {
        Some(height) => height,
        None => panic!("24 is not zero"),
    };

    /// Construct from width and height.
    #[must_use]
    pub fn new(width: NonZeroU16, height: NonZeroU16) -> Self {
        Self { width, height }
    }

    /// The width in columns, as the terminal's interface counts it.
    #[must_use]
    pub fn width_u16(&self) -> NonZeroU16 {
        self.width
    }

    /// The height in rows, as the terminal's interface counts it.
    #[must_use]
    pub fn height_u16(&self) -> NonZeroU16 {
        self.height
    }

    /// The width in columns, for counting cells.
    #[must_use]
    pub fn width(&self) -> usize {
        usize::from(self.width.get())
    }

    /// The height in rows, for counting lines.
    #[must_use]
    pub fn height(&self) -> usize {
        usize::from(self.height.get())
    }

    /// Return a default-sized termsize.
    #[must_use]
    pub fn defaults() -> Self {
        Self::new(Self::DEFAULT_WIDTH, Self::DEFAULT_HEIGHT)
    }
}

#[derive(Debug)]
struct TermsizeData {
    // The last termsize returned by TIOCGWINSZ, or none if none.
    from_tty: Option<Termsize>,
    // The last termsize seen from the environment (COLUMNS/LINES), or none if none.
    from_environment: Option<Termsize>,
    // The last-seen generation of the tty's invalidations.
    // Set to a huge value so it's initially stale.
    seen_tty_generation: u32,
}

impl TermsizeData {
    const fn defaults() -> Self {
        Self {
            from_tty: None,
            from_environment: None,
            seen_tty_generation: u32::MAX,
        }
    }

    /// Return the current termsize from this data.
    fn current(&self) -> Termsize {
        // This encapsulates our ordering logic. If we have a termsize from a tty, use it; otherwise use
        // what we have seen from the environment.
        self.from_tty
            .or(self.from_environment)
            .unwrap_or_else(Termsize::defaults)
    }

    /// Mark that our termsize is (for the time being) from the environment, not the tty.
    fn mark_override_from_environment(&mut self, size: Termsize) {
        self.from_environment = Some(size);
        self.from_tty = None;
        self.seen_tty_generation = TTY_GENERATION.load(Ordering::Relaxed);
    }
}

/// Termsize monitoring is more complicated than one may think.
/// The main source of complexity is the interaction between the environment variables COLUMNS/ROWS,
/// the WINCH signal, and the TIOCGWINSZ ioctl.
/// Our policy is "last seen wins": if COLUMNS or LINES is modified, we respect that until we get a
/// SIGWINCH.
#[derive(Debug)]
pub struct TermsizeContainer {
    // Our lock-protected data.
    data: Mutex<TermsizeData>,

    // An indication that we are currently in the process of setting COLUMNS and LINES, and so do
    // not react to any changes.
    setting_env_vars: AtomicBool,

    /// A function used for accessing the termsize from the tty.
    tty_size_reader: fn() -> Option<Termsize>,
}

impl TermsizeContainer {
    /// Return the termsize without applying any updates.
    /// Return the default termsize if none.
    pub fn last(&self) -> Termsize {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current()
    }

    /// Initialise our termsize, using the given environment stack.
    /// This will prefer to use COLUMNS and LINES, but will fall back to the tty size reader.
    /// This does not change any variables in the environment.
    pub fn initialise(&self, vars: &dyn Environment) -> Termsize {
        let width = var_to_int(vars.getf(L!("COLUMNS"), EnvMode::GLOBAL));
        let height = var_to_int(vars.getf(L!("LINES"), EnvMode::GLOBAL));
        let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if let (Some(width), Some(height)) = (width, height) {
            data.mark_override_from_environment(Termsize { width, height });
        } else {
            data.seen_tty_generation = TTY_GENERATION.load(Ordering::Relaxed);
            data.from_tty = (self.tty_size_reader)();
        }
        data.current()
    }

    /// If our termsize is stale, update it, using `parser` to fire any events that may be
    /// registered for COLUMNS and LINES.
    /// This requires a shared reference so it can work from a static.
    /// Return the updated termsize.
    fn updating(&self, parser: &mut Parser) -> Termsize {
        let new_size;
        let prev_size;

        // Take the lock in a local region.
        // Capture the size before and the new size.
        {
            let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            prev_size = data.current();

            // Critical read of signal-owned variable.
            // This must happen before the TIOCGWINSZ ioctl.
            let tty_generation: u32 = TTY_GENERATION.load(Ordering::Relaxed);
            if data.seen_tty_generation != tty_generation {
                // Our idea of the size of the terminal may be stale.
                // Apply any updates.
                data.seen_tty_generation = tty_generation;
                data.from_tty = (self.tty_size_reader)();
            }
            new_size = data.current();
        }

        // Announce any updates.
        if new_size != prev_size {
            self.set_columns_lines_vars(new_size, parser);
        }
        new_size
    }

    fn set_columns_lines_vars(&self, size: Termsize, parser: &mut Parser) {
        let saved = self.setting_env_vars.swap(true, Ordering::Relaxed);
        parser.set_var_and_fire(
            L!("COLUMNS"),
            ParserEnvSetMode::new(EnvMode::GLOBAL),
            vec![size.width().to_wstring()],
        );
        parser.set_var_and_fire(
            L!("LINES"),
            ParserEnvSetMode::new(EnvMode::GLOBAL),
            vec![size.height().to_wstring()],
        );
        self.setting_env_vars.store(saved, Ordering::Relaxed);
    }

    /// Note that COLUMNS and/or LINES global variables changed.
    pub(crate) fn handle_columns_lines_var_change(&self, vars: &dyn Environment) {
        // Do nothing if we are the ones setting it.
        if self.setting_env_vars.load(Ordering::Relaxed) {
            return;
        }
        // Construct a new termsize from COLUMNS and LINES, then set it in our data.
        let new_termsize = Termsize {
            width: var_to_int(vars.getf(L!("COLUMNS"), EnvMode::GLOBAL))
                .unwrap_or(Termsize::DEFAULT_WIDTH),
            height: var_to_int(vars.getf(L!("LINES"), EnvMode::GLOBAL))
                .unwrap_or(Termsize::DEFAULT_HEIGHT),
        };

        // Store our termsize as an environment override.
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_override_from_environment(new_termsize);
    }
}

/// The Shell's one record of its terminal's size, read by every part that
/// lays out text and updated on SIGWINCH and on changes of `$COLUMNS` and
/// `$LINES`.
pub static SHARED_CONTAINER: TermsizeContainer = TermsizeContainer {
    data: Mutex::new(TermsizeData::defaults()),
    setting_env_vars: AtomicBool::new(false),
    tty_size_reader: read_termsize_from_tty,
};

const _: () = assert_sync::<TermsizeContainer>();

/// Convenience helper to return the last known termsize.
pub fn termsize_last() -> Termsize {
    SHARED_CONTAINER.last()
}

/// Called when the COLUMNS or LINES variables are changed.
pub fn handle_columns_lines_var_change(vars: &dyn Environment) {
    SHARED_CONTAINER.handle_columns_lines_var_change(vars);
}

/// Updates the terminal's size if a SIGWINCH made it stale, setting
/// `$COLUMNS` and `$LINES` through `parser` where it changed, and returns it.
pub fn termsize_update(parser: &mut Parser) -> Termsize {
    SHARED_CONTAINER.updating(parser)
}

/// Marks the size read from the terminal stale. Safe in a signal handler
/// (SIGWINCH's).
pub fn signal_safe_termsize_invalidate_tty() {
    TTY_GENERATION.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Mutex, PoisonError};

    use crate::env::{EnvMode, EnvSetMode, Environment as _};
    use crate::prelude::*;
    use crate::termsize::{
        Termsize, TermsizeContainer, TermsizeData, signal_safe_termsize_invalidate_tty,
    };
    use crate::tests::prelude::*;

    #[test]
    fn the_size_follows_the_variables_until_a_sigwinch_hands_it_back_to_the_terminal() {
        // Use a static variable so we can pretend we're the kernel exposing a terminal size.
        static STUBBY_TERMSIZE: Mutex<Option<Termsize>> = Mutex::new(None);
        fn stubby_termsize() -> Option<Termsize> {
            *STUBBY_TERMSIZE
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        }

        let _serial = serial();
        test_init();
        let env_global = EnvSetMode::new(EnvMode::GLOBAL, false);
        let parser = &mut TestParser::new();

        let container = TermsizeContainer {
            data: Mutex::new(TermsizeData::defaults()),
            setting_env_vars: AtomicBool::new(false),
            tty_size_reader: stubby_termsize,
        };

        // Initially default value.
        assert_eq!(container.last(), Termsize::defaults());

        // Haha we change the value, it doesn't even know.
        *STUBBY_TERMSIZE
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Termsize {
            width: NonZeroU16::new(42).unwrap(),
            height: NonZeroU16::new(84).unwrap(),
        });
        assert_eq!(container.last(), Termsize::defaults());

        // Ok let's tell it. But it still doesn't update right away.
        let handle_winch = signal_safe_termsize_invalidate_tty;
        handle_winch();
        assert_eq!(container.last(), Termsize::defaults());

        let new_test_termsize = |width, height| {
            Termsize::new(
                NonZeroU16::new(width).unwrap(),
                NonZeroU16::new(height).unwrap(),
            )
        };

        // Ok now we tell it to update.
        container.updating(parser);
        assert_eq!(container.last(), new_test_termsize(42, 84));
        let vars = parser.vars();
        assert_eq!(vars.get(L!("COLUMNS")).unwrap().as_string(), "42");
        assert_eq!(vars.get(L!("LINES")).unwrap().as_string(), "84");

        // Wow someone set COLUMNS and LINES to a weird value.
        // Now the tty's termsize doesn't matter.
        let vars = parser.vars();
        vars.set_one(L!("COLUMNS"), env_global, L!("75").to_owned());
        vars.set_one(L!("LINES"), env_global, L!("150").to_owned());
        container.handle_columns_lines_var_change(vars);
        assert_eq!(container.last(), new_test_termsize(75, 150));
        assert_eq!(vars.get(L!("COLUMNS")).unwrap().as_string(), "75");
        assert_eq!(vars.get(L!("LINES")).unwrap().as_string(), "150");

        vars.set_one(L!("COLUMNS"), env_global, L!("33").to_owned());
        container.handle_columns_lines_var_change(parser.vars());
        assert_eq!(container.last(), new_test_termsize(33, 150));

        // Oh it got SIGWINCH, now the tty matters again.
        handle_winch();
        assert_eq!(container.last(), new_test_termsize(33, 150));
        assert_eq!(container.updating(parser), stubby_termsize().unwrap());
        let vars = parser.vars();
        assert_eq!(vars.get(L!("COLUMNS")).unwrap().as_string(), "42");
        assert_eq!(vars.get(L!("LINES")).unwrap().as_string(), "84");

        // Test initialise().
        vars.set_one(L!("COLUMNS"), env_global, L!("83").to_owned());
        vars.set_one(L!("LINES"), env_global, L!("38").to_owned());
        container.initialise(vars);
        assert_eq!(container.last(), new_test_termsize(83, 38));

        // initialise() even beats the tty reader until a sigwinch.
        let second_container = TermsizeContainer {
            data: Mutex::new(TermsizeData::defaults()),
            setting_env_vars: AtomicBool::new(false),
            tty_size_reader: stubby_termsize,
        };
        container.initialise(parser.vars());
        second_container.updating(parser);
        assert_eq!(container.last(), new_test_termsize(83, 38));
        handle_winch();
        assert_eq!(
            second_container.updating(parser),
            stubby_termsize().unwrap()
        );
    }
}
