// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/gnome-calculator.vala`; ported to Rust, solved as the
//! window solves it, a failure translated and exit code 1.
//!
//! `--solve`: an expression's answer printed, without a window (GNOME
//! Calculator's `--solve`, `src/gnome-calculator.vala`). The answer
//! is solved as the window solves it -- the same editor, the same
//! preferences, the same precision -- and printed as the display writes
//! it; a failure is printed translated, and the exit code is 1. An empty
//! expression is a malformed one, as upstream answers it. No workspace's
//! variables and functions are read, as upstream's `--solve` read none, and
//! no workspace's view settings: the angle is in degrees and words are 64
//! bits, a new workspace's (roadmap M12.53).
//!
//! Upstream's second program, `gcalccmd`, is not ported: `--solve` is the
//! command line's way to an answer.

use atomos_calculator_model::equation::Settings;
use atomos_desktop_kit::program;
use gio::prelude::*;

use crate::engine::{Editor, Options};
use crate::messages;
use crate::names::Names;
use crate::settings::{self, NumberFormat, keys};

/// Why an expression has no answer.
#[derive(Debug, thiserror::Error)]
#[error("{said}")]
pub struct Unanswered {
    /// What the display would say under the expression, in the person's
    /// language.
    pub said: String,
}

/// Solves an expression with the settings' preferences, prints its answer
/// or its failure, and returns the exit code.
#[must_use]
pub fn answered(expression: &str, settings: &gio::Settings) -> glib::ExitCode {
    // GTK sets the locale from the environment as it starts, which the
    // translations follow; without a display it starts no further, which
    // is all --solve needs of it.
    let _ = gtk::init();
    match answer(expression, settings) {
        Ok(answer) => {
            program::print_literal(&format!("{answer}\n"));
            glib::ExitCode::SUCCESS
        }
        Err(failure) => {
            program::printerr_literal(&format!("{}\n", failure.said));
            glib::ExitCode::FAILURE
        }
    }
}

/// An expression's answer with the settings' preferences, as the display
/// writes it.
///
/// # Errors
///
/// The expression has no answer: what the display would say under it, in
/// the person's language.
pub fn answer(expression: &str, settings: &gio::Settings) -> Result<String, Unanswered> {
    solved(expression, &options(settings))
}

/// The preferences a solve reads, from the settings.
fn options(settings: &gio::Settings) -> Options {
    let unsigned = |key: &str, default: u32| u32::try_from(settings.int(key)).unwrap_or(default);
    Options {
        format: settings::enumerated::<NumberFormat>(settings, keys::NUMBER_FORMAT)
            .unwrap_or_default(),
        accuracy: unsigned(keys::ACCURACY, 9),
        show_thousands: settings.boolean(keys::SHOW_THOUSANDS),
        show_zeroes: settings.boolean(keys::SHOW_ZEROES),
        angle_units: Settings::default().angle,
        word_size: Settings::default().word_size,
        base: 10,
        precision: unsigned(
            keys::PRECISION,
            atomos_calculator_model::number::DEFAULT_PRECISION,
        ),
    }
}

/// An expression's answer as the display writes it, or its failure in the
/// person's language.
///
/// # Errors
///
/// The expression has no answer: what the display would say under it.
fn solved(expression: &str, options: &Options) -> Result<String, Unanswered> {
    if expression.is_empty() {
        return Err(Unanswered {
            said: messages::translated(atomos_calculator_model::text::MALFORMED_EXPRESSION),
        });
    }
    let mut editor = Editor::new(Names::new(Settings::default()));
    editor.set_options(options);
    editor.set_text(expression);
    let mut job = editor.solve();
    while let Some(next) = job {
        let outcome = next.run();
        let (_, after) = editor.solved(outcome);
        job = after;
    }
    match editor.status() {
        Some(failure) => Err(Unanswered {
            said: messages::text(&failure),
        }),
        None => Ok(editor.text().clone()),
    }
}
