// SPDX-License-Identifier: Apache-2.0

//! What GLib, GTK and libadwaita warn of while a test runs: every warning
//! and critical message a test's process logs is kept here as well as
//! written where GLib writes it, so that a test can hold a window to saying
//! nothing -- libadwaita's "exceeds ... width", GTK's "Trying to measure"
//! (the desktop's rulebook, R23.7). The harness installs the writer in the
//! tests' process, before GTK starts.

use std::sync::Mutex;

use gtk::glib::{self, LogField, LogLevel};

/// The warnings logged and not yet taken.
static KEPT: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Installs the writer that keeps warnings. GLib takes one writer a
/// process, and the harness installs it once, first.
pub(crate) fn kept() {
    glib::log_set_writer_func(|level, fields| {
        if matches!(
            level,
            LogLevel::Warning | LogLevel::Critical | LogLevel::Error
        ) {
            keep(line(level, fields));
        }
        glib::log_writer_default(level, fields)
    });
}

/// Keeps `warning`, the lock taken back where a panicking test poisoned it.
fn keep(warning: String) {
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(warning);
}

/// A warning as GLib prints it: `<domain>-<LEVEL>: <message>`.
#[must_use]
pub fn line(level: LogLevel, fields: &[LogField<'_>]) -> String {
    let field = |key: &str| {
        fields
            .iter()
            .find(|field| field.key() == key)
            .and_then(LogField::value_str)
            .unwrap_or_default()
            .to_owned()
    };
    let level = match level {
        LogLevel::Error => "ERROR",
        LogLevel::Critical => "CRITICAL",
        _ => "WARNING",
    };
    format!("{}-{level}: {}", field("GLIB_DOMAIN"), field("MESSAGE"))
}

/// Every warning logged since the last call, taken: the next call returns
/// only what was logged after this one.
#[must_use]
pub fn taken() -> Vec<String> {
    std::mem::take(
        &mut *KEPT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}
