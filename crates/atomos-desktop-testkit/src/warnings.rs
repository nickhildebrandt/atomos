// SPDX-License-Identifier: Apache-2.0

//! What GLib, GTK and libadwaita warn of while a test runs: every warning
//! and critical message a test's process logs is kept here as well as
//! written where GLib writes it, so that a test can hold a window to saying
//! nothing -- libadwaita's "exceeds ... width", GTK's "Trying to measure"
//! (the desktop's rulebook, R23.7). The harness installs the writer in the
//! tests' process, before GTK starts.
//!
//! A critical message of GObject's is said with the stack it was logged
//! from: a reference taken or given back on an object already finalized
//! comes just before a process ends by SIGSEGV, and its caller is the only
//! evidence the crash leaves (2026-12-23: Files' and the Clocks' window
//! tests, `object_ref: assertion '!object_already_finalized' failed`, then
//! the signal, mid-test after nothing but passes).

use std::backtrace::Backtrace;
use std::sync::Mutex;

use gtk::glib::{self, LogField, LogLevel};

/// The warnings logged and not yet taken.
static KEPT: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Installs the writer that keeps warnings. GLib takes one writer a
/// process, and the harness installs it once, first.
pub(crate) fn kept() {
    glib::log_set_writer_func(|level, fields| {
        let said = line(level, fields);
        let written = if with_stack(level, &said) {
            stacked(level, fields)
        } else {
            glib::log_writer_default(level, fields)
        };
        if matches!(
            level,
            LogLevel::Warning | LogLevel::Critical | LogLevel::Error
        ) {
            keep(said);
        }
        written
    });
}

/// Writes the message of `fields` as GLib writes it, with the stack it was
/// logged from beneath: by GLib's own writer, where the message goes
/// whatever else the process does next, a crash among it.
fn stacked(level: LogLevel, fields: &[LogField<'_>]) -> glib::LogWriterOutput {
    let owned: Vec<(glib::GString, Vec<u8>)> = fields
        .iter()
        .filter_map(|field| {
            let value = if field.key() == "MESSAGE" {
                let message = String::from_utf8_lossy(field.value_bytes()?);
                format!("{message}, logged from:\n{}", Backtrace::force_capture()).into_bytes()
            } else {
                field.value_bytes()?.to_vec()
            };
            Some((glib::GString::from(field.key()), value))
        })
        .collect();
    let fields: Vec<LogField<'_>> = owned
        .iter()
        .map(|(key, value)| LogField::new(key.as_gstr(), value))
        .collect();
    glib::log_writer_default(level, &fields)
}

/// Whether the message `said` at `level` is said with its stack: a
/// critical message of GObject's.
fn with_stack(level: LogLevel, said: &str) -> bool {
    level == LogLevel::Critical && said.starts_with("GLib-GObject-CRITICAL: ")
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

#[cfg(test)]
mod tests {
    use gtk::glib::LogLevel;

    use super::with_stack;

    #[test]
    fn a_critical_of_gobject_s_alone_is_said_with_its_stack() {
        let freed = "GLib-GObject-CRITICAL: object_ref: assertion \
                         '!object_already_finalized' failed";
        assert!(with_stack(LogLevel::Critical, freed));
        assert!(!with_stack(
            LogLevel::Critical,
            "Gtk-CRITICAL: gtk_box_remove: assertion 'GTK_IS_BOX (box)' failed"
        ));
        assert!(!with_stack(
            LogLevel::Warning,
            "GLib-GObject-WARNING: invalid cast"
        ));
    }
}
