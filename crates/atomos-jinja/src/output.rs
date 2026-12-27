// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `output` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: every write bounded and paid for in
// fuel.

//! Where a render writes: the output itself, or the innermost block that
//! captures what is written. Every write is bounded and paid for here, so that
//! no filter or instruction can write past 16 MiB, or write for free.

use std::{fmt, io};

use crate::bounds::{MAX_TEXT, too_long};
use crate::error::{Error, ErrorKind, defect};
use crate::escaping::AutoEscape;
use crate::value::Value;

/// Where a template's text goes as it renders: the output itself, or the
/// innermost `{% set %}` or `{% filter %}` block capturing it.
///
/// Neither takes more than 16 MiB: a write past that is refused, and the
/// render fails saying why. What is written is paid for in fuel.
pub(crate) struct Output<'a> {
    w: &'a mut (dyn fmt::Write + 'a),
    /// How much the output itself holds.
    written: usize,
    /// What has been written anywhere since the render last paid for it.
    unpaid: usize,
    /// Whether a write was refused for the length.
    too_long: bool,
    capture_stack: Vec<String>,
}

impl<'a> Output<'a> {
    /// Creates a new output.
    pub(crate) fn new(w: &'a mut (dyn fmt::Write + 'a)) -> Self {
        Self {
            w,
            written: 0,
            unpaid: 0,
            too_long: false,
            capture_stack: Vec::new(),
        }
    }

    /// Begins capturing into a string.
    pub(crate) fn begin_capture(&mut self) {
        self.capture_stack.push(String::new());
    }

    /// Ends the innermost capture and returns what it captured as a value:
    /// safe text where `auto_escape` escapes.
    ///
    /// # Errors
    ///
    /// The engine's [`defect`] where no capture began.
    pub(crate) fn end_capture(&mut self, auto_escape: AutoEscape) -> Result<Value, Error> {
        let Some(captured) = self.capture_stack.pop() else {
            return Err(defect("a capture ends only after it began"));
        };
        Ok(if matches!(auto_escape, AutoEscape::None) {
            Value::from(captured)
        } else {
            Value::from_safe_string(captured)
        })
    }

    /// Writes `s` where the text goes now.
    ///
    /// # Errors
    ///
    /// The writer's own, where it refused the text; and a refusal where the
    /// text would pass 16 MiB.
    pub(crate) fn write_str(&mut self, s: &str) -> Result<(), fmt::Error> {
        let held = self.capture_stack.last().map_or(self.written, String::len);
        if held.saturating_add(s.len()) > MAX_TEXT {
            self.too_long = true;
            return Err(fmt::Error);
        }
        self.unpaid += s.len();
        if let Some(capture) = self.capture_stack.last_mut() {
            capture.push_str(s);
            Ok(())
        } else {
            self.written += s.len();
            self.w.write_str(s)
        }
    }

    /// Writes some formatted information into this instance.
    pub(crate) fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> Result<(), fmt::Error> {
        fmt::write(self, args)
    }

    /// What has been written since this was last asked, to be paid for.
    pub(crate) fn take_unpaid(&mut self) -> usize {
        std::mem::take(&mut self.unpaid)
    }

    /// The error for a write that failed: the length, where that was why,
    /// and the writer's failure otherwise.
    pub(crate) fn failure(&mut self) -> Error {
        if std::mem::take(&mut self.too_long) {
            too_long()
        } else {
            Error::new(
                ErrorKind::WriteFailure,
                "the output refused what was written",
            )
        }
    }
}

impl fmt::Write for Output<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Output::write_str(self, s)
    }
}

/// An `io::Write` as the `fmt::Write` a render writes to, keeping the I/O
/// error it refused with: formatting knows only that writing failed, and the
/// caller is told why.
pub(crate) struct WriteWrapper<W> {
    pub(crate) w: W,
    pub(crate) error: Option<io::Error>,
}

impl<W> WriteWrapper<W> {
    /// Replaces the given error with the held error if available.
    pub(crate) fn take_error(&mut self, original: Error) -> Error {
        self.error.take().map_or(original, |io_error| {
            Error::new(ErrorKind::WriteFailure, "I/O error during rendering").with_source(io_error)
        })
    }
}

impl<W: io::Write> fmt::Write for WriteWrapper<W> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.w.write_all(s.as_bytes()).map_err(|error| {
            self.error = Some(error);
            fmt::Error
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Output;
    use crate::ErrorKind;
    use crate::escaping::AutoEscape;

    /// A capture ends only after it began: what it captured is its value,
    /// safe where the template escapes, and a capture ended that never began
    /// is the engine's defect, naming the rule.
    ///
    /// Technique: state-transition (begun and ended, ended alone). Oracle:
    /// specification.
    #[test]
    fn a_capture_ends_only_after_it_began() {
        let mut text = String::new();
        let mut out = Output::new(&mut text);
        out.begin_capture();
        assert!(out.write_str("<b>").is_ok());
        let captured = out.end_capture(AutoEscape::Html).ok();
        assert_eq!(
            captured.as_ref().map(ToString::to_string).as_deref(),
            Some("<b>")
        );
        assert!(captured.is_some_and(|value| value.is_safe()));
        assert!(out.write_str("after").is_ok());
        let error = out.end_capture(AutoEscape::None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Defect);
        assert_eq!(
            error.to_string(),
            "defect of the engine: a capture ends only after it began"
        );
        assert_eq!(text, "after");
    }
}
