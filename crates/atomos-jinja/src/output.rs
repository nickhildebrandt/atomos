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
use crate::error::{Error, ErrorKind};
use crate::escaping::AutoEscape;
use crate::value::Value;

/// Where a template's text goes as it renders: the output itself, or the
/// innermost `{% set %}` or `{% filter %}` block capturing it. A formatter
/// writes a value into it.
///
/// Neither takes more than 16 MiB: a write past that is refused, and the
/// render fails saying why. What is written is paid for in fuel.
pub struct Output<'a> {
    w: &'a mut (dyn fmt::Write + 'a),
    /// How much the output itself holds.
    written: usize,
    /// What has been written anywhere since the render last paid for it.
    unpaid: usize,
    /// Whether a write was refused for the length.
    too_long: bool,
    capture_stack: Vec<String>,
}

impl fmt::Debug for Output<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("written", &self.written)
            .field("captures", &self.capture_stack.len())
            .finish_non_exhaustive()
    }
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

    /// Ends capturing and returns the captured string as value.
    pub(crate) fn end_capture(&mut self, auto_escape: AutoEscape) -> Value {
        let captured = self
            .capture_stack
            .pop()
            .unwrap_or_else(|| unreachable!("a capture ends only after it began"));
        if matches!(auto_escape, AutoEscape::None) {
            Value::from(captured)
        } else {
            Value::from_safe_string(captured)
        }
    }

    /// Writes `s` where the text goes now.
    ///
    /// # Errors
    ///
    /// The writer's own, where it refused the text; and a refusal where the
    /// text would pass 16 MiB.
    pub fn write_str(&mut self, s: &str) -> Result<(), fmt::Error> {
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

    /// `error`, or the length where a write was refused for it -- which a
    /// formatter sees only as a write that failed.
    pub(crate) fn explain(&mut self, error: Error) -> Error {
        if std::mem::take(&mut self.too_long) {
            too_long()
        } else {
            error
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
