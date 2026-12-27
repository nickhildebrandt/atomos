// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `error` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: only the kinds the engine raises,
// and no template's text carried in an error (decision 0018).

//! The engine's one error: why a template could not be compiled or rendered,
//! of what kind, and where in which template.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use crate::compiler::tokens::Span;
use crate::macros::ok;

/// Why a template could not be compiled or rendered: its [`ErrorKind`], the
/// engine's words for it, and the template's name, line and span where they
/// are known.
///
/// What it says quotes no value a template holds and no line of its text,
/// only names: either can be a secret written where a reference belongs
/// ([decision 0018](../../../docs/decisions/0018-what-a-template-error-says.md)).
pub struct Error {
    repr: Box<ErrorRepr>,
}

/// The internal error data
#[derive(Clone)]
struct ErrorRepr {
    kind: ErrorKind,
    detail: Option<Cow<'static, str>>,
    name: Option<String>,
    lineno: usize,
    span: Option<Span>,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Error");
        debug.field("kind", &self.kind());
        if let Some(ref detail) = self.repr.detail {
            debug.field("detail", detail);
        }
        if let Some(ref name) = self.name() {
            debug.field("name", name);
        }
        if let Some(line) = self.line() {
            debug.field("line", &line);
        }
        if let Some(ref source) = std::error::Error::source(self) {
            debug.field("source", source);
        }
        debug.finish()
    }
}

/// What kind of error it is: what a caller can tell apart without reading
/// the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorKind {
    /// An operation the values cannot take: adding text to a number,
    /// dividing by nought, slicing a truth.
    InvalidOperation,
    /// The template is not Jinja2.
    SyntaxError,
    /// A filter, test or function was given more arguments than it takes.
    TooManyArguments,
    /// A filter, test or function was not given an argument it needs.
    MissingArgument,
    /// No filter of that name.
    UnknownFilter,
    /// No test of that name.
    UnknownTest,
    /// No function of that name.
    UnknownFunction,
    /// The value has no method of that name.
    UnknownMethod,
    /// A string literal holds an escape that is not one.
    BadEscape,
    /// A name nobody set, used where that is refused.
    UndefinedError,
    /// A value unpacked into a different number of names than it holds.
    CannotUnpack,
    /// What the template rendered could not be written.
    WriteFailure,
    /// The render did more work than its fuel allows.
    OutOfFuel,
    /// A rule the engine holds its own parts to failed: one part handed
    /// another what it never hands. A defect of the engine, never of the
    /// template, said rather than run on.
    Defect,
}

impl ErrorKind {
    fn description(self) -> &'static str {
        match self {
            ErrorKind::InvalidOperation => "invalid operation",
            ErrorKind::SyntaxError => "syntax error",
            ErrorKind::TooManyArguments => "too many arguments",
            ErrorKind::MissingArgument => "missing argument",
            ErrorKind::UnknownFilter => "unknown filter",
            ErrorKind::UnknownFunction => "unknown function",
            ErrorKind::UnknownTest => "unknown test",
            ErrorKind::UnknownMethod => "unknown method",
            ErrorKind::BadEscape => "bad string escape",
            ErrorKind::UndefinedError => "undefined value",
            ErrorKind::CannotUnpack => "cannot unpack",
            ErrorKind::WriteFailure => "failed to write output",
            ErrorKind::OutOfFuel => "engine ran out of fuel",
            ErrorKind::Defect => "defect of the engine",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.description())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ref detail) = self.repr.detail {
            ok!(write!(f, "{}: {}", self.kind(), detail));
        } else {
            ok!(write!(f, "{}", self.kind()));
        }
        if let Some(filename) = self.name() {
            ok!(write!(
                f,
                " (in {}:{})",
                &filename,
                self.line().unwrap_or(0)
            ));
        }
        Ok(())
    }
}

impl Error {
    /// Creates a new error with kind and detail.
    pub fn new<D: Into<Cow<'static, str>>>(kind: ErrorKind, detail: D) -> Error {
        Error {
            repr: Box::new(ErrorRepr {
                kind,
                detail: Some(detail.into()),
                name: None,
                lineno: 0,
                span: None,
                source: None,
            }),
        }
    }

    /// A copy of the error, its source shared: an error is not `Clone`, so
    /// that a caller cannot copy one, but a value that holds one hands a copy to
    /// each place it fails.
    pub(crate) fn internal_clone(&self) -> Error {
        Error {
            repr: self.repr.clone(),
        }
    }

    /// Says the error happened in the template `filename` at `lineno`, where no
    /// span is known.
    pub(crate) fn set_filename_and_line(&mut self, filename: &str, lineno: usize) {
        self.repr.name = Some(filename.into());
        self.repr.lineno = lineno;
    }

    /// Says the error happened in the template `filename` at `span`, and so at
    /// its first line.
    pub(crate) fn set_filename_and_span(&mut self, filename: &str, span: Span) {
        self.repr.name = Some(filename.into());
        self.repr.span = Some(span);
        self.repr.lineno = span.start_line as usize;
    }

    /// Attaches another error as source to this error.
    pub(crate) fn with_source<E: std::error::Error + Send + Sync + 'static>(
        mut self,
        source: E,
    ) -> Self {
        self.repr.source = Some(Arc::new(source));
        self
    }

    /// What kind of error it is.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.repr.kind
    }

    /// The engine's words for what went wrong, past what the kind says.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.repr.detail.as_deref()
    }

    /// Overrides the detail.
    pub(crate) fn set_detail<D: Into<Cow<'static, str>>>(&mut self, d: D) {
        self.repr.detail = Some(d.into());
    }

    /// Returns the filename of the template that caused the error.
    pub(crate) fn name(&self) -> Option<&str> {
        self.repr.name.as_deref()
    }

    /// The line of the template it happened on, counted from one.
    #[must_use]
    pub fn line(&self) -> Option<usize> {
        if self.repr.lineno > 0 {
            Some(self.repr.lineno)
        } else {
            None
        }
    }

    /// The bytes of the template the error is about, where the engine marked
    /// them: what a caller places the error by. A mark that runs backwards --
    /// fuzzing found one -- is no mark.
    #[must_use]
    pub fn range(&self) -> Option<std::ops::Range<usize>> {
        let span = self.repr.span?;
        let start = usize::try_from(span.start_offset).ok()?;
        let end = usize::try_from(span.end_offset).ok()?;
        (start <= end).then_some(start..end)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.repr.source.as_ref().map(|error| error.as_ref() as _)
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Error {
            repr: Box::new(ErrorRepr {
                kind,
                detail: None,
                name: None,
                lineno: 0,
                span: None,
                source: None,
            }),
        }
    }
}

/// The error a part of the engine answers where another broke a rule of
/// theirs ([`ErrorKind::Defect`]), saying which: a stack popped below what
/// was pushed, a block closed that was never opened.
pub(crate) fn defect(rule: &'static str) -> Error {
    Error::new(ErrorKind::Defect, rule)
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Error::new(ErrorKind::WriteFailure, "formatting failed")
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};

    #[test]
    fn an_error_says_its_kind_and_only_what_it_has() {
        assert_eq!(
            format!("{:?}", Error::from(ErrorKind::SyntaxError)),
            "Error { kind: SyntaxError }"
        );
        let caused = Error::new(ErrorKind::InvalidOperation, "dividing by nought")
            .with_source(std::io::Error::other("the cause"));
        let said = format!("{caused:?}");
        assert!(
            said.starts_with("Error { kind: InvalidOperation, detail: \"dividing by nought\"")
                && said.contains("source: Custom")
                && said.contains("the cause"),
            "{said}"
        );
    }
}
