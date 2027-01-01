// SPDX-License-Identifier: MIT OR Apache-2.0

//! The command line's error: an error of any type, with what was being
//! done when it happened said over it, step by step (§6: a program's
//! boundary, and nothing beneath it, takes an error of any type).
//!
//! An [`Error`] is its cause, and each step a [`Context`] said over it is
//! a layer above it whose `source()` is the layer below: [`said`] says it
//! whole, the outermost step first and the cause last, each once.
//!
//! [`said`]: crate::said

use std::any::Any;
use std::fmt;
use std::ops::Deref;

/// What was being done, said over an error: any text, or a value of the
/// caller's that a test or a caller may find again by
/// [`Error::downcast_ref`].
trait Told: fmt::Display + fmt::Debug + Send + Sync + 'static {
    /// The value, to be found by its type.
    fn as_any(&self) -> &dyn Any;

    /// The value, to be found by its type and changed.
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// The value, to be taken out by its type.
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync>;
}

impl<C: fmt::Display + fmt::Debug + Send + Sync + 'static> Told for C {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync> {
        self
    }
}

/// One layer of an [`Error`]: an error of the caller's, a message, or a
/// step said over the layer below.
trait Link: std::error::Error + Send + Sync + 'static {
    /// The layer, to be found by its type.
    fn as_any(&self) -> &dyn Any;

    /// The layer, to be found by its type and changed.
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// The layer, to be taken out by its type.
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync>;
}

impl<E: std::error::Error + Send + Sync + 'static> Link for E {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync> {
        self
    }
}

impl crate::Cause for dyn Link {
    fn as_cause(&self) -> &(dyn std::error::Error + 'static) {
        self
    }
}

crate::error! {
    /// A step said over the layer below it.
    #[error("{context}")]
    #[derive(Debug)]
    struct Layer {
        context: Box<dyn Told>,
        #[source]
        cause: Box<dyn Link>,
    }
}

crate::error! {
    /// An error that is its message alone.
    #[error("{text}")]
    #[derive(Debug)]
    struct Message {
        text: String,
    }
}

/// Said where a value [`Error::downcast`] found by its type is not there
/// as it takes it out: never, as the layers it walks are those
/// [`Error::is`] walked.
const LOST: &str = "the value the error was found to hold was not there to take out";

/// An error of any type, with what was being done when it happened said
/// over it: the command line's, which returns `Result<T, Error>` from the
/// steps of a command and says the error whole once, at its end.
pub struct Error {
    /// The outermost layer.
    top: Box<dyn Link>,
}

impl Error {
    /// An error that is `cause`.
    #[must_use]
    pub fn new<E: std::error::Error + Send + Sync + 'static>(cause: E) -> Self {
        Self {
            top: Box::new(cause),
        }
    }

    /// An error that is `text` alone: a refusal the command line says of
    /// its own, where no error of a library's stands beneath it.
    #[must_use]
    pub fn message(text: impl Into<String>) -> Self {
        Self::new(Message { text: text.into() })
    }

    /// The error with `context`, what was being done, said over it.
    #[must_use]
    pub fn context<C: fmt::Display + fmt::Debug + Send + Sync + 'static>(self, context: C) -> Self {
        Self::new(Layer {
            context: Box::new(context),
            cause: self.top,
        })
    }

    /// The value of type `T` the error holds: a step said over it, or the
    /// error beneath its steps -- not a cause further down, which that
    /// error's own `source()` hands on.
    #[must_use]
    pub fn downcast_ref<T: 'static>(&self) -> Option<&T> {
        let mut link: &dyn Link = &*self.top;
        loop {
            if let Some(value) = link.as_any().downcast_ref::<T>() {
                return Some(value);
            }
            let layer = link.as_any().downcast_ref::<Layer>()?;
            let told: &dyn Told = &*layer.context;
            if let Some(value) = told.as_any().downcast_ref::<T>() {
                return Some(value);
            }
            link = &*layer.cause;
        }
    }

    /// The value of type `T` the error holds, as
    /// [`downcast_ref`](Self::downcast_ref) finds it, to be changed.
    #[must_use]
    pub fn downcast_mut<T: 'static>(&mut self) -> Option<&mut T> {
        // Each call names its trait: `&mut dyn Link` is a `Told` itself.
        let mut link: &mut dyn Link = &mut *self.top;
        loop {
            if Link::as_any(&*link).is::<T>() {
                return Link::as_any_mut(link).downcast_mut::<T>();
            }
            let layer = Link::as_any_mut(link).downcast_mut::<Layer>()?;
            if Told::as_any(&*layer.context).is::<T>() {
                return Told::as_any_mut(&mut *layer.context).downcast_mut::<T>();
            }
            link = &mut *layer.cause;
        }
    }

    /// The value of type `T` the error holds, taken out of it, as
    /// [`downcast_ref`](Self::downcast_ref) finds it: the steps said over
    /// it let go, and where it is a step, the cause beneath it.
    ///
    /// # Errors
    ///
    /// The error as it was, where it holds no value of type `T`.
    pub fn downcast<T: 'static>(self) -> Result<T, Self> {
        if !self.is::<T>() {
            return Err(self);
        }
        let mut link = self.top;
        loop {
            if Link::as_any(&*link).is::<T>() {
                return Link::into_any(link)
                    .downcast::<T>()
                    .map(|value| *value)
                    .map_err(|_| Self::message(LOST));
            }
            let Ok(layer) = Link::into_any(link).downcast::<Layer>() else {
                return Err(Self::message(LOST));
            };
            let Layer { context, cause } = *layer;
            if Told::as_any(&*context).is::<T>() {
                return Told::into_any(context)
                    .downcast::<T>()
                    .map(|value| *value)
                    .map_err(|_| Self::message(LOST));
            }
            link = cause;
        }
    }

    /// Whether the error holds a value of type `T`, as
    /// [`downcast_ref`](Self::downcast_ref) finds one.
    #[must_use]
    pub fn is<T: 'static>(&self) -> bool {
        self.downcast_ref::<T>().is_some()
    }

    /// The error and each cause under it, the outermost first.
    pub fn chain(&self) -> impl Iterator<Item = &(dyn std::error::Error + 'static)> {
        let top: &(dyn std::error::Error + 'static) = &*self.top;
        std::iter::successors(Some(top), |error| error.source())
    }
}

impl<E: std::error::Error + Send + Sync + 'static> From<E> for Error {
    fn from(cause: E) -> Self {
        Self::new(cause)
    }
}

/// The error whole, each step over its cause, as a boxed error of the
/// standard library: what a library's error that takes any cause holds.
impl From<Error> for Box<dyn std::error::Error + Send + Sync + 'static> {
    fn from(error: Error) -> Self {
        error.top
    }
}

impl Deref for Error {
    type Target = dyn std::error::Error + Send + Sync + 'static;

    fn deref(&self) -> &Self::Target {
        &*self.top
    }
}

impl AsRef<dyn std::error::Error + Send + Sync + 'static> for Error {
    fn as_ref(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        &*self.top
    }
}

impl AsRef<dyn std::error::Error + 'static> for Error {
    fn as_ref(&self) -> &(dyn std::error::Error + 'static) {
        &*self.top
    }
}

/// The outermost layer's message; in the alternate form, `{:#}`, each
/// message of the chain after it, each after a `: `.
impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !formatter.alternate() {
            return fmt::Display::fmt(&*self.top, formatter);
        }
        let mut first = true;
        for error in self.chain() {
            if !first {
                formatter.write_str(": ")?;
            }
            first = false;
            write!(formatter, "{error}")?;
        }
        Ok(())
    }
}

/// Said whole, as [`said`](crate::said) says it: a test's assertion on a
/// `Result` prints it so.
impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&crate::said(&*self.top))
    }
}

/// What was being done, said over a failure as it is handed up: an
/// error's, or a value's that is not there.
pub trait Context<T> {
    /// The failure with `context` said over it.
    ///
    /// # Errors
    ///
    /// The failure, with `context` said over it.
    fn context<C: fmt::Display + fmt::Debug + Send + Sync + 'static>(
        self,
        context: C,
    ) -> Result<T, Error>;

    /// The failure with what `context` makes said over it, made only where
    /// there is a failure.
    ///
    /// # Errors
    ///
    /// The failure, with what `context` made said over it.
    fn with_context<C, F>(self, context: F) -> Result<T, Error>
    where
        C: fmt::Display + fmt::Debug + Send + Sync + 'static,
        F: FnOnce() -> C;
}

impl<T, E: Into<Error>> Context<T> for Result<T, E> {
    fn context<C: fmt::Display + fmt::Debug + Send + Sync + 'static>(
        self,
        context: C,
    ) -> Result<T, Error> {
        self.map_err(|cause| cause.into().context(context))
    }

    fn with_context<C, F>(self, context: F) -> Result<T, Error>
    where
        C: fmt::Display + fmt::Debug + Send + Sync + 'static,
        F: FnOnce() -> C,
    {
        self.map_err(|cause| cause.into().context(context()))
    }
}

/// A value that is not there is a failure that is its context alone.
impl<T> Context<T> for Option<T> {
    fn context<C: fmt::Display + fmt::Debug + Send + Sync + 'static>(
        self,
        context: C,
    ) -> Result<T, Error> {
        self.ok_or_else(|| Error::message(context.to_string()))
    }

    fn with_context<C, F>(self, context: F) -> Result<T, Error>
    where
        C: fmt::Display + fmt::Debug + Send + Sync + 'static,
        F: FnOnce() -> C,
    {
        self.ok_or_else(|| Error::message(context().to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Context, Error};
    use crate::said;

    crate::error! {
        /// A refusal of the tests' own.
        #[error("the vault does not open")]
        #[derive(Debug)]
        struct Refused(#[source] std::io::Error);
    }

    /// A step's own value, which is no error.
    #[derive(Debug, PartialEq, Eq)]
    struct Step(&'static str);

    impl std::fmt::Display for Step {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "the step {}", self.0)
        }
    }

    fn refused() -> Result<(), Refused> {
        Err(Refused(std::io::Error::other("the disk is gone")))
    }

    #[test]
    fn each_step_is_said_over_the_cause_once() {
        let failed = refused()
            .context("the keyring could not start")
            .with_context(|| Step("unlock"))
            .map(|()| 0)
            .unwrap_err();
        assert_eq!(failed.to_string(), "the step unlock");
        assert_eq!(
            said(failed.as_ref()),
            "the step unlock: the keyring could not start: the vault does not open: the disk is \
             gone"
        );
        assert_eq!(format!("{failed:?}"), said(failed.as_ref()));
        // The alternate form says the chain as `said` does, as the command
        // line's tests read an error they are handed.
        assert_eq!(
            format!("{:#}", refused().context("opening").unwrap_err()),
            "opening: the vault does not open: the disk is gone"
        );
        assert_eq!(failed.chain().count(), 4);
        assert_eq!(said(&*failed), said(failed.as_ref()));
        let shared: &(dyn std::error::Error + Send + Sync) = failed.as_ref();
        assert_eq!(said(shared), said(&*failed));
    }

    #[test]
    fn a_step_and_the_error_beneath_the_steps_are_found_by_their_types() {
        let failed = Error::from(Refused(std::io::Error::other("gone")))
            .context(Step("open"))
            .context("the command stopped");
        assert_eq!(failed.downcast_ref::<Step>(), Some(&Step("open")));
        assert!(failed.is::<Refused>());
        // A cause beneath the error of the caller's is its own to hand on.
        assert!(!failed.is::<std::io::Error>());
        assert!(!failed.is::<u8>());
    }

    #[test]
    fn a_step_and_the_error_beneath_the_steps_are_changed_where_they_are_held() {
        let mut failed = Error::from(Refused(std::io::Error::other("gone")))
            .context(Step("open"))
            .context("the command stopped");
        failed.downcast_mut::<Step>().expect("the step").0 = "close";
        failed.downcast_mut::<Refused>().expect("the refusal").0 = std::io::Error::other("moved");
        assert_eq!(
            said(failed.as_ref()),
            "the command stopped: the step close: the vault does not open: moved"
        );
        assert!(failed.downcast_mut::<&str>().is_some());
        assert!(failed.downcast_mut::<std::io::Error>().is_none());
    }

    #[test]
    fn a_step_and_the_error_beneath_the_steps_are_taken_out_by_their_types() {
        let failed = || {
            Error::from(Refused(std::io::Error::other("gone")))
                .context(Step("open"))
                .context("the command stopped")
        };
        assert_eq!(failed().downcast::<Step>().ok(), Some(Step("open")));
        let refused = failed().downcast::<Refused>().expect("the refusal");
        assert_eq!(refused.0.to_string(), "gone");
        assert_eq!(
            failed().downcast::<&str>().ok(),
            Some("the command stopped")
        );
        // Where it holds none, the error comes back as it was.
        let kept = failed().downcast::<u8>().expect_err("no number");
        assert_eq!(
            said(kept.as_ref()),
            "the command stopped: the step open: the vault does not open: gone"
        );
        assert!(Error::message("alone").downcast::<Step>().is_err());
    }

    #[test]
    fn the_error_boxed_is_said_as_it_was() {
        let failed = Error::from(Refused(std::io::Error::other("gone"))).context("stopped");
        let boxed: Box<dyn std::error::Error + Send + Sync> = failed.into();
        assert_eq!(boxed.to_string(), "stopped");
        assert_eq!(said(&*boxed), "stopped: the vault does not open: gone");
    }

    #[test]
    fn a_value_not_there_is_a_failure_of_its_context_alone() {
        let missing: Option<u8> = None;
        let failed = missing.context("no byte was read").unwrap_err();
        assert_eq!(said(failed.as_ref()), "no byte was read");
        let failed = None::<u8>.with_context(|| Step("read")).unwrap_err();
        assert_eq!(failed.to_string(), "the step read");
        assert_eq!(Some(3).context("unused").ok(), Some(3));
        assert_eq!(Ok::<u8, Refused>(4).with_context(|| "unused").ok(), Some(4));
    }
}
