// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/error.rs`; an error's data always copied off
//! OpenSSL's queue.
//!
//! OpenSSL's errors: what a call that failed queued on its thread, taken off
//! the queue as an [`ErrorStack`] of [`Error`]s.
//!
//! Every fallible call of the crate answers an `ErrorStack` where OpenSSL
//! refused:
//!
//! ```
//! use atomos_openssl::x509::X509;
//!
//! let refused = X509::from_pem(b"no certificate").expect_err("refused");
//! assert!(refused.to_string().contains("no start line"));
//! ```
//!
//! and an [`ErrorStack`] of one [`Refusal`] where the crate refused itself,
//! before OpenSSL was reached; a caller matches its kind, never its words:
//!
//! ```
//! use atomos_openssl::ec::EcGroup;
//! use atomos_openssl::error::Refusal;
//! use atomos_openssl::nid::Nid;
//! use atomos_openssl::pkey::PKey;
//!
//! let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
//! let key = PKey::generate_ec(&group).expect("key");
//! let mut der = key.public_key_to_der().expect("DER");
//! der.push(0);
//! let refused = PKey::public_key_from_der(&der).expect_err("refused");
//! assert_eq!(refused.refusal(), Some(Refusal::TrailingBytes));
//! ```

use std::borrow::Cow;
use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::{fmt, ptr};

use crate::raw::sys as ffi;
use crate::raw::sys::ERR_get_error_all;

atomos_error::error! {
    /// The errors OpenSSL queued on this thread, oldest first, taken off the
    /// queue. Its text is each error's, joined by ", ", or "OpenSSL error"
    /// where OpenSSL queued none.
    #[error("{}", Joined(&.0))]
    #[derive(Debug, Clone)]
    pub struct ErrorStack(Vec<Error>);
}

impl ErrorStack {
    /// `ERR_get_error_all()` (`openssl/err.h`): takes every error OpenSSL
    /// queued on this thread off the queue.
    #[doc(alias = "ERR_get_error_all")]
    #[must_use]
    pub fn get() -> ErrorStack {
        let mut errors = vec![];
        while let Some(error) = Error::get() {
            errors.push(error);
        }
        ErrorStack(errors)
    }

    /// A stack of one error of the crate's own, which no OpenSSL call
    /// queued: `refusal`, made before OpenSSL was reached.
    pub(crate) fn refused(refusal: Refusal) -> ErrorStack {
        ErrorStack(vec![Error::new_internal(refusal)])
    }

    /// The crate's own refusal, where the stack is one: a caller tells
    /// what went wrong by its kind, never by its words.
    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        match self.0.as_slice() {
            [error] => error.refusal,
            _ => None,
        }
    }

    /// Whether the stack holds no error: what [`ErrorStack::get`] answers
    /// after a call of the crate's that succeeded, every call taking what
    /// it queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The errors, oldest first.
    #[must_use]
    pub(crate) fn errors(&self) -> &[Error] {
        &self.0
    }
}

impl From<ErrorStack> for fmt::Error {
    /// A formatter's error, for a `Display` that reaches OpenSSL: the
    /// formatter's own error carries nothing, so OpenSSL's is let go.
    fn from(_: ErrorStack) -> fmt::Error {
        fmt::Error
    }
}

/// The text of a stack's errors, joined.
struct Joined<'a>(&'a [Error]);

impl fmt::Display for Joined<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some((first, rest)) = self.0.split_first() else {
            return formatter.write_str("OpenSSL error");
        };
        write!(formatter, "{first}")?;
        for error in rest {
            write!(formatter, ", {error}")?;
        }
        Ok(())
    }
}

atomos_error::error! {
    /// What the crate refuses itself, before OpenSSL is reached: each kind of
    /// refusal a variant, which a caller matches, and the words that say the
    /// one case.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// A text handed to OpenSSL as a C string holds a NUL byte, which
        /// would end it early (OS-7).
        #[error("{0}")]
        InteriorNul(&'static str),
        /// A length beyond what OpenSSL counts in its type (a C `int`), or
        /// beyond the buffer it reads into (OS-6).
        #[error("{0}")]
        TooLong(&'static str),
        /// A buffer shorter than OpenSSL may write into (OS-6).
        #[error("{0}")]
        ShortBuffer(&'static str),
        /// A key, an IV or a tag of another length than its cipher's.
        #[error("{0}")]
        WrongLength(&'static str),
        /// A cipher context asked for what only a cipher can say before it
        /// was given one.
        #[error("a cipher context of no cipher yet: give it one first")]
        NoCipher,
        /// An operation the object's algorithm does not take.
        #[error("{0}")]
        Unsupported(&'static str),
        /// A call the object takes, but not at this point of its operation:
        /// a cipher context's associated data after the message's data.
        #[error("{0}")]
        OutOfOrder(&'static str),
        /// Bytes after the one DER encoding a reader was given (X.690, 10).
        #[error("bytes after the one DER encoding")]
        TrailingBytes,
        /// A name that is no UTF-8.
        #[error("{0}")]
        NotUtf8(&'static str),
        /// Input that is not of its form.
        #[error("{0}")]
        Malformed(&'static str),
        /// A value outside the range its type holds.
        #[error("{0}")]
        OutOfRange(&'static str),
        /// A parameter, named, that the key's scheme does not take: OpenSSL
        /// would ignore it and answer success (`OSSL_PARAM(3)`).
        #[error("the parameter {0} is not one the key's scheme takes")]
        Unsettable(&'static str),
        /// An operation asked of an object before its state allows it.
        #[error("{0}")]
        Premature(&'static str),
    }
}

atomos_error::error! {
    /// One error OpenSSL queued: its packed code, and where in OpenSSL's sources
    /// it was raised, with the text it was given.
    #[derive(Clone)]
    pub struct Error {
        /// The packed code, library and reason (`ERR_PACK`).
        code: c_ulong,
        /// OpenSSL's source file that raised it.
        file: String,
        /// The line of that file.
        line: c_int,
        /// The function that raised it, where OpenSSL names one.
        function: Option<String>,
        /// The text it was raised with, if any.
        data: Option<Cow<'static, str>>,
        /// The crate's own refusal it is, where it is one.
        refusal: Option<Refusal>,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", Text(self))
    }
}

/// A C string OpenSSL answered, copied; none where the pointer is null.
///
/// # Safety
///
/// `text` is null, or a C string, ending in a NUL, that lives for the call.
// SAFETY: OS-7: the caller's contract.
unsafe fn copied(text: *const c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: OS-7: not null, and the caller's contract: a C string, read
    // up to its NUL and copied before the call returns.
    let text = unsafe { CStr::from_ptr(text) };
    Some(text.to_string_lossy().into_owned())
}

impl Error {
    /// Takes the oldest error OpenSSL queued on this thread off the queue;
    /// none where the queue is empty. Its queue is libcrypto's: reading it
    /// initialises libcrypto alone (`init_crypto`),
    /// so that a digest's error reaches no libssl (OS-2); a caller that
    /// queued one of libssl's initialised all of OpenSSL before it.
    #[must_use]
    pub(crate) fn get() -> Option<Error> {
        crate::raw::init_crypto();
        let mut file = ptr::null();
        let mut line = 0;
        let mut function = ptr::null();
        let mut data = ptr::null();
        let mut flags = 0;
        // SAFETY: OS-2: initialised above. OS-6: each pointer is to a local
        // of the type the header declares, which OpenSSL writes once.
        let code = unsafe {
            ERR_get_error_all(
                &raw mut file,
                &raw mut line,
                &raw mut function,
                &raw mut data,
                &raw mut flags,
            )
        };
        if code == 0 {
            return None;
        }
        // SAFETY: OS-7: the file and the function are C strings OpenSSL
        // answers ("" where unset, null never, which `copied` checks
        // anyway), and so is the data where its flags say it is text; each
        // is copied now, before the queue's slot that holds them can be
        // written again.
        let file = unsafe { copied(file) }.unwrap_or_default();
        // SAFETY: OS-7: the function's name, a C string OpenSSL answers, as
        // the file's above, copied before its slot is written again.
        let function = unsafe { copied(function) }.filter(|name| !name.is_empty());
        let data = if flags & ffi::ERR_TXT_STRING == 0 {
            None
        } else {
            // SAFETY: OS-7: the data, a C string where its flags say it is
            // text, as they do here; copied before its slot is written again.
            unsafe { copied(data) }.map(Cow::Owned)
        };
        Some(Error {
            code,
            file,
            line,
            function,
            data,
            refusal: None,
        })
    }

    /// An error of the crate's own, `refusal`, in its words, of no library
    /// and no reason of OpenSSL's.
    pub(crate) fn new_internal(refusal: Refusal) -> Error {
        Error {
            code: 0,
            file: String::from("<atomos-openssl>"),
            line: 0,
            function: None,
            data: Some(Cow::Owned(refusal.to_string())),
            refusal: Some(refusal),
        }
    }

    /// The packed code, library and reason, as OpenSSL queued it.
    #[must_use]
    pub(crate) fn code(&self) -> c_ulong {
        self.code
    }

    /// The name of the library that raised the error, where OpenSSL has
    /// one (`ERR_lib_error_string`).
    #[must_use]
    pub(crate) fn library(&self) -> Option<&'static str> {
        // SAFETY: OS-1: the call takes a code, any code, by value.
        let name = unsafe { ffi::ERR_lib_error_string(self.code) };
        // SAFETY: OS-7: OpenSSL answers null, or one of its static C strings,
        // which live as long as the program.
        unsafe { static_text(name) }
    }

    /// The library's code (`ERR_GET_LIB`).
    #[must_use]
    pub(crate) fn library_code(&self) -> c_int {
        ffi::ERR_GET_LIB(self.code)
    }

    /// The function that raised the error, where OpenSSL names one.
    #[must_use]
    pub(crate) fn function(&self) -> Option<&str> {
        self.function.as_deref()
    }

    /// The reason for the error in words, where OpenSSL has them
    /// (`ERR_reason_error_string`).
    #[must_use]
    pub(crate) fn reason(&self) -> Option<&'static str> {
        // SAFETY: OS-1: the call takes a code, any code, by value.
        let reason = unsafe { ffi::ERR_reason_error_string(self.code) };
        // SAFETY: OS-7: OpenSSL answers null, or one of its static C strings,
        // which live as long as the program.
        unsafe { static_text(reason) }
    }

    /// The reason's code (`ERR_GET_REASON`).
    #[must_use]
    pub(crate) fn reason_code(&self) -> c_int {
        ffi::ERR_GET_REASON(self.code)
    }

    /// The source file that raised the error.
    #[must_use]
    pub(crate) fn file(&self) -> &str {
        &self.file
    }

    /// The line of the source file; 0 where OpenSSL gave none.
    #[must_use]
    pub(crate) fn line(&self) -> u32 {
        u32::try_from(self.line).unwrap_or(0)
    }

    /// The text the error was raised with, if any.
    #[must_use]
    pub(crate) fn data(&self) -> Option<&str> {
        self.data.as_deref()
    }
}

/// One of OpenSSL's static C strings, as text; none where the pointer is
/// null or the bytes are no UTF-8.
///
/// # Safety
///
/// `text` is null, or a C string that lives as long as the program.
// SAFETY: OS-7: the caller's contract.
unsafe fn static_text(text: *const c_char) -> Option<&'static str> {
    if text.is_null() {
        return None;
    }
    // SAFETY: OS-7: not null, and the caller's contract: a C string that
    // lives as long as the program.
    unsafe { CStr::from_ptr(text) }.to_str().ok()
}

impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut builder = formatter.debug_struct("Error");
        builder.field("code", &self.code());
        if let Some(library) = self.library() {
            builder.field("library", &library);
        }
        if let Some(function) = self.function() {
            builder.field("function", &function);
        }
        if let Some(reason) = self.reason() {
            builder.field("reason", &reason);
        }
        builder.field("file", &self.file());
        builder.field("line", &self.line());
        if let Some(data) = self.data() {
            builder.field("data", &data);
        }
        builder.finish()
    }
}

/// An error's text: OpenSSL's own form (`ERR_error_string_n`'s,
/// `error:code:library:function:reason`), and the file, the line and the
/// data after it.
struct Text<'a>(&'a Error);

impl fmt::Display for Text<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = self.0;
        write!(formatter, "error:{:08X}", error.code())?;
        match error.library() {
            Some(library) => write!(formatter, ":{library}")?,
            None => write!(formatter, ":lib({})", error.library_code())?,
        }
        match error.function() {
            Some(function) => write!(formatter, ":{function}")?,
            // OpenSSL 3 keeps no function codes: its `ERR_GET_FUNC` is gone,
            // and the code they were read from holds none.
            None => formatter.write_str(":func(0)")?,
        }
        match error.reason() {
            Some(reason) => write!(formatter, ":{reason}")?,
            None => write!(formatter, ":reason({})", error.reason_code())?,
        }
        write!(
            formatter,
            ":{}:{}:{}",
            error.file(),
            error.line(),
            error.data().unwrap_or("")
        )
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use super::{Error, ErrorStack, Refusal, copied, static_text};
    use crate::cipher::Cipher;

    /// What OpenSSL queues when it is asked for a cipher it does not have.
    fn refused() -> ErrorStack {
        Cipher::fetch(c"no such cipher").expect_err("no such cipher refused")
    }

    /// Verifies: REQ-CRYPTO-275, OS-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_is_read_off_the_queue_with_where_and_why_it_was_raised() {
        let stack = refused();
        let error = stack.errors().first().expect("an error queued");
        assert_eq!(error.library(), Some("digital envelope routines"));
        assert_eq!(error.reason(), Some("unsupported"));
        assert!(
            error.library_code() > 0 && error.reason_code() > 0,
            "{}",
            atomos_error::said(error)
        );
        assert!(error.code() > 0);
        assert!(
            error.function().is_some_and(|name| !name.is_empty()),
            "{}",
            atomos_error::said(error)
        );
        assert!(
            std::path::Path::new(error.file())
                .extension()
                .is_some_and(|extension| extension == "c"),
            "{}",
            atomos_error::said(error)
        );
        assert!(error.line() > 0);
        assert!(
            error
                .data()
                .is_some_and(|data| data.contains("no such cipher")),
            "{}",
            atomos_error::said(error)
        );
        let text = error.to_string();
        assert!(
            text.starts_with(&format!(
                "error:{:08X}:digital envelope routines:",
                error.code()
            )),
            "{text}"
        );
        assert!(text.contains(":unsupported:"), "{text}");
        let debug = format!("{error:?}");
        assert!(
            debug.contains("library: \"digital envelope routines\""),
            "{debug}"
        );
        assert!(debug.contains("data: "), "{debug}");
        assert!(
            ErrorStack::get().errors().is_empty(),
            "the queue was emptied"
        );
    }

    /// Verifies: REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_queue_is_a_stack_of_no_errors_said_as_openssl_error() {
        drop(ErrorStack::get());
        assert!(Error::get().is_none());
        let stack = ErrorStack::get();
        assert!(stack.errors().is_empty());
        assert_eq!(stack.to_string(), "OpenSSL error");
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_stack_says_each_of_its_errors_oldest_first() {
        let first = Error::new_internal(Refusal::Malformed("the first"));
        let second = Error::new_internal(Refusal::Malformed("the second"));
        let stack = ErrorStack(vec![first.clone(), second.clone()]);
        assert_eq!(stack.to_string(), format!("{first}, {second}"));
        assert_eq!(stack.refusal(), None, "two errors are no one refusal");
        assert!(format!("{stack:?}").contains("the second"));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn an_error_of_the_crate_s_own_names_no_library_and_says_its_message() {
        let refusal = Refusal::Malformed("a refusal of the crate's own");
        let stack = ErrorStack::refused(refusal);
        assert_eq!(stack.refusal(), Some(refusal));
        assert_eq!(ErrorStack::get().refusal(), None, "OpenSSL's are none");
        let error = &stack.errors()[0];
        assert_eq!(error.code(), 0);
        assert_eq!(error.function(), None);
        assert_eq!(error.data(), Some("a refusal of the crate's own"));
        assert_eq!(
            stack.to_string(),
            format!(
                "error:00000000:{}:func(0):{}:<atomos-openssl>:0:a refusal of the crate's own",
                error
                    .library()
                    .map_or_else(|| "lib(0)".to_owned(), str::to_owned),
                error
                    .reason()
                    .map_or_else(|| "reason(0)".to_owned(), str::to_owned),
            )
        );
        let debug = format!("{error:?}");
        assert!(debug.starts_with("Error { code: 0"), "{debug}");
        assert!(!debug.contains("function:"), "{debug}");
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn an_unknown_library_and_reason_are_said_by_their_codes() {
        let mut error = Error::new_internal(Refusal::Malformed("unknown"));
        // ERR_PACK(126, 0, 4094): a library and a reason OpenSSL has no
        // words for.
        error.code = (126 << 23) | 0xffe;
        assert_eq!(error.library(), None);
        assert_eq!(error.reason(), None);
        let text = error.to_string();
        assert!(
            text.starts_with("error:3F000FFE:lib(126):func(0):reason(4094):"),
            "{text}"
        );
        let debug = format!("{error:?}");
        assert!(
            !debug.contains("library:") && !debug.contains("reason:"),
            "{debug}"
        );
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn an_error_without_data_is_debugged_without_it() {
        let mut error = Error::new_internal(Refusal::Malformed("no data"));
        error.data = None;
        assert_eq!(error.data(), None);
        let debug = format!("{error:?}");
        assert!(!debug.contains("data:"), "{debug}");
        assert!(debug.ends_with("line: 0 }"), "{debug}");
    }

    /// Verifies: REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn a_line_below_zero_is_said_as_no_line() {
        let mut error = Error::new_internal(Refusal::Malformed("no line"));
        error.line = -1;
        assert_eq!(error.line(), 0);
    }

    /// Verifies: OS-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_null_c_string_is_no_text_and_any_other_is_copied() {
        // SAFETY: OS-7: null, which the functions check for.
        assert_eq!(unsafe { copied(std::ptr::null()) }, None);
        // SAFETY: OS-7: null, which the functions check for.
        assert_eq!(unsafe { static_text(std::ptr::null()) }, None);
        // SAFETY: OS-7: a C string literal, which lives as long as the
        // program.
        assert_eq!(unsafe { copied(c"text".as_ptr()) }.as_deref(), Some("text"));
        // SAFETY: OS-7: a C string literal, which lives as long as the
        // program.
        assert_eq!(unsafe { static_text(c"text".as_ptr()) }, Some("text"));
        // SAFETY: OS-7: a C string literal, which lives as long as the
        // program.
        assert_eq!(unsafe { static_text(c"\xff".as_ptr()) }, None, "no UTF-8");
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_stack_becomes_a_formatter_s_error() {
        assert_eq!(fmt::Error::from(refused()), fmt::Error);
    }
}
