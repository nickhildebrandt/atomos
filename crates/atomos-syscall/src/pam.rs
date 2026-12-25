// SPDX-License-Identifier: Apache-2.0

//! Linux-PAM's transactions, as atomos's login daemon makes them
//! (desktop-quality DQ-12: the binding is this crate's, whose scope is the
//! kernel and the C library, so that CONTRIBUTING §3's exceptions stay
//! four).
//!
//! A [`Pam`] is one transaction: started for a service, whose stack PAM
//! reads from `/etc/pam.d/<service>`, and for a person's account; asked to
//! authenticate (`pam_authenticate(3)`), to check the account
//! (`pam_acct_mgmt(3)`), which says too where the password has expired;
//! and ended when it is dropped (`pam_end(3)`). Changing a password is no
//! call of this binding's: `pam_unix` writes the shadow file only as root,
//! and no atomos program that uses this binding is. Whatever the modules
//! ask -- a password, a line to show -- reaches the transaction's [`Conversation`], which answers
//! each prompt or fails the conversation, and with it the call.
//!
//! A transaction belongs to the thread that started it: Linux-PAM's
//! modules are not written to be called from two threads, and a [`Pam`] is
//! neither `Send` nor `Sync`.
//!
//! The login daemon names no configuration directory, and PAM reads the
//! service's stack from `/etc/pam.d`; the example names one of its own,
//! whose `pam_exec` asks the conversation for the password and hands it to
//! a shell that accepts `secret` alone, so that it runs as a test runs it:
//!
//! ```
//! use atomos_syscall::pam::{Answer, Conversation, Flags, Message, Pam, Status, Style};
//!
//! /// Answers every secret prompt with the password it was given.
//! struct Typed(Vec<u8>);
//!
//! impl Conversation for Typed {
//!     fn converse(&mut self, messages: &[Message]) -> Option<Vec<Option<Answer>>> {
//!         Some(messages.iter().map(|message| {
//!             (message.style == Style::Secret).then(|| Answer::from(self.0.clone()))
//!         }).collect())
//!     }
//! }
//!
//! let stack = tempfile::tempdir()?;
//! std::fs::write(
//!     stack.path().join("atomos-login"),
//!     "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet \
//!          /bin/sh -c [test \"$(tr -d '\\000')\" = secret]\n\
//!      auth requisite pam_deny.so\n\
//!      auth required pam_permit.so\n\
//!      account required pam_permit.so\n",
//! )?;
//! let directory = Some(stack.path());
//!
//! let mut pam = Pam::start("atomos-login", Some("alice"), Typed(b"secret".to_vec()), directory)?;
//! pam.authenticate(Flags::DISALLOW_NULL_AUTHTOK)?;
//! pam.acct_mgmt(Flags::DISALLOW_NULL_AUTHTOK)?;
//!
//! let mut wrong = Pam::start("atomos-login", Some("alice"), Typed(b"guess".to_vec()), directory)?;
//! assert_eq!(wrong.authenticate(Flags::DISALLOW_NULL_AUTHTOK), Err(Status::AUTH_ERR));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::ffi::{CStr, CString, c_int};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use bitflags::bitflags;

use crate::raw;
use crate::raw::pam::Handle;

/// An answer to a prompt, wiped when it goes and never printed: a
/// password's bytes are never left in freed memory on this side of the
/// library (PAM wipes its copy).
pub type Answer = atomos_secret::Bytes;

/// What PAM answered a call with, `pam_strerror(3)`'s codes: its
/// constants are Linux-PAM's names without the leading `PAM_`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("PAM answered {}", self.name())]
pub struct Status(i32);

impl Status {
    /// `PAM_OPEN_ERR`: a module of the stack could not be loaded.
    pub const OPEN_ERR: Self = Self(1);
    /// `PAM_SERVICE_ERR`: the service's stack is wrong.
    pub const SERVICE_ERR: Self = Self(3);
    /// `PAM_SYSTEM_ERR`: a module failed for a reason of the system's.
    pub const SYSTEM_ERR: Self = Self(4);
    /// `PAM_BUF_ERR`: the memory ran out, or an answer could not be handed
    /// to PAM.
    pub const BUF_ERR: Self = Self(raw::pam::BUF_ERR);
    /// `PAM_PERM_DENIED`: refused.
    pub const PERM_DENIED: Self = Self(6);
    /// `PAM_AUTH_ERR`: the authentication failed -- a wrong password.
    pub const AUTH_ERR: Self = Self(7);
    /// `PAM_CRED_INSUFFICIENT`: the credentials do not suffice.
    pub const CRED_INSUFFICIENT: Self = Self(8);
    /// `PAM_AUTHINFO_UNAVAIL`: what the authentication needs could not be
    /// reached; it fails closed (desktop-quality SE-24).
    pub const AUTHINFO_UNAVAIL: Self = Self(9);
    /// `PAM_USER_UNKNOWN`: no such account.
    pub const USER_UNKNOWN: Self = Self(10);
    /// `PAM_MAXTRIES`: a module's own limit of attempts is reached.
    pub const MAXTRIES: Self = Self(11);
    /// `PAM_NEW_AUTHTOK_REQD`: the account is valid, but its password has
    /// expired and must be changed now.
    pub const NEW_AUTHTOK_REQD: Self = Self(12);
    /// `PAM_ACCT_EXPIRED`: the account has expired.
    pub const ACCT_EXPIRED: Self = Self(13);
    /// `PAM_CONV_ERR`: the conversation failed.
    pub const CONV_ERR: Self = Self(raw::pam::CONV_ERR);
    /// `PAM_AUTHTOK_ERR`: a new password could not be had.
    pub const AUTHTOK_ERR: Self = Self(20);
    /// `PAM_ABORT`: the transaction must end now.
    pub const ABORT: Self = Self(26);
    /// `PAM_BAD_ITEM`: an item the call does not take, or a string with a
    /// NUL inside, which no C string can carry.
    pub const BAD_ITEM: Self = Self(29);

    /// Its number, as Linux-PAM returns it.
    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }

    /// The status of a number Linux-PAM returned.
    #[must_use]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// Its name in Linux-PAM's headers, or the number where it has none.
    #[must_use]
    pub fn name(self) -> String {
        /// `_pam_types.h`'s return values, in order from `PAM_SUCCESS`.
        const NAMES: [&str; 32] = [
            "PAM_SUCCESS",
            "PAM_OPEN_ERR",
            "PAM_SYMBOL_ERR",
            "PAM_SERVICE_ERR",
            "PAM_SYSTEM_ERR",
            "PAM_BUF_ERR",
            "PAM_PERM_DENIED",
            "PAM_AUTH_ERR",
            "PAM_CRED_INSUFFICIENT",
            "PAM_AUTHINFO_UNAVAIL",
            "PAM_USER_UNKNOWN",
            "PAM_MAXTRIES",
            "PAM_NEW_AUTHTOK_REQD",
            "PAM_ACCT_EXPIRED",
            "PAM_SESSION_ERR",
            "PAM_CRED_UNAVAIL",
            "PAM_CRED_EXPIRED",
            "PAM_CRED_ERR",
            "PAM_NO_MODULE_DATA",
            "PAM_CONV_ERR",
            "PAM_AUTHTOK_ERR",
            "PAM_AUTHTOK_RECOVERY_ERR",
            "PAM_AUTHTOK_LOCK_BUSY",
            "PAM_AUTHTOK_DISABLE_AGING",
            "PAM_TRY_AGAIN",
            "PAM_IGNORE",
            "PAM_ABORT",
            "PAM_AUTHTOK_EXPIRED",
            "PAM_MODULE_UNKNOWN",
            "PAM_BAD_ITEM",
            "PAM_CONV_AGAIN",
            "PAM_INCOMPLETE",
        ];
        usize::try_from(self.0)
            .ok()
            .and_then(|index| NAMES.get(index))
            .map_or_else(|| format!("status {}", self.0), |name| (*name).to_owned())
    }
}

/// A call's status: success, or the [`Status`] it failed with.
fn checked(status: c_int) -> Result<(), Status> {
    if status == raw::pam::SUCCESS {
        Ok(())
    } else {
        Err(Status(status))
    }
}

bitflags! {
    /// The flags a call is made with, `pam_authenticate(3)` and its kin.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Flags: c_int {
        /// `PAM_DISALLOW_NULL_AUTHTOK`: an account without a password does
        /// not authenticate.
        const DISALLOW_NULL_AUTHTOK = 0x0001;
        /// `PAM_SILENT`: the modules say nothing that is not a prompt.
        const SILENT = 0x8000;
    }
}

/// What kind of message PAM's conversation carries, `pam_conv(3)`'s
/// `msg_style`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Style {
    /// `PAM_PROMPT_ECHO_OFF`: a prompt whose answer is not shown -- a
    /// password.
    Secret,
    /// `PAM_PROMPT_ECHO_ON`: a prompt whose answer is shown -- a name.
    Visible,
    /// `PAM_ERROR_MSG`: an error to show; it is answered with nothing.
    Error,
    /// `PAM_TEXT_INFO`: a line to show; it is answered with nothing.
    Information,
    /// A style Linux-PAM's standard does not define (`PAM_RADIO_TYPE`,
    /// `PAM_BINARY_PROMPT`), with its number.
    Unknown(i32),
}

impl Style {
    /// The style of PAM's number.
    const fn of(raw: c_int) -> Self {
        match raw {
            1 => Self::Secret,
            2 => Self::Visible,
            3 => Self::Error,
            4 => Self::Information,
            other => Self::Unknown(other),
        }
    }

    /// Whether the message asks for an answer.
    #[must_use]
    pub const fn is_prompt(self) -> bool {
        matches!(self, Self::Secret | Self::Visible)
    }
}

/// One message of a conversation: its style and its text, read as UTF-8
/// (a byte that is not is shown as U+FFFD).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Message {
    /// What kind of message it is.
    pub style: Style,
    /// Its text.
    pub text: String,
}

/// The side of a transaction that answers what PAM's modules ask.
pub trait Conversation {
    /// The answers to `messages`, one for each in order -- `None` for a
    /// message that is not a prompt -- or `None` to fail the conversation,
    /// which fails the call that led to it with [`Status::CONV_ERR`]. An
    /// answer with a NUL in it, or longer than the 512 bytes Linux-PAM's
    /// modules take, fails it with [`Status::BUF_ERR`].
    fn converse(&mut self, messages: &[Message]) -> Option<Vec<Option<Answer>>>;
}

/// The library's conversation, read as [`Message`]s for a [`Conversation`].
struct Adapted<C>(C);

impl<C: Conversation> raw::pam::Conversation for Adapted<C> {
    fn converse(&mut self, messages: &[(c_int, &CStr)]) -> Option<Vec<Option<Answer>>> {
        let messages: Vec<Message> = messages
            .iter()
            .map(|(style, text)| Message {
                style: Style::of(*style),
                text: text.to_string_lossy().into_owned(),
            })
            .collect();
        self.0.converse(&messages)
    }
}

/// An item of a transaction that is a string, `pam_set_item(3)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Item {
    /// `PAM_RUSER`: who asks, where that is another account -- what
    /// `pam_unix` writes as `ruser=` in its line of each failure, and
    /// `pam_exec` hands its program as `PAM_RUSER`.
    RemoteUser,
}

impl Item {
    /// Its number in Linux-PAM's headers.
    const fn raw(self) -> c_int {
        match self {
            Self::RemoteUser => 8,
        }
    }
}

/// `PAM_USER`'s number: the account the transaction is for.
const USER: c_int = 2;

/// A C string of `text`, or [`Status::BAD_ITEM`] where it holds a NUL.
fn c_string(text: impl Into<Vec<u8>>) -> Result<CString, Status> {
    CString::new(text).map_err(|_| Status::BAD_ITEM)
}

/// One PAM transaction (`pam_start(3)` to `pam_end(3)`), on the thread
/// that started it.
pub struct Pam(Handle);

impl std::fmt::Debug for Pam {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Pam").finish_non_exhaustive()
    }
}

impl Pam {
    /// `pam_start_confdir(3)`: a transaction of `service` for `user`,
    /// whose modules ask `conversation` what they need. The service's
    /// stack is read from `/etc/pam.d`, or from `confdir` where one is
    /// given -- a test's stack, which the login daemon never names. With
    /// no user, the first module that needs one asks for it.
    ///
    /// # Errors
    ///
    /// What PAM answered -- [`Status::SYSTEM_ERR`] where the service has no
    /// stack and no `other` -- or [`Status::BAD_ITEM`] where a string holds
    /// a NUL.
    pub fn start(
        service: &str,
        user: Option<&str>,
        conversation: impl Conversation + 'static,
        confdir: Option<&Path>,
    ) -> Result<Self, Status> {
        let service = c_string(service)?;
        let user = user.map(c_string).transpose()?;
        let confdir = confdir
            .map(|confdir| c_string(confdir.as_os_str().as_bytes()))
            .transpose()?;
        raw::pam::start(
            &service,
            user.as_deref(),
            Box::new(Adapted(conversation)),
            confdir.as_deref(),
        )
        .map(Self)
        .map_err(Status)
    }

    /// `pam_authenticate(3)`: whether the person is who the account is.
    ///
    /// # Errors
    ///
    /// What PAM answered: [`Status::AUTH_ERR`] for a wrong password,
    /// [`Status::USER_UNKNOWN`], [`Status::AUTHINFO_UNAVAIL`],
    /// [`Status::MAXTRIES`], [`Status::CONV_ERR`] and the rest.
    pub fn authenticate(&mut self, flags: Flags) -> Result<(), Status> {
        checked(self.0.authenticate(flags.bits()))
    }

    /// `pam_acct_mgmt(3)`: whether the account may log in now.
    ///
    /// # Errors
    ///
    /// What PAM answered: [`Status::NEW_AUTHTOK_REQD`] where the password
    /// has to be changed first, [`Status::ACCT_EXPIRED`],
    /// [`Status::PERM_DENIED`] and the rest.
    pub fn acct_mgmt(&mut self, flags: Flags) -> Result<(), Status> {
        checked(self.0.acct_mgmt(flags.bits()))
    }

    /// `pam_set_item(3)` of a string item.
    ///
    /// # Errors
    ///
    /// What PAM answered, or [`Status::BAD_ITEM`] for a NUL in `value`.
    pub fn set_item(&mut self, item: Item, value: &str) -> Result<(), Status> {
        let value = c_string(value)?;
        checked(self.0.set_item(item.raw(), &value))
    }

    /// The account the transaction is for, as PAM holds it now
    /// (`pam_get_item(3)` of `PAM_USER`): a module may have asked for it or
    /// changed it. `None` where no account is set yet.
    ///
    /// # Errors
    ///
    /// What PAM answered.
    pub fn user(&self) -> Result<Option<String>, Status> {
        self.0
            .get_item(USER)
            .map(|user| user.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
            .map_err(Status)
    }
}

#[cfg(test)]
mod tests {
    use super::{Status, Style};

    #[test]
    fn a_status_is_named_as_linux_pam_names_it() {
        assert_eq!(Status::AUTH_ERR.name(), "PAM_AUTH_ERR");
        assert_eq!(Status::from_raw(0).name(), "PAM_SUCCESS");
        assert_eq!(Status::from_raw(31).name(), "PAM_INCOMPLETE");
        assert_eq!(Status::from_raw(32).name(), "status 32");
        assert_eq!(Status::from_raw(-1).name(), "status -1");
        assert_eq!(Status::CONV_ERR.as_raw(), 19);
        assert_eq!(
            Status::AUTHINFO_UNAVAIL.to_string(),
            "PAM answered PAM_AUTHINFO_UNAVAIL"
        );
        for (status, name) in [
            (Status::OPEN_ERR, "PAM_OPEN_ERR"),
            (Status::SERVICE_ERR, "PAM_SERVICE_ERR"),
            (Status::SYSTEM_ERR, "PAM_SYSTEM_ERR"),
            (Status::BUF_ERR, "PAM_BUF_ERR"),
            (Status::PERM_DENIED, "PAM_PERM_DENIED"),
            (Status::CRED_INSUFFICIENT, "PAM_CRED_INSUFFICIENT"),
            (Status::ACCT_EXPIRED, "PAM_ACCT_EXPIRED"),
            (Status::ABORT, "PAM_ABORT"),
        ] {
            assert_eq!(status.name(), name);
        }
    }

    /// Verifies: REQ-LOGIN-44. Technique: partition.
    /// Oracle: specification (Linux-PAM's styles 1 to 4, any other none of them).
    #[test]
    fn a_style_is_read_from_pam_s_number() {
        assert_eq!(super::Style::of(1), Style::Secret);
        assert_eq!(super::Style::of(2), Style::Visible);
        assert_eq!(super::Style::of(3), Style::Error);
        assert_eq!(super::Style::of(4), Style::Information);
        assert_eq!(super::Style::of(7), Style::Unknown(7));
        assert!(!Style::Error.is_prompt() && !Style::Unknown(5).is_prompt());
    }
}
