// SPDX-License-Identifier: Apache-2.0

//! `pam-asks --service=NAME --account=NAME`: one PAM transaction of the
//! machine's own, for the service and the account, asked as a program of
//! the machine's asks it -- its stack read from `/etc/pam.d`, the
//! directory every program's PAM reads, never one of the command's --,
//! through `atomos-pam`: authentication, with the password read from
//! standard input, then the account, each asked with no flag, so that
//! what the stack says decides; each status on a line of its own,
//! `authenticate: PAM_SUCCESS` and `account: PAM_AUTH_ERR` and their kin,
//! in Linux-PAM's names. The command judges nothing; the test reads both.
//!
//! What the QEMU test of PAM's fallback runs (roadmap M4.353): an account
//! whose password field is empty, asked with an empty password through a
//! service with no stack of its own, which atomos's `other` refuses at
//! authentication -- and Debian's, its breaker, admits, as `pam_unix
//! nullok` of its `common-auth` does. The one program of a test image that
//! asks PAM's authentication itself: the login daemon asks it with
//! `PAM_DISALLOW_NULL_AUTHTOK`, and no other client of the machine's asks
//! it for a service without a stack (the coordinator's ruling of
//! 2027-01-01 17:05 on pamotherdeny's question, decision 0039 as amended
//! that day). It goes with PAM, as the fallback does (pamexit1 to
//! pamexit3, D-20261226-1701).

use std::io::Read;
use std::path::Path;

use atomos_arguments::{Invocation, Unreadable};
use atomos_pam::{Answer, Conversation, Flags, Message, Pam, Status, Style};

/// The most of a password a module of Linux-PAM takes (`PAM_MAX_RESP_SIZE`).
const LONGEST: usize = 512;

/// What was asked: the service and the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The PAM service whose stack is read.
    service: String,
    /// The account the transaction is for.
    account: String,
}

impl Asked {
    /// What `invocation`, of `pam-asks`, asks: `--service` and `--account`,
    /// each of which the tree requires.
    ///
    /// # Errors
    ///
    /// A value of a type the tree does not read it as.
    pub(crate) fn of(invocation: &Invocation) -> Result<Self, Unreadable> {
        use atomos_testd::command_line::{PAM_ACCOUNT, PAM_SERVICE};

        Ok(Self {
            service: invocation
                .value::<String>(&PAM_SERVICE)?
                .unwrap_or_default(),
            account: invocation
                .value::<String>(&PAM_ACCOUNT)?
                .unwrap_or_default(),
        })
    }
}

atomos_error::error! {
    /// What kept the transaction from being asked.
    #[derive(Debug)]
    enum Error {
        #[error("the password could not be read from standard input")]
        Unread(#[source] std::io::Error),
        #[error("the password is longer than the {LONGEST} bytes PAM's modules take")]
        Long,
        #[error("PAM's transaction for the service {0:?} could not be started")]
        Unstarted(String, #[source] Status),
    }
}

/// `pam-asks`, run: both statuses, on standard output, or why they could
/// not be asked, on standard error -- told by `confinement`'s one writer
/// of the harness's answers.
pub(crate) fn asked(asked: &Asked) -> Result<(), String> {
    crate::confinement::told(
        password(std::io::stdin().lock()).and_then(|password| answered(asked, password, None)),
    )
}

/// The password `input` gives, as a line: everything before one newline
/// that ends it, the empty one where it gives nothing.
fn password(mut input: impl Read) -> Result<Vec<u8>, Error> {
    let mut read = Vec::new();
    input
        .by_ref()
        .take(u64::try_from(LONGEST + 2).unwrap_or(u64::MAX))
        .read_to_end(&mut read)
        .map_err(Error::Unread)?;
    if read.last() == Some(&b'\n') {
        read.pop();
    }
    if read.len() > LONGEST {
        return Err(Error::Long);
    }
    Ok(read)
}

/// The statuses of one transaction for `asked` with `password`, its stack
/// read from `/etc/pam.d` -- or from `confdir`, a test's own, where one is
/// given -- each on a line of its own.
fn answered(asked: &Asked, password: Vec<u8>, confdir: Option<&Path>) -> Result<String, Error> {
    let mut pam = Pam::start(
        &asked.service,
        Some(&asked.account),
        Typed(password),
        confdir,
    )
    .map_err(|status| Error::Unstarted(asked.service.clone(), status))?;
    let authenticated = pam.authenticate(Flags::empty());
    let account = pam.acct_mgmt(Flags::empty());
    Ok(format!(
        "authenticate: {}\naccount: {}",
        status(authenticated),
        status(account)
    ))
}

/// A call's status, by its name in Linux-PAM's headers.
fn status(called: Result<(), Status>) -> String {
    called
        .err()
        .map_or_else(|| "PAM_SUCCESS".to_owned(), Status::name)
}

/// The conversation: every secret prompt answered with the password, every
/// other message with nothing.
struct Typed(Vec<u8>);

impl Conversation for Typed {
    fn converse(&mut self, messages: &[Message]) -> Option<Vec<Option<Answer>>> {
        Some(
            messages
                .iter()
                .map(|message| {
                    (message.style == Style::Secret).then(|| Answer::from(self.0.clone()))
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_config::expectations::PAM_FALLBACK_STACK;

    use super::{Asked, Error, LONGEST};

    /// A standard input that fails its read.
    struct Failing;

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected"))
        }
    }

    /// The service of the test's transactions, and its account.
    fn asked() -> Asked {
        Asked {
            service: "atomos-no-such-service".to_owned(),
            account: "ada".to_owned(),
        }
    }

    /// A test's PAM directory holding `other`'s stack alone.
    fn beside(other: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("other"), other).expect("the stack");
        directory
    }

    /// What the command says of a transaction with `password` over the
    /// stacks of `confdir`.
    fn said(confdir: &Path, password: &[u8]) -> String {
        super::answered(&asked(), password.to_vec(), Some(confdir)).expect("answered")
    }

    /// Verifies: REQ-LOGIN-192. Technique: equivalence partitioning of the
    /// fallback a service without a stack falls to -- atomos's, one that
    /// admits everyone, and one that takes the password by a checker of
    /// the test's -- and of the password, right, wrong and empty. Oracle:
    /// pam.d(5) (the fallback read for a service without a stack of its
    /// own), `pam_deny(8)` and `pam_permit(8)`, and `pam_exec(8)`'s
    /// `expose_authtok`, which hands the checker the password the
    /// conversation answered.
    #[test]
    fn each_status_of_the_transaction_is_said_on_its_own_line() {
        let refusing = beside(PAM_FALLBACK_STACK);
        for password in [&b""[..], b"secret"] {
            assert_eq!(
                said(refusing.path(), password),
                "authenticate: PAM_AUTH_ERR\naccount: PAM_AUTH_ERR"
            );
        }
        let admitting = beside("auth required pam_permit.so\naccount required pam_permit.so\n");
        assert_eq!(
            said(admitting.path(), b""),
            "authenticate: PAM_SUCCESS\naccount: PAM_SUCCESS"
        );
        let checked = beside(
            "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet \
             /bin/sh -c [test \"$(tr -d '\\000')\" = secret]\n\
             auth requisite pam_deny.so\n\
             auth required pam_permit.so\n\
             account required pam_permit.so\n",
        );
        for (password, authenticated) in [
            (&b"secret"[..], "PAM_SUCCESS"),
            (b"guess", "PAM_AUTH_ERR"),
            (b"", "PAM_AUTH_ERR"),
        ] {
            assert_eq!(
                said(checked.path(), password),
                format!("authenticate: {authenticated}\naccount: PAM_SUCCESS"),
                "{password:?}"
            );
        }
    }

    /// Verifies: REQ-LOGIN-192. Technique: boundary value analysis of the
    /// password read -- nothing, a line, a line without its newline, the
    /// longest PAM takes and one byte more -- and fault injection of a
    /// read that fails. Oracle: specification (`PAM_MAX_RESP_SIZE`, 512).
    #[test]
    fn the_password_is_the_line_standard_input_gives() {
        for (input, password) in [
            (&b""[..], &b""[..]),
            (b"\n", b""),
            (b"secret\n", b"secret"),
            (b"secret", b"secret"),
            (b"two\nlines\n", b"two\nlines"),
        ] {
            assert_eq!(super::password(input).expect("read"), password, "{input:?}");
        }
        let longest = vec![b'a'; LONGEST];
        assert_eq!(super::password(&longest[..]).expect("read"), longest);
        let mut line = longest.clone();
        line.push(b'\n');
        assert_eq!(super::password(&line[..]).expect("read"), longest);
        let longer = vec![b'a'; LONGEST + 1];
        assert!(matches!(super::password(&longer[..]), Err(Error::Long)));
        assert!(matches!(super::password(Failing), Err(Error::Unread(_))));
    }

    /// Verifies: REQ-LOGIN-192. Technique: fault injection -- a service
    /// name PAM cannot be handed, with a NUL in it. Oracle: specification
    /// (`atomos_pam::Pam::start`, `PAM_BAD_ITEM`).
    #[test]
    fn a_transaction_that_cannot_start_says_its_service() {
        let refusing = beside(PAM_FALLBACK_STACK);
        let asked = Asked {
            service: "a\0b".to_owned(),
            account: "ada".to_owned(),
        };
        let refused =
            super::answered(&asked, Vec::new(), Some(refusing.path())).expect_err("refused");
        assert!(
            atomos_error::said(&refused)
                .starts_with("PAM's transaction for the service \"a\\0b\" could not be started"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
