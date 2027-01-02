// SPDX-License-Identifier: Apache-2.0

//! PAM's transactions against Linux-PAM itself: stacks of a test's own,
//! read from a directory of its own, of Debian's modules -- `pam_permit`,
//! `pam_deny`, `pam_warn`, `pam_debug`'s chosen answers, `pam_echo`, and
//! `pam_exec` handing the password a conversation gave to a checker of the
//! test's.
//!
//! A test binary of its own: PAM loads its modules with `dlopen`, which
//! holds the dynamic loader's lock while it runs, and a test of the
//! library's that forks while another thread holds it would leave its
//! child waiting for that lock at `exit` for ever.

use std::path::Path;

use atomos_pam::{Answer, Conversation, Flags, Item, Message, Pam, Status, Style};

/// A conversation that answers each prompt with `answer` and records
/// what it was asked; or fails, where `answer` is `None`.
struct Recorded {
    answer: Option<&'static str>,
    asked: std::rc::Rc<std::cell::RefCell<Vec<Message>>>,
}

impl Conversation for Recorded {
    fn converse(&mut self, messages: &[Message]) -> Option<Vec<Option<Answer>>> {
        self.asked.borrow_mut().extend(messages.iter().cloned());
        let answer = self.answer?;
        Some(
            messages
                .iter()
                .map(|message| {
                    message
                        .style
                        .is_prompt()
                        .then(|| Answer::from(answer.as_bytes().to_vec()))
                })
                .collect(),
        )
    }
}

/// The checker `pam_exec` runs, given the password on its standard input
/// with `expose_authtok`, and a NUL after it: the shell, told to accept
/// exactly `right`. A bracketed argument of a PAM stack is one argument,
/// spaces and all (pam.conf(5)); no file is written to run.
const CHECKER: &str = "/bin/sh -c [test \"$(tr -d '\\000')\" = right]";

/// A test's PAM configuration directory, with `stack` as the service
/// `atomos-test`'s, `CHECKER` in it replaced by the checker.
fn stack(stack: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory");
    let stack = stack.replace("CHECKER", CHECKER);
    std::fs::write(directory.path().join("atomos-test"), stack).expect("the stack");
    directory
}

/// The stack that authenticates by the checker's verdict.
const CHECKED: &str = "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                       auth requisite pam_deny.so\n\
                       auth required pam_permit.so\n\
                       account required pam_permit.so\n";

fn started(
    directory: &Path,
    user: Option<&str>,
    answer: Option<&'static str>,
) -> (Pam, std::rc::Rc<std::cell::RefCell<Vec<Message>>>) {
    let asked = std::rc::Rc::default();
    let conversation = Recorded {
        answer,
        asked: std::rc::Rc::clone(&asked),
    };
    let pam = Pam::start("atomos-test", user, conversation, Some(directory)).expect("started");
    (pam, asked)
}

/// The right password, given through the conversation PAM calls back,
/// authenticates on the handle `pam_start_confdir` wrote, which serves every
/// call after it.
///
/// Verifies: PAM-1, PAM-2, PAM-6
#[test]
fn the_right_password_authenticates_through_the_conversation() {
    let directory = stack(CHECKED);
    let (mut pam, asked) = started(directory.path(), Some("alice"), Some("right"));
    assert_eq!(pam.authenticate(Flags::DISALLOW_NULL_AUTHTOK), Ok(()));
    assert_eq!(pam.acct_mgmt(Flags::empty()), Ok(()));
    assert_eq!(pam.user(), Ok(Some("alice".to_owned())));
    let asked = asked.borrow();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].style, Style::Secret);
}

#[test]
fn a_wrong_password_fails_as_an_authentication_error() {
    let directory = stack(CHECKED);
    let (mut pam, _) = started(directory.path(), Some("alice"), Some("wrong"));
    assert_eq!(pam.authenticate(Flags::empty()), Err(Status::AUTH_ERR));
    // A transaction is told again; a second wrong answer fails as well.
    assert_eq!(pam.authenticate(Flags::empty()), Err(Status::AUTH_ERR));
}

#[test]
fn a_conversation_that_fails_never_authenticates() {
    let directory = stack("auth required pam_exec.so expose_authtok quiet CHECKER\n");
    let (mut pam, asked) = started(directory.path(), Some("alice"), None);
    let failed = pam.authenticate(Flags::empty());
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(asked.borrow().len(), 1);
}

#[test]
fn an_answer_pam_cannot_take_never_authenticates() {
    let directory = stack("auth required pam_exec.so expose_authtok quiet CHECKER\n");
    for answer in ["ri\0ght", "x"] {
        let (mut pam, _) = started(directory.path(), Some("alice"), Some(answer));
        assert!(pam.authenticate(Flags::empty()).is_err(), "{answer:?}");
    }
}

#[test]
fn what_the_modules_answer_is_handed_back_whole() {
    for (stack_line, status) in [
        ("auth required pam_deny.so\n", Status::AUTH_ERR),
        (
            "auth required pam_debug.so auth=authinfo_unavail\n",
            // PAM_AUTHINFO_UNAVAIL, as Linux-PAM numbers it.
            Status::from_raw(9),
        ),
        (
            "auth required pam_debug.so auth=user_unknown\n",
            Status::USER_UNKNOWN,
        ),
        (
            "auth required pam_debug.so auth=maxtries\n",
            Status::MAXTRIES,
        ),
    ] {
        let directory = stack(stack_line);
        let (mut pam, _) = started(directory.path(), Some("alice"), Some("right"));
        assert_eq!(
            pam.authenticate(Flags::empty()),
            Err(status),
            "{stack_line}"
        );
    }
}

#[test]
fn an_expired_password_is_said_by_the_account() {
    let directory = stack("account required pam_debug.so acct=new_authtok_reqd\n");
    let (mut pam, _) = started(directory.path(), Some("alice"), Some("new"));
    assert_eq!(pam.acct_mgmt(Flags::empty()), Err(Status::NEW_AUTHTOK_REQD));
}

#[test]
fn a_line_a_module_shows_reaches_the_conversation_unanswered() {
    let directory = stack(
        "auth optional pam_echo.so Welcome\n\
         auth required pam_permit.so\n",
    );
    let (mut pam, asked) = started(directory.path(), Some("alice"), Some("right"));
    assert_eq!(pam.authenticate(Flags::empty()), Ok(()));
    let asked = asked.borrow();
    assert_eq!(
        *asked,
        [Message {
            style: Style::Information,
            text: "Welcome".to_owned()
        }]
    );
    // Silenced, the module says nothing.
    drop(asked);
    let (mut pam, asked) = started(directory.path(), Some("alice"), Some("right"));
    assert_eq!(pam.authenticate(Flags::SILENT), Ok(()));
    assert!(asked.borrow().is_empty());
}

/// An account not given at the start is none until the conversation names it,
/// and is then read back whole from PAM's item.
///
/// Verifies: PAM-5
#[test]
fn an_account_not_given_is_asked_for() {
    let directory = stack("auth required pam_permit.so\n");
    let (mut pam, asked) = started(directory.path(), None, Some("bob"));
    assert_eq!(pam.user(), Ok(None));
    assert_eq!(pam.authenticate(Flags::empty()), Ok(()));
    assert_eq!(pam.user(), Ok(Some("bob".to_owned())));
    assert_eq!(asked.borrow()[0].style, Style::Visible);
}

/// The remote user set on the handle is the one the modules see, and a value
/// with a NUL inside is refused before PAM is handed it.
///
/// Verifies: PAM-5
#[test]
fn the_remote_user_set_is_the_one_the_modules_see_and_a_nul_is_refused() {
    // pam_exec hands its program the item as PAM_RUSER.
    let directory = stack(
        "auth required pam_exec.so quiet /bin/sh -c [test \"$PAM_RUSER\" = atomos-greeter]\n",
    );
    let (mut pam, _) = started(directory.path(), Some("alice"), None);
    assert_eq!(pam.set_item(Item::RemoteUser, "atomos-greeter"), Ok(()));
    assert_eq!(pam.authenticate(Flags::empty()), Ok(()));
    // The control: another one set, the module refuses.
    let (mut pam, _) = started(directory.path(), Some("alice"), None);
    assert_eq!(pam.set_item(Item::RemoteUser, "alice"), Ok(()));
    assert!(pam.authenticate(Flags::empty()).is_err());
    assert_eq!(
        pam.set_item(Item::RemoteUser, "a\0b"),
        Err(Status::BAD_ITEM)
    );
    assert_eq!(format!("{pam:?}"), "Pam { .. }");
}

#[test]
fn a_transaction_that_cannot_start_says_why() {
    let directory = tempfile::tempdir().expect("a directory");
    // No stack for the service and none for `other`.
    let refused = Pam::start(
        "atomos-test",
        Some("alice"),
        Recorded {
            answer: None,
            asked: std::rc::Rc::default(),
        },
        Some(directory.path()),
    );
    let refused = refused.err();
    assert!(refused.is_some());
    for (service, user, confdir) in [
        ("a\0b", None, None),
        ("atomos-test", Some("a\0b"), None),
        ("atomos-test", None, Some(Path::new("/a\0b"))),
    ] {
        let started = Pam::start(
            service,
            user,
            Recorded {
                answer: None,
                asked: std::rc::Rc::default(),
            },
            confdir,
        );
        assert_eq!(started.err(), Some(Status::BAD_ITEM));
    }
}

/// PAM's fallback service as every image that carries Linux-PAM has it
/// (roadmap M4.353): the stack the memory module lays at
/// `/etc/pam.d/other`, from the one place it is written.
const FALLBACK: &str = include_str!("../../atomos-config/data/pam.d/other");

/// A test's PAM configuration directory holding `other`'s stack,
/// `fallback`, and the service `atomos-test`'s, `own`, where there is one.
fn beside_the_fallback(fallback: &str, own: Option<&str>) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory");
    std::fs::write(directory.path().join("other"), fallback).expect("the fallback");
    if let Some(own) = own {
        std::fs::write(directory.path().join("atomos-test"), own).expect("the stack");
    }
    directory
}

/// A service without a stack of its own is refused by the image's
/// fallback at both facilities the binding calls -- authentication and
/// the account -- and a service with its own is not: the fallback is read
/// for the one and never for the other.
///
/// Verifies: REQ-LOGIN-192. Technique: equivalence partitioning of the
/// directory a transaction reads -- the image's fallback alone, a
/// fallback that permits alone (the control: the service read as
/// `other`), and the image's fallback beside the service's own stack.
/// Oracle: pam.d(5) (the fallback read for a service without a stack) and
/// `pam_deny(8)`, whose `auth` and `account` answer `PAM_AUTH_ERR`.
#[test]
fn a_service_without_a_stack_is_refused_by_the_fallback_and_one_with_its_own_is_not() {
    let refusing = beside_the_fallback(FALLBACK, None);
    let (mut pam, asked) = started(refusing.path(), Some("alice"), Some("right"));
    assert_eq!(pam.authenticate(Flags::empty()), Err(Status::AUTH_ERR));
    assert_eq!(pam.acct_mgmt(Flags::empty()), Err(Status::AUTH_ERR));
    // Refused without a word asked: no module of the fallback converses.
    assert!(asked.borrow().is_empty());
    let permitting = beside_the_fallback(
        "auth required pam_permit.so\naccount required pam_permit.so\n",
        None,
    );
    let (mut pam, _) = started(permitting.path(), Some("alice"), Some("right"));
    assert_eq!(pam.authenticate(Flags::empty()), Ok(()));
    assert_eq!(pam.acct_mgmt(Flags::empty()), Ok(()));
    let own = beside_the_fallback(
        FALLBACK,
        Some("auth required pam_permit.so\naccount required pam_permit.so\n"),
    );
    let (mut pam, _) = started(own.path(), Some("alice"), Some("right"));
    assert_eq!(pam.authenticate(Flags::empty()), Ok(()));
    assert_eq!(pam.acct_mgmt(Flags::empty()), Ok(()));
}
