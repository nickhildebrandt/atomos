// SPDX-License-Identifier: GPL-3.0-or-later

//! A request polkitd makes of the agent: `BeginAuthentication`'s arguments
//! (`org.freedesktop.PolicyKit1.AuthenticationAgent`), bounded and judged
//! before anything of it is shown or written to the helper.
//!
//! The program answers polkitd alone -- the connection that took its
//! registration, running as polkitd's own account (`polkitd`, not root);
//! still, what a request carries is shown on the screen and written to
//! the helper, so it is held to bounds no real request comes near: an
//! action, its message and icon, at most [`DETAILS_LIMIT`] details and
//! [`IDENTITY_LIMIT`] identities. A request no identity of which is a user's is refused:
//! there is no one to authenticate as.
//!
//! The process the request is for -- the subject -- is said by polkitd in
//! the detail `polkit.subject-pid`, which polkitd adds to every request
//! for a process (`add_pid`, `polkitbackendinteractiveauthority.c`). A
//! request for a session, which carries none, cannot be placed, and the
//! agent refuses it ([`Request::subject`], decision 0244).

use crate::helper::Unwritable;

/// The longest action identifier, message, icon name, detail key or
/// detail value, in bytes.
pub const TEXT_LIMIT: usize = 4096;

/// The most details a request may carry.
pub const DETAILS_LIMIT: usize = 64;

/// The most identities a request may offer.
pub const IDENTITY_LIMIT: usize = 1024;

/// The detail polkitd names the subject's process by.
pub const SUBJECT_PID: &str = "polkit.subject-pid";

/// A request, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The action asked for, `org.freedesktop.udisks2.filesystem-mount`.
    pub action: String,
    /// What polkitd says the action is, in the agent's language.
    pub message: String,
    /// The icon polkitd names for it, often empty.
    pub icon: String,
    /// The details, in the order polkitd gave them.
    pub details: Vec<(String, String)>,
    /// The cookie that names the request to polkitd and to the helper.
    pub cookie: String,
    /// The users who may authenticate, by user ID, each once, in the order
    /// offered.
    pub users: Vec<u32>,
}

/// Why a request is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A text longer than [`TEXT_LIMIT`].
    #[error("the request's {0} is longer than {TEXT_LIMIT} bytes")]
    TooLong(&'static str),
    /// More details than [`DETAILS_LIMIT`].
    #[error("the request carries more than {DETAILS_LIMIT} details")]
    TooManyDetails,
    /// More identities than [`IDENTITY_LIMIT`].
    #[error("the request offers more than {IDENTITY_LIMIT} identities")]
    TooManyIdentities,
    /// A cookie the helper could not be given.
    #[error("the request's cookie cannot be given to the authentication helper")]
    Cookie(#[source] Unwritable),
    /// No identity of a user.
    #[error("the request offers no user to authenticate as")]
    NoUser,
}

impl Request {
    /// The request of `BeginAuthentication`'s arguments, an identity being
    /// a user's ID where it is a `unix-user`, and none where it is of
    /// another kind.
    ///
    /// # Errors
    ///
    /// [`Refusal`] for a request past a bound, with a cookie the helper
    /// cannot be given, or with no user to authenticate as.
    pub fn judged(
        action: String,
        message: String,
        icon: String,
        details: Vec<(String, String)>,
        cookie: String,
        identities: &[Option<u32>],
    ) -> Result<Self, Refusal> {
        for (what, text) in [("action", &action), ("message", &message), ("icon", &icon)] {
            bounded(what, text)?;
        }
        if details.len() > DETAILS_LIMIT {
            return Err(Refusal::TooManyDetails);
        }
        for (key, value) in &details {
            bounded("detail", key)?;
            bounded("detail", value)?;
        }
        if identities.len() > IDENTITY_LIMIT {
            return Err(Refusal::TooManyIdentities);
        }
        // The cookie is the helper's second line: judged as it will be
        // written, so that a request the helper could not be given is
        // refused before it is shown.
        crate::helper::opening("-", &cookie).map_err(Refusal::Cookie)?;
        let mut users = Vec::new();
        for uid in identities.iter().flatten() {
            if !users.contains(uid) {
                users.push(*uid);
            }
        }
        if users.is_empty() {
            return Err(Refusal::NoUser);
        }
        Ok(Self {
            action,
            message,
            icon,
            details,
            cookie,
            users,
        })
    }

    /// The process the request is for, as polkitd names it: a decimal
    /// process ID above zero in [`SUBJECT_PID`], or none.
    #[must_use]
    pub fn subject(&self) -> Option<u32> {
        let (_, pid) = self.details.iter().find(|(key, _)| key == SUBJECT_PID)?;
        if !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        pid.parse().ok().filter(|pid| *pid > 0)
    }
}

/// `text`, where it is no longer than [`TEXT_LIMIT`].
fn bounded(what: &'static str, text: &str) -> Result<(), Refusal> {
    if text.len() > TEXT_LIMIT {
        Err(Refusal::TooLong(what))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{DETAILS_LIMIT, IDENTITY_LIMIT, Refusal, Request, SUBJECT_PID, TEXT_LIMIT};
    use crate::helper::Unwritable;

    fn request(
        details: Vec<(String, String)>,
        cookie: &str,
        identities: &[Option<u32>],
    ) -> Result<Request, Refusal> {
        Request::judged(
            "org.freedesktop.udisks2.filesystem-mount".to_owned(),
            "Authentication is required to mount the file system".to_owned(),
            "drive-removable-media".to_owned(),
            details,
            cookie.to_owned(),
            identities,
        )
    }

    fn subject(pid: &str) -> Vec<(String, String)> {
        vec![
            ("polkit.caller-pid".to_owned(), "1".to_owned()),
            (SUBJECT_PID.to_owned(), pid.to_owned()),
        ]
    }

    /// Verifies: REQ-LOGIN-87. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_keeps_its_users_once_each_in_their_order() {
        let judged = request(
            subject("4242"),
            "3-abc-1",
            &[Some(1000), None, Some(0), Some(1000)],
        )
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(judged.users, [1000, 0]);
        assert_eq!(judged.cookie, "3-abc-1");
        assert_eq!(judged.subject(), Some(4242));
    }

    /// Verifies: REQ-LOGIN-87. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_with_no_user_is_refused() {
        assert_eq!(
            request(Vec::new(), "c", &[None, None]),
            Err(Refusal::NoUser)
        );
        assert_eq!(request(Vec::new(), "c", &[]), Err(Refusal::NoUser));
    }

    #[test]
    fn a_cookie_the_helper_cannot_be_given_is_refused() {
        assert_eq!(
            request(Vec::new(), "", &[Some(1000)]),
            Err(Refusal::Cookie(Unwritable::Empty))
        );
        assert_eq!(
            request(Vec::new(), "c\nroot", &[Some(1000)]),
            Err(Refusal::Cookie(Unwritable::Break))
        );
    }

    /// Verifies: REQ-LOGIN-87. Technique: boundary. Oracle: specification (64 details,
    /// 1024 identities, 4096 bytes).
    #[test]
    fn every_bound_holds_at_its_edge() {
        let long = "a".repeat(TEXT_LIMIT + 1);
        let within = "a".repeat(TEXT_LIMIT);
        for (index, what) in ["action", "message", "icon"].into_iter().enumerate() {
            let mut texts = [within.clone(), within.clone(), within.clone()];
            assert!(
                Request::judged(
                    texts[0].clone(),
                    texts[1].clone(),
                    texts[2].clone(),
                    Vec::new(),
                    "c".to_owned(),
                    &[Some(1)]
                )
                .is_ok()
            );
            texts[index].clone_from(&long);
            let [action, message, icon] = texts;
            assert_eq!(
                Request::judged(
                    action,
                    message,
                    icon,
                    Vec::new(),
                    "c".to_owned(),
                    &[Some(1)]
                ),
                Err(Refusal::TooLong(what))
            );
        }
        let details = |count: usize| {
            (0..count)
                .map(|index| (index.to_string(), String::new()))
                .collect::<Vec<_>>()
        };
        assert!(request(details(DETAILS_LIMIT), "c", &[Some(1)]).is_ok());
        assert_eq!(
            request(details(DETAILS_LIMIT + 1), "c", &[Some(1)]),
            Err(Refusal::TooManyDetails)
        );
        assert_eq!(
            request(vec![(long.clone(), String::new())], "c", &[Some(1)]),
            Err(Refusal::TooLong("detail"))
        );
        assert_eq!(
            request(vec![(String::new(), long)], "c", &[Some(1)]),
            Err(Refusal::TooLong("detail"))
        );
        assert!(request(Vec::new(), "c", &vec![Some(1); IDENTITY_LIMIT]).is_ok());
        assert_eq!(
            request(Vec::new(), "c", &vec![Some(1); IDENTITY_LIMIT + 1]),
            Err(Refusal::TooManyIdentities)
        );
    }

    /// Verifies: REQ-LOGIN-82. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_subject_is_a_decimal_process_above_zero() {
        for refused in ["", "0", "-1", "+5", "12a", " 12", "4294967296"] {
            let judged = request(subject(refused), "c", &[Some(1)])
                .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
            assert_eq!(judged.subject(), None, "{refused:?}");
        }
        let judged = request(Vec::new(), "c", &[Some(1)])
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(judged.subject(), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-LOGIN-87. Technique: property. Oracle: invariant.
        #[test]
        fn a_request_is_judged_without_a_panic(
            cookie in "\\PC{0,40}",
            pid in "\\PC{0,12}",
            identities in proptest::collection::vec(proptest::option::of(any::<u32>()), 0..8),
        ) {
            if let Ok(judged) = request(subject(&pid), &cookie, &identities) {
                prop_assert!(!judged.users.is_empty());
                prop_assert!(!judged.cookie.contains('\n'));
                if let Some(subject) = judged.subject() {
                    prop_assert_eq!(pid.parse::<u32>(), Ok(subject));
                }
            }
        }
    }
}
