// SPDX-License-Identifier: Apache-2.0

//! The login's own rules of a finished image, which [`super::fit_to_ship`]
//! asks: the login screen's session logs nobody in
//! ([`the_login_screen_s_logs_nobody_in`]), and the login daemon's PAM
//! service (acts-r33, the coordinator's ruling on tpmtransport,
//! 2027-01-01): an image that starts or activates the daemon carries its
//! service, and that service ends every facility in `pam_deny`
//! ([`the_login_daemon_s_pam_service_ends_in_pam_deny`]).

use atomos_config::expectations::{GREETER_SESSION_CLASS, GREETER_SESSION_RUNS, LOGIN_UNIT};
use atomos_modulekit::rootfs::{Content, Rootfs};

use super::{Carries, accounts};
use crate::units::{Loaded, sections, services};

/// What a shell of no login is: an account whose shell is one of these
/// runs no command a person types (nologin(8), false(1)).
const NO_SHELL: &[&str] = &[
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
];

/// The login screen's session, held to what makes it log nobody in (the
/// coordinator's ruling of 2026-12-27 on D-20261226-1715): a session of
/// logind's greeter class ([`GREETER_SESSION_CLASS`]); running the
/// compositor in greeter mode and nothing else ([`GREETER_SESSION_RUNS`]),
/// which serves the login screen's unit alone; as an account of its own,
/// not root's, whose shell is none ([`NO_SHELL`]); through a PAM service
/// that authenticates nobody -- no `auth` line and nothing included, so
/// the login daemon alone authenticates. That no getty or login holds a
/// console beside it is [`super::every_console_is_declared`]'s own rule.
/// [`super::every_console_is_declared`] asks it of the one session of the
/// greeter's kind among the units that hold a terminal.
pub(super) fn the_login_screen_s_logs_nobody_in(
    image: &Rootfs,
    unit: &Loaded,
) -> Result<(), Carries> {
    let refused = |why: String| {
        Err(Carries::GreeterLogsIn {
            unit: unit.path.clone(),
            why,
        })
    };
    let class = format!("XDG_SESSION_CLASS={GREETER_SESSION_CLASS}");
    if !unit.service.listed("Environment").contains(&class) {
        return refused(format!(
            "its session is not said to be of the class {class}"
        ));
    }
    let runs = unit.service.listed("ExecStart");
    if runs != GREETER_SESSION_RUNS {
        return refused(format!(
            "it runs {runs:?}, not {GREETER_SESSION_RUNS:?} alone"
        ));
    }
    let user = unit.service.last("User").unwrap_or("root").trim();
    let accounts = accounts(image)?;
    match accounts.user(user).map(|entry| (entry.uid, entry.shell)) {
        Some((uid, shell)) if uid != 0 && NO_SHELL.contains(&shell) => {}
        Some((uid, shell)) => {
            return refused(format!(
                "its account {user}, id {uid}, has the shell {shell:?}: it must be an account of \
                 its own, not root's, with none"
            ));
        }
        None => return refused(format!("its account {user} is not in /etc/passwd")),
    }
    let service = unit.service.last("PAMName").unwrap_or_default().trim();
    let path = format!("etc/pam.d/{service}");
    let Some(Content::File(contents)) = image.entries().get(&path).map(|entry| &entry.content)
    else {
        return refused(format!("its PAM service /{path} is no file"));
    };
    let text = String::from_utf8_lossy(contents);
    if let Some(line) = text.lines().map(str::trim).find(|line| {
        let first = line.split_whitespace().next().unwrap_or_default();
        first.trim_start_matches('-') == "auth" || first.starts_with('@')
    }) {
        return refused(format!(
            "its PAM service /{path} says {line:?}: it may authenticate nobody, the login \
             daemon alone does"
        ));
    }
    Ok(())
}

/// The daemon's PAM service, as the image keys it: the service
/// `atomos_login::authentication::SERVICE` names, which the desktop module
/// lays (`atomos_modules::desktop::PAM_SERVICES`).
const SERVICE: &str = "etc/pam.d/atomos-login";

/// PAM's four facilities (pam.conf(5)): the two the daemon calls, `auth`
/// and `account`, and the two it never calls, which Linux-PAM would take
/// from `other` where the service's file lacked them
/// (`libpam/pam_dispatch.c`).
const FACILITIES: [&str; 4] = ["auth", "account", "password", "session"];

/// What of the login daemon's PAM service is missing, takes lines of
/// another file, lets an empty password pass, or does not end a stack in
/// `pam_deny`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PamFault {
    /// The image carries no file at the service's place.
    #[error(
        "is no file, while {} is started: Linux-PAM answers for the daemon by `other`",
        LOGIN_UNIT
    )]
    NoFile,

    /// A line takes another file's lines in.
    #[error("says {line:?}: it includes another file, whose lines are not the daemon's")]
    Includes {
        /// The line, its words joined by a space.
        line: String,
    },

    /// A line lets an empty password field pass.
    #[error("says {line:?}: an account whose password field is empty would sign in")]
    NullOk {
        /// The line, its words joined by a space.
        line: String,
    },

    /// A facility has no stack in the file.
    #[error("has no `{facility}` stack, which Linux-PAM then takes from `other`")]
    NoStack {
        /// The facility, one of [`FACILITIES`].
        facility: &'static str,
    },

    /// A facility's stack ends in another line than a required `pam_deny`.
    #[error("ends its `{facility}` stack in {line:?}, not in `{facility} required pam_deny.so`")]
    EndsElsewhere {
        /// The facility, one of [`FACILITIES`].
        facility: &'static str,
        /// Its stack's last line, its words joined by a space.
        line: String,
    },
}

/// The login daemon's PAM service, alone: on an image whose units start
/// the daemon's unit ([`LOGIN_UNIT`]) or a socket of theirs activates it,
/// `/etc/pam.d/atomos-login` is a file; each of PAM's facilities
/// ([`FACILITIES`]) has a stack there, which ends in `pam_deny` -- a line
/// lost or a module unloaded ends in a refusal, never in a pass, and none
/// falls back to `other`, which `@include`s Debian's `common-auth` and its
/// `nullok`; and it includes nothing (`@include`, `include`, `substack`)
/// and says no `nullok`, so that an account whose password field is empty
/// signs nobody in.
///
/// Verifies: REQ-LOGIN-35 (the daemon's own stack includes nothing) and
/// acts-r33's stack, class C: the build refuses to make an image whose
/// daemon judges passwords by another stack.
///
/// # Errors
///
/// [`Carries::DaemonPam`], with the [`PamFault`] of the service.
pub fn the_login_daemon_s_pam_service_ends_in_pam_deny(image: &Rootfs) -> Result<(), Carries> {
    let started = services(image).iter().any(|unit| unit.name() == LOGIN_UNIT);
    let activated = sections(image, "socket", "Socket")
        .iter()
        .any(|(name, socket)| {
            socket.last("Service").map(str::trim) == Some(LOGIN_UNIT)
                || name.strip_suffix(".socket") == LOGIN_UNIT.strip_suffix(".service")
        });
    if !started && !activated {
        return Ok(());
    }
    let judgement = match image.entries().get(SERVICE).map(|entry| &entry.content) {
        Some(Content::File(contents)) => judged(&String::from_utf8_lossy(contents)),
        _ => Err(PamFault::NoFile),
    };
    judgement.map_err(|why| Carries::DaemonPam {
        service: format!("/{SERVICE}"),
        why,
    })
}

/// What is wrong with `text`, a PAM service's file, against the daemon's
/// rule: a line that includes another file or says `nullok`, or a facility
/// whose stack is missing or ends in another module than `pam_deny`.
fn judged(text: &str) -> Result<(), PamFault> {
    let lines: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|words| !words.is_empty())
        .collect();
    if let Some(words) = lines.iter().find(|words| {
        first(words).starts_with('@')
            || words
                .get(1)
                .is_some_and(|control| matches!(*control, "include" | "substack"))
    }) {
        return Err(PamFault::Includes {
            line: words.join(" "),
        });
    }
    if let Some(words) = lines
        .iter()
        .find(|words| words.iter().any(|word| word.starts_with("nullok")))
    {
        return Err(PamFault::NullOk {
            line: words.join(" "),
        });
    }
    for facility in FACILITIES {
        let last = lines
            .iter()
            .rev()
            .find(|words| first(words).trim_start_matches('-') == facility);
        let Some(last) = last else {
            return Err(PamFault::NoStack { facility });
        };
        if !ends_in_pam_deny(last) {
            return Err(PamFault::EndsElsewhere {
                facility,
                line: last.join(" "),
            });
        }
    }
    Ok(())
}

/// The first word of `words`, a line of a PAM service: its facility, or
/// an `@include`.
fn first<'a>(words: &[&'a str]) -> &'a str {
    words.first().copied().unwrap_or_default()
}

/// Whether `words`, a line of a PAM service, is `pam_deny` required: its
/// control `required` or `requisite`, its module `pam_deny.so` by its
/// name or by a path, and not optional (`-`).
fn ends_in_pam_deny(words: &[&str]) -> bool {
    let [facility, control, module, ..] = words else {
        return false;
    };
    !facility.starts_with('-')
        && matches!(*control, "required" | "requisite")
        && module.rsplit('/').next() == Some("pam_deny.so")
}

#[cfg(test)]
mod tests {
    use super::{PamFault, judged};

    /// Verifies: REQ-LOGIN-35. Technique: equivalence partitioning of a
    /// service's text -- the desktop module's stack, and each way it could
    /// let a pass through: a facility missing, one ending in `pam_unix`, in
    /// an optional `pam_deny`, or in `pam_deny` sufficient, an `@include`,
    /// an `include` control, a `substack`, `nullok`, `nullok_secure`, a
    /// comment that names `pam_deny` alone. Oracle: pam.conf(5).
    #[test]
    fn a_service_holds_only_where_every_facility_ends_in_pam_deny_and_nothing_is_included() {
        let module = "auth      [success=done default=die]  pam_unix.so\n\
                      auth      required                    pam_deny.so\n\
                      account   [success=done default=die]  pam_unix.so\n\
                      account   required                    pam_deny.so\n\
                      password  required                    pam_deny.so\n\
                      session   required                    pam_deny.so\n";
        assert_eq!(judged(module), Ok(()));
        let by_path = module.replace(
            "session   required                    pam_deny.so",
            "session requisite /usr/lib/x86_64-linux-gnu/security/pam_deny.so",
        );
        assert_eq!(judged(&by_path), Ok(()));
        let session = "session   required                    pam_deny.so\n";
        let ends = |line: &str| PamFault::EndsElsewhere {
            facility: "session",
            line: line.to_owned(),
        };
        let includes = |line: &str| PamFault::Includes {
            line: line.to_owned(),
        };
        for (text, fault) in [
            (
                module.replace(session, ""),
                PamFault::NoStack {
                    facility: "session",
                },
            ),
            (
                module.replace(session, "session required pam_unix.so\n"),
                ends("session required pam_unix.so"),
            ),
            (
                module.replace(session, "-session required pam_deny.so\n"),
                ends("-session required pam_deny.so"),
            ),
            (
                module.replace(session, "session sufficient pam_deny.so\n"),
                ends("session sufficient pam_deny.so"),
            ),
            (
                module.replace(session, "session required pam_unix.so # pam_deny.so\n"),
                ends("session required pam_unix.so"),
            ),
            (
                format!("@include common-auth\n{module}"),
                includes("@include common-auth"),
            ),
            (
                format!("auth include common-auth\n{module}"),
                includes("auth include common-auth"),
            ),
            (
                format!("auth substack common-auth\n{module}"),
                includes("auth substack common-auth"),
            ),
            (
                module.replace(
                    "default=die]  pam_unix.so",
                    "default=die]  pam_unix.so nullok",
                ),
                PamFault::NullOk {
                    line: "auth [success=done default=die] pam_unix.so nullok".to_owned(),
                },
            ),
            (
                format!("auth sufficient pam_unix.so nullok_secure\n{module}"),
                PamFault::NullOk {
                    line: "auth sufficient pam_unix.so nullok_secure".to_owned(),
                },
            ),
        ] {
            assert_eq!(judged(&text), Err(fault), "{text}");
        }
    }
}
