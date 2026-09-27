// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `users` block.
//!
//! The positive claims are that the account exists, is in the groups it was
//! given, and carries the keys it was given. The negative one matters more:
//! that the account **cannot** be logged into with a password. Section 20 says
//! key pairs only, and a claim that is never checked from that side is how a
//! forgotten password hash survives into production.

use super::{Check, Expectation, Level, Origin};
use crate::schema::User;

/// Every account makes four claims.
pub(super) fn derive(users: &[User]) -> Vec<Expectation> {
    let mut out = Vec::new();

    for user in users {
        let name = &user.name.value;
        let origin = Origin::declared("users.name", user.name.defined.line());

        out.push(Expectation {
            id: format!("users:exists/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: vec!["getent".to_owned(), "passwd".to_owned(), name.clone()],
                needle: format!("{name}:"),
            },
        });

        // The shell claim points at the shell, not at the account: a wrong
        // shell is a problem with that line, and a defaulted one was never
        // written on any line at all.
        //
        // A service user's shell is not a choice at all, so its claim is the
        // opposite one: the account refuses a login (§12b).
        out.push(Expectation {
            id: format!("users:shell/{name}"),
            level: Level::Two,
            origin: if user.is_a_service() {
                Origin::declared("users.service", user.service.defined.line())
            } else {
                user.shell.as_ref().map_or_else(
                    || Origin::defaulted("users.shell"),
                    |s| Origin::declared("users.shell", s.defined.line()),
                )
            },
            check: Check::CommandOutputContains {
                argv: vec!["getent".to_owned(), "passwd".to_owned(), name.clone()],
                needle: if user.is_a_service() {
                    "/usr/sbin/nologin".to_owned()
                } else {
                    user.shell_or_default().to_owned()
                },
            },
        });

        // And what a service user is: a system account with a group of its own
        // and nowhere to live. Asked of the running machine, because the six
        // things the marker decides are worth nothing if one of them was quietly
        // not applied.
        if user.is_a_service() {
            let origin = Origin::declared("users.service", user.service.defined.line());
            out.push(Expectation {
                id: format!("users:service_id/{name}"),
                level: Level::Two,
                origin: origin.clone(),
                check: Check::CommandOutputContains {
                    // The system range, which is what `adduser --system` uses and
                    // what tells a service account from a person's at a glance.
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!("id -u {name} | awk '$1 < 1000 {{ print \"system\" }}'"),
                    ],
                    needle: "system".to_owned(),
                },
            });
            out.push(Expectation {
                id: format!("users:service_home/{name}"),
                level: Level::Two,
                origin,
                check: Check::CommandOutputContains {
                    argv: vec!["getent".to_owned(), "passwd".to_owned(), name.clone()],
                    needle: "/nonexistent".to_owned(),
                },
            });
        }

        // The negative claim. `passwd -S` prints L for a locked account; an
        // account with a usable password prints P, and that is a way in that
        // nobody declared.
        out.push(Expectation {
            id: format!("users:no_password/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputExcludes {
                argv: vec!["passwd".to_owned(), "-S".to_owned(), name.clone()],
                needle: format!("{name} P "),
            },
        });

        for group in &user.groups {
            out.push(Expectation {
                id: format!("users:group/{name}/{}", group.value),
                level: Level::Three,
                origin: Origin::declared("users.groups", group.defined.line()),
                check: Check::CommandOutputContains {
                    argv: vec!["id".to_owned(), "-nG".to_owned(), name.clone()],
                    needle: group.value.clone(),
                },
            });
        }

        for (index, key) in user.ssh_keys.iter().enumerate() {
            out.push(Expectation {
                id: format!("users:ssh_key/{name}/{index}"),
                level: Level::One,
                origin: Origin::declared("users.ssh_keys", key.defined.line()),
                check: Check::FileContains {
                    path: format!("/home/{name}/.ssh/authorized_keys"),
                    // The body alone: the comment at the end of a key line is
                    // free text that no part of the system depends on.
                    needle: key_body(&key.value),
                },
            });
        }
    }

    out
}

/// The base64 body, which is the part that actually authenticates.
fn key_body(key: &str) -> String {
    key.split_whitespace().nth(1).unwrap_or(key).to_owned()
}
