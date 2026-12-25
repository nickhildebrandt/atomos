// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `users` block.
//!
//! The positive claims are that the account exists, that something can run as
//! it, that what runs as it is in the groups it was given, that it carries
//! the keys it was given, that an id written for it is its id, and that a
//! person has a range of subordinate ids.
//! The negative one matters more: that the account **cannot** be logged
//! into with a password. Section 20 says key pairs only,
//! and a claim that is never checked from that side is how a forgotten
//! password hash survives into production.
//!
//! Levels: what a process running as the account is (`runuser … id`) is the
//! kernel's answer, level three. The rest is the account database's: whether a
//! password is refused is asked of it, because asking the running system
//! would need a password to try -- a stop-short, written down here.

use super::{Breaker, Check, Expectation, Level, Origin, answers, quoted};
use crate::schema::User;

/// What every account claims, and what a service account and a key add.
pub(super) fn derive(users: &[User]) -> Vec<Expectation> {
    let mut out = Vec::new();

    for user in users {
        let name = &user.name.value;
        let origin = Origin::declared("users.name", user.name.defined.line());

        out.push(Expectation {
            breaker: accounts(&removed(name)),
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
            breaker: accounts(&format!(
                "usermod -s {} {}",
                if user.is_a_service() {
                    "/bin/sh"
                } else {
                    crate::schema::NOLOGIN
                },
                quoted(name)
            )),
            id: format!("users:shell/{name}"),
            level: Level::Two,
            origin: if user.is_a_service() {
                Origin::declared("users.service", user.service.defined.line())
            } else {
                Origin::written("users.shell", user.shell.as_ref().map(|s| s.defined.line()))
            },
            check: Check::CommandOutputContains {
                argv: vec!["getent".to_owned(), "passwd".to_owned(), name.clone()],
                needle: user.login_shell().to_owned(),
            },
        });

        // A written id is a fact: the number the account's files on a pool
        // or a mounted home carry (Q-125), so the account has it, as the
        // kernel says it -- not another one an account the image had moved
        // it to. Broken by the account's line given another.
        if let Some(uid) = &user.uid {
            out.push(Expectation {
                breaker: accounts(&with_field(name, 3, &(uid.value ^ 1).to_string())),
                id: format!("users:id/{name}"),
                level: Level::Two,
                origin: Origin::declared("users.uid", uid.defined.line()),
                check: answers(&format!("id -u {}", quoted(name)), &uid.value.to_string()),
            });
        }

        // And what a service user is: a system account with a group of its own
        // and nowhere to live. Asked of the running machine, because the six
        // things the marker decides are worth nothing if one of them was quietly
        // not applied.
        if user.is_a_service() {
            let origin = Origin::declared("users.service", user.service.defined.line());
            out.push(Expectation {
                breaker: accounts(&with_field(name, 3, "4242")),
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
                breaker: accounts(&with_field(name, 6, "/broken")),
                id: format!("users:service_home/{name}"),
                level: Level::Two,
                origin,
                check: Check::CommandOutputContains {
                    argv: vec!["getent".to_owned(), "passwd".to_owned(), name.clone()],
                    needle: "/nonexistent".to_owned(),
                },
            });
        }

        // The negative claim, asked from its positive side: the shadow
        // file's entry is locked. A hash is a way in, and so is an empty
        // field -- through which a login with no password at all gets in.
        out.push(Expectation {
            breaker: accounts(&format!("usermod -p broken {}", quoted(name))),
            id: format!("users:no_password/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::PasswordLocked {
                account: name.clone(),
            },
        });

        out.extend(as_a_process(user, &origin));
    }
    out.extend(subordinate_ranges(users));

    out
}

/// What a person's range of subordinate ids is, in both files (Q-575: a
/// user namespace of the person's own maps it): the range the
/// person's entry gives ([`crate::accounts::subordinate`]), broken by
/// taking the person's line out of the user ids' file.
fn subordinate_ranges(users: &[User]) -> Vec<Expectation> {
    users
        .iter()
        .filter_map(|user| {
            let name = &user.name.value;
            let range = crate::accounts::subordinate(user)?;
            let line = format!("{name}:{}:{}", range.start, range.len());
            let (uids, gids) = (
                crate::accounts::SUBORDINATE_UIDS,
                crate::accounts::SUBORDINATE_GIDS,
            );
            Some(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "cp -p {uids} /run/atomos-broken-subuid && sed -i '/^{name}:/d' {uids}"
                    ),
                    mends: format!("mv /run/atomos-broken-subuid {uids}"),
                },
                id: format!("users:subordinate/{name}"),
                level: Level::Two,
                origin: Origin::declared("users.name", user.name.defined.line()),
                check: Check::CommandSucceeds {
                    argv: shell(&format!(
                        "grep -qx '{line}' {uids} && grep -qx '{line}' {gids}"
                    )),
                },
            })
        })
        .collect()
}

/// What a process running as the account is: the kernel's answer (level
/// three) -- that one can be started as it, and the groups it is in, each as a
/// whole word.
fn as_a_process(user: &User, origin: &Origin) -> Vec<Expectation> {
    let name = &user.name.value;
    let mut out = vec![Expectation {
        breaker: accounts(&removed(name)),
        id: format!("users:runs_as/{name}"),
        level: Level::Three,
        origin: origin.clone(),
        check: Check::CommandSucceeds {
            argv: shell(&format!(
                "test \"$(runuser -u {name} -- id -un)\" = '{name}'"
            )),
        },
    }];
    // `id -nG` always lists the account's own group, so `adm` would have been
    // found in `admin`.
    for group in &user.groups {
        out.push(Expectation {
            breaker: accounts(&without_member(name, &group.value)),
            id: format!("users:group/{name}/{}", group.value),
            level: Level::Three,
            origin: Origin::declared("users.groups", group.defined.line()),
            check: Check::CommandSucceeds {
                argv: shell(&format!(
                    "groups=$(runuser -u {name} -- id -nG) && printf '%s\\n' $groups \\
                     | grep -qx '{}'",
                    group.value
                )),
            },
        });
    }
    out
}

/// The account gone from the files that say it exists -- written there
/// rather than by `userdel`, which refuses an account a process runs as.
fn removed(name: &str) -> String {
    format!("sed -i '/^{name}:/d' /etc/passwd /etc/shadow")
}

/// The account's line in `/etc/passwd` with field `field` -- counted from
/// one, as `awk` counts -- changed to `value`: written there rather than by
/// `usermod`, which refuses an account a process runs as.
fn with_field(name: &str, field: usize, value: &str) -> String {
    format!(
        "awk -F: -v OFS=: '$1 == \"{name}\" {{ ${field} = \"{value}\" }} {{ print }}' \
         /etc/passwd > /run/atomos-broken-edit && cat /run/atomos-broken-edit > /etc/passwd && rm \
         /run/atomos-broken-edit"
    )
}

/// `name` taken out of the members of `group` in `/etc/group` -- written
/// there, as [`with_field`] writes `/etc/passwd`: the program that edits a
/// group's members, `gpasswd`, is set-user-ID and on no image (decision
/// 0325).
fn without_member(name: &str, group: &str) -> String {
    format!(
        "awk -F: -v OFS=: '$1 == \"{group}\" {{ count = split($4, members, \",\"); $4 = \"\"; \
         for (at = 1; at <= count; at++) if (members[at] != \"{name}\") $4 = $4 ($4 == \"\" ? \
         \"\" : \",\") members[at] }} {{ print }}' /etc/group > /run/atomos-broken-edit && cat \
         /run/atomos-broken-edit > /etc/group && rm /run/atomos-broken-edit"
    )
}

/// A breaker that changes the account database with `command`, and puts the
/// database back as it was (Q-230).
fn accounts(command: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!(
            "for file in passwd shadow group gshadow; do cp -p /etc/$file \
             /run/atomos-broken-$file; done && {command}"
        ),
        mends: "for file in passwd shadow group gshadow; do mv /run/atomos-broken-$file \
                /etc/$file; done"
            .to_owned(),
    }
}

/// A script, for a claim whose answer is its yes or no. The names put into one
/// are held to a login name's characters.
fn shell(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}
