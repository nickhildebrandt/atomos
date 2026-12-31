// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `users` block.
//!
//! The positive claims are that the account exists, that something can run as
//! it, that what runs as it is in the groups it was given, that it carries
//! the keys it was given, that an id written for it is its id, and that a
//! person has a range of subordinate ids. The negative one matters more:
//! that the account **cannot** be logged into with a password. Section 20
//! says key pairs only,
//! and a claim that is never checked from that side is how a forgotten
//! password hash survives into production.
//!
//! Levels: what a process running as the account is (`runuser … id`) is the
//! kernel's answer, level three. The rest is the account database's: whether a
//! password is refused is asked of it, because asking the running system
//! would need a password to try -- a stop-short, written down here.

use super::{AccountChange, Breaker, Check, Expectation, Level, Origin, answers, quoted};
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
            breaker: changed(
                name,
                AccountChange::Shell(
                    if user.is_a_service() {
                        "/bin/sh"
                    } else {
                        crate::schema::NOLOGIN
                    }
                    .to_owned(),
                ),
            ),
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
        // or a mount carry (Q-125), so the account has it, as the
        // kernel says it -- not another one an account the image had moved
        // it to. Broken by the account's line given another.
        if let Some(uid) = &user.uid {
            out.push(Expectation {
                breaker: changed(name, AccountChange::Uid(uid.value ^ 1)),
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
                breaker: changed(name, AccountChange::Uid(4242)),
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
                breaker: changed(name, AccountChange::Home("/broken".to_owned())),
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
            breaker: changed(name, AccountChange::Password("broken".to_owned())),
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
/// person's name leads to ([`crate::accounts::subordinates`]), broken by
/// taking the person's line out of the user ids' file.
fn subordinate_ranges(users: &[User]) -> Vec<Expectation> {
    let ranges = crate::accounts::subordinates(users);
    users
        .iter()
        .filter_map(|user| {
            let name = &user.name.value;
            let range = ranges.get(name)?;
            let line = atomos_accounts::subid::Range {
                owner: name,
                first: u64::from(range.start),
                count: u64::from(range.end - range.start),
            }
            .to_string();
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
    // The machine's own disks are held by its rights, never by leaving a
    // program out (decision 0300, point 4 as amended 2026-12-28): their
    // nodes are root's and the `disk` group's, and nothing an account runs
    // raises a privilege (decision 0325), so the kernel refuses whatever a
    // process of the account opens them with -- util-linux's fdisk, sfdisk
    // and wipefs alike. An account the configuration gives `disk` is given
    // the disks on purpose, and claims no refusal.
    if !user.groups.iter().any(|group| group.value == DISK_GROUP) {
        out.push(Expectation {
            breaker: accounts(&with_member(name, DISK_GROUP)),
            id: format!("users:disks_refused/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: shell(&disks_refused(name)),
            },
        });
    }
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

/// The group whose members the kernel lets open the machine's disks: udev
/// gives every disk's node and its partitions' to root and this group,
/// readable and writable by both alone.
const DISK_GROUP: &str = "disk";

/// Whether a process running as `name` -- its id, its group and the
/// supplementary groups the account database gives it, as a log-in has
/// them -- is refused by the kernel every block device of the machine its
/// driver says is not removable, and the one that holds `/` and what lies
/// beneath it whether removable or not, and each of their partitions, for
/// reading and for reading and writing alike, with `EACCES`: the disks and
/// what is laid over them alike -- device-mapper's, RAID's, loop and zram
/// devices -- whose nodes udev gives root and `disk` as it gives a disk's.
/// Any other removable device is a person's own medium, which the seat may
/// be given. The device of `/` is found by its number (`mountpoint -d`),
/// the disk beneath a partition by its parent in sysfs and what a mapped
/// device is laid over by its `slaves`; a root on no block device (a ZFS
/// dataset) names none, and its pool's disks are held as every fixed disk
/// is. At least one block device is found, so a machine whose devices were
/// all missed fails. The refusal is read in the C locale (`LC_ALL=C`), as
/// `sh` says it whatever language the machine speaks ("Permission
/// denied"). `setpriv` starts the process, as the account database alone
/// says it, without PAM, which `runuser` needs and an image laid from the
/// recipes does not have (decision 0300, point 4).
fn disks_refused(name: &str) -> String {
    format!(
        "gid=$(id -g {name}) || exit 1; own=' '; \
         up() {{ p=$(readlink -f \"$1\"); [ -e \"$p/partition\" ] && p=${{p%/*}}; \
         case $own in *\" ${{p##*/}} \"*) return 0;; esac; own=\"$own${{p##*/}} \"; \
         for s in \"$p\"/slaves/*; do [ -e \"$s\" ] && up \"$s\"; done; return 0; }}; \
         root=$(mountpoint -d /) && [ -e \"/sys/dev/block/$root\" ] && up \"/sys/dev/block/$root\"; \
         found=; for block in /sys/block/*; do \
         [ -e \"$block/dev\" ] || continue; found=1; \
         case $own in *\" ${{block##*/}} \"*) ;; \
         *) [ \"$(cat \"$block/removable\")\" = 0 ] || continue;; esac; \
         for part in \"$block\" \"$block\"/\"${{block##*/}}\"*; do [ -e \"$part/dev\" ] || continue; \
         for way in '<' '<>'; do \
         said=$(setpriv --reuid={name} --regid=\"$gid\" --init-groups env LC_ALL=C sh -c \
         \"exec 3$way /dev/${{part##*/}}\" 2>&1) && exit 1; \
         case $said in *'Permission denied'*) ;; *) exit 1;; esac; done; done; done; \
         [ -n \"$found\" ]"
    )
}

/// The account gone from the files that say it exists -- written there
/// rather than by `userdel`, which refuses an account a process runs as.
fn removed(name: &str) -> String {
    format!("sed -i '/^{name}:/d' /etc/passwd /etc/shadow")
}

/// The field of `account`'s entry `change` names changed by the daemon, in
/// `/etc/passwd` or `/etc/shadow`, and the file put back as it was
/// ([`Breaker::AccountChanged`]): not by `usermod`, which refuses an account
/// a process runs as, and which no image carries (decision 0325 as amended
/// 2026-12-30: shadow lays nothing).
pub(super) fn changed(account: &str, change: AccountChange) -> Breaker {
    Breaker::AccountChanged {
        account: account.to_owned(),
        change,
    }
}

/// `name` taken out of the members of `group` in `/etc/group` -- written
/// there by the breaker's script: the program that edits a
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

/// `name` added to the members of `group` in `/etc/group`, written there as
/// [`without_member`] takes one out.
fn with_member(name: &str, group: &str) -> String {
    format!(
        "awk -F: -v OFS=: '$1 == \"{group}\" {{ $4 = ($4 == \"\" ? \"{name}\" : $4 \",{name}\") }} \
         {{ print }}' /etc/group > /run/atomos-broken-edit && cat /run/atomos-broken-edit > \
         /etc/group && rm /run/atomos-broken-edit"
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
