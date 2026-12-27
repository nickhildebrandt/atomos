// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd account UID`: the name and the disposition systemd's user
//! database gives the user ID `UID`, as a test asks the machine -- the
//! same lookup the claims of a file's owner make, and every program of
//! atomos's that names an account (decision 0317) -- and whether the
//! database's list of every user, which the login daemon and the network
//! manager read, holds it: on a line, `<name> <disposition> listed` or
//! `... unlisted`; a failure where the database names no such user, lists
//! another user of the same ID -- which the kernel cannot tell from it --
//! or does not answer.

use std::io::Write;

use atomos_error::said;
use atomos_user_database::Database;

/// Writes to `out` what `accounts` says of the user ID `arguments` give.
///
/// # Errors
///
/// How it is called, where `arguments` are not one user ID; that the
/// database names nobody of it, or lists others of it beside the one it
/// names; and why the database did not answer.
pub(crate) fn named(
    arguments: &[String],
    accounts: &Database,
    out: &mut dyn Write,
) -> Result<(), String> {
    let [uid] = arguments else {
        return Err("usage: atomos-testd account UID".to_owned());
    };
    let uid: u32 = uid.parse().map_err(|_| format!("{uid:?} is no user ID"))?;
    let (user, listing) = accounts
        .user_by_uid(uid)
        .and_then(|user| {
            let Some(user) = user else { return Ok(None) };
            Ok(Some((user, accounts.users()?)))
        })
        .map_err(|error| said(&error))?
        .ok_or_else(|| format!("the user database names no user {uid}"))?;
    let others: Vec<&str> = listing
        .users
        .iter()
        .filter(|other| other.uid == uid && other.name != user.name)
        .map(|other| other.name.as_str())
        .collect();
    if !others.is_empty() {
        return Err(format!(
            "the user database gives the user ID {uid} to {} and to {}",
            user.name,
            others.join(", ")
        ));
    }
    let listed = if listing.users.contains(&user) {
        "listed"
    } else {
        "unlisted"
    };
    writeln!(out, "{} {} {listed}", user.name, user.disposition.word())
        .map_err(|error| said(&error))
}

#[cfg(test)]
mod tests {
    use atomos_user_database::multiplexer::{Multiplexer, Records, user};
    use atomos_user_database::{Database, WITHIN};

    use super::named;

    /// What `arguments` write, or why not, against a database of `ada` and
    /// a service's account of the moment.
    fn asked(arguments: &[&str], multiplexer: &Multiplexer) -> Result<String, String> {
        let mut out = Vec::new();
        let arguments: Vec<String> = arguments
            .iter()
            .map(|&argument| argument.to_owned())
            .collect();
        named(
            &arguments,
            &Database::at(multiplexer.socket().to_path_buf(), WITHIN),
            &mut out,
        )
        .map(|()| String::from_utf8(out).expect("words"))
    }

    /// Somewhere nothing can be written.
    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("full"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_user_is_named_with_its_disposition_or_not_at_all() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-testd-account-")
            .tempdir()
            .expect("a directory of the test's own");
        let mut made_up = user("atomos-probe", 61_500);
        made_up["disposition"] = "dynamic".into();
        let multiplexer = Multiplexer::serving(
            &directory.path().join("io.systemd.Multiplexer"),
            Records {
                users: vec![user("ada", 1000), made_up],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        assert_eq!(
            asked(&["1000"], &multiplexer),
            Ok("ada regular listed\n".to_owned())
        );
        assert_eq!(
            asked(&["61500"], &multiplexer),
            Ok("atomos-probe dynamic listed\n".to_owned())
        );
        assert_eq!(
            asked(&["4242"], &multiplexer),
            Err("the user database names no user 4242".to_owned())
        );
        // A user ID the list gives a second name too: the kernel tells
        // their processes apart by the ID alone, so that it is no one's.
        multiplexer.answer(Records {
            users: vec![user("ada", 1000), user("eve", 1000)],
            ..Records::default()
        });
        assert_eq!(
            asked(&["1000"], &multiplexer),
            Err("the user database gives the user ID 1000 to ada and to eve".to_owned())
        );
        multiplexer.answer(Records {
            users: vec![user("ada", 1000)],
            ..Records::default()
        });
        assert_eq!(
            asked(&["ada"], &multiplexer),
            Err("\"ada\" is no user ID".to_owned())
        );
        // A user the database names when asked and leaves out of its list
        // of every user, as a source that does not enumerate its users.
        multiplexer.answer(Records {
            users: vec![user("ada", 1000)],
            unlisted: vec![user("atomos-time-steer", 469)],
            ..Records::default()
        });
        assert_eq!(
            asked(&["469"], &multiplexer),
            Ok("atomos-time-steer system unlisted\n".to_owned())
        );
        for wrong in [&[][..], &["1", "2"][..]] {
            assert_eq!(
                asked(wrong, &multiplexer),
                Err("usage: atomos-testd account UID".to_owned())
            );
        }
        let why = named(
            &["1000".to_owned()],
            &Database::at(multiplexer.socket().to_path_buf(), WITHIN),
            &mut Full,
        )
        .expect_err("nowhere to write");
        assert_eq!(why, "full");
        let socket = multiplexer.socket().to_path_buf();
        drop(multiplexer);
        let mut out = Vec::new();
        let why = named(
            &["1000".to_owned()],
            &Database::at(socket.clone(), WITHIN),
            &mut out,
        )
        .expect_err("no database");
        assert!(
            why.starts_with(&format!(
                "the user database at {} cannot be reached",
                socket.display()
            )),
            "{why}"
        );
    }
}
