// SPDX-License-Identifier: Apache-2.0

//! A user's and a group's record as systemd's user database answers them
//! over its multiplexer (decision 0317; §7: every parser boundary): JSON
//! whose fields an account's administrator writes -- its name, its real
//! name, its home and its shell -- and, for an account of a container's or
//! of `systemd-homed`'s, whoever made it. The first byte chooses the
//! reader, a user's or a group's; the rest is the record. Whatever the
//! bytes are, the reader refuses them or reads a record that holds
//! systemd's rules for every field -- a real name mangled as systemd
//! mangles one -- never a crash, and a record read, written back as
//! systemd writes one, reads as itself.

use atomos_user_database::record::{self, Disposition};
use atomos_user_database::{group, user};
use serde_json::json;

/// One run: the reader the first byte chooses, fed the rest, and what it
/// read held to systemd's rules and read again.
fn exercise(data: &[u8]) {
    let Some((choice, input)) = data.split_first() else {
        return;
    };
    if choice % 2 == 0 {
        if let Ok(read) = user::read(input) {
            held(&read.name, read.uid, read.disposition);
            assert!(record::is_id(read.gid));
            assert!(read.real_name.as_deref().is_none_or(record::is_real_name));
            assert!(
                read.home
                    .iter()
                    .all(|home| record::is_path(&home.to_string_lossy()))
            );
            assert!(
                read.shell
                    .iter()
                    .all(|shell| record::is_shell(&shell.to_string_lossy()))
            );
            assert!(!read.to_string().is_empty());
            let written = json!({
                "userName": read.name,
                "uid": read.uid,
                "gid": read.gid,
                "realName": read.real_name,
                "homeDirectory": read.home,
                "shell": read.shell,
                "disposition": read.disposition.word(),
            });
            let again = user::read(written.to_string().as_bytes()).expect("written as read");
            assert_eq!(again, read);
        }
    } else if let Ok(read) = group::read(input) {
        held(&read.name, read.gid, read.disposition);
        let written = json!({
            "groupName": read.name,
            "gid": read.gid,
            "disposition": read.disposition.word(),
        });
        let again = group::read(written.to_string().as_bytes()).expect("written as read");
        assert_eq!(again, read);
    }
}

/// A name and an ID as systemd takes them, and a disposition its word
/// reads as.
fn held(name: &str, id: u32, disposition: Disposition) {
    assert!(record::is_name(name));
    assert!(record::is_id(id));
    assert_eq!(
        disposition.word().parse::<Disposition>().ok(),
        Some(disposition)
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_user_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
