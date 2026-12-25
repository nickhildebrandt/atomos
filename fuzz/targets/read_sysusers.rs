// SPDX-License-Identifier: Apache-2.0

//! A sysusers.d(5) file, read by `atomos-accounts` and resolved into the
//! four account databases it makes -- the base's fixed table and the files
//! a recipe's release installs, which upstream projects write (§7: every
//! parser boundary; roadmap M24.3). The reading ends in declarations or a
//! refusal at a line, never in a panic; declarations that resolve write
//! databases the account databases' reader takes whole, each account read
//! back with the id the resolution gave it.
//!
//! Checksums: none.

/// One run: the input read as a sysusers.d(5) file, resolved, and its
/// databases written and read back.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let declarations = match atomos_accounts::sysusers::read(text) {
        Ok(declarations) => declarations,
        Err(refused) => {
            assert!(
                refused.line >= 1 && refused.line <= text.lines().count(),
                "a refusal names a line of the file"
            );
            return;
        }
    };
    let Ok(accounts) = atomos_accounts::sysusers::Accounts::resolve(&declarations) else {
        return;
    };
    let databases = accounts.databases(1_766_000_000);
    assert!(
        atomos_accounts::Database::Passwd
            .check(&databases.passwd)
            .is_ok(),
        "the passwd written is read whole"
    );
    assert!(
        atomos_accounts::Database::Group
            .check(&databases.group)
            .is_ok(),
        "the group written is read whole"
    );
    for identity in atomos_accounts::Database::Passwd.identities(&databases.passwd) {
        assert_eq!(
            accounts.uid(identity.name),
            Some(identity.id),
            "a user is written with its uid"
        );
    }
    for identity in atomos_accounts::Database::Group.identities(&databases.group) {
        assert_eq!(
            accounts.gid(identity.name),
            Some(identity.id),
            "a group is written with its gid"
        );
    }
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
        eprintln!("read_sysusers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
