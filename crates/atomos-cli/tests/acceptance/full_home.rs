// SPDX-License-Identifier: Apache-2.0

//! A person's secrets on a full home (secretsroom; realuse-r4, 2026-12-29:
//! a family's home filled to the last byte by one large file, after which
//! the Secret Service failed at every start and stayed failed): `ada`'s
//! home, a dataset of the machine's pool, filled until it takes no more
//! -- the file system's own refusal, `ENOSPC`, of the change of mode a
//! start used to make, the control -- and the Secret Service started anew
//! on it. It starts, as it needs nothing written to start, and serves what
//! it holds: the secret kept before is read back. A change it cannot keep
//! is refused with the reason, undone, and said in the journal as an
//! error; nothing restarts it. Room made again, the same change is kept.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_journal::message::secret_service::SECRET_SERVICE_CHANGE_UNDONE;

use super::desktop::as_ada;
use super::entries;
use super::pooled::as_root;
use crate::common::value_of;

/// The Secret Service's unit, in `ada`'s session.
const UNIT: &str = "atomos-secret-service.service";

/// The secret kept while the home has room: no other message of the
/// machine carries it.
const BEFORE: &str = "room-before-5c0e91d7a2b4";

/// The attribute it is found by.
const BEFORE_PURPOSE: &str = "room-before-purpose";

/// The secret asked to be kept while the home is full, and again once it
/// has room.
const DURING: &str = "room-during-0b7f3e6a19c2";

/// The attribute it is found by.
const DURING_PURPOSE: &str = "room-during-purpose";

/// How many rounds of filling a home takes at most before a round after
/// the pool's sync writes nothing: the first fills it; each sync lets the
/// pool count again what its transaction group in flight held back (ZFS
/// reserves a write's worst case until the group is written), which the
/// next round takes.
const ROUNDS: u32 = 6;

/// One round of filling her home, `round`: files of random bytes -- no
/// compression makes room in them -- each written until the pool refuses,
/// in blocks of a mebibyte, then of four kibibytes, then of 512 bytes, as
/// ZFS refuses a large write while a small one still fits. The line
/// `written=`, the bytes the round wrote.
fn one_round_of_filling(round: u32) -> String {
    format!(
        "for block in 1M 4K 512; do dd if=/dev/urandom of=\"$HOME/filled-{round}-$block\" \
         bs=$block iflag=fullblock status=none 2>/dev/null || true; done\n\
         echo \"written=$(du --apparent-size -cb ~/filled-{round}-* 2>/dev/null | tail -n 1 \
         | cut -f 1)\"\n"
    )
}

/// The control that her home takes no more: a change of the provider's
/// directory's mode -- the write a start used to make -- refused by the
/// file system for want of room. The lines `room=`, the bytes the file
/// system says are free, for the record, and `chmod=`, the change's exit
/// status and words.
const CONTROL: &str = "echo \"room=$(df --output=avail -B1 \"$HOME\" | tail -n 1)\"\n\
                       said=$(chmod 700 ~/.local/share/atomos-secret-service 2>&1)\n\
                       echo \"chmod=$? $said\"\n";

/// [`CONTROL`] asked of `ada`'s home and judged.
fn home_full(port: u16, key: &Path) {
    let said = as_ada(port, key, CONTROL, "the full home's control");
    println!("{said}");
    let control = value_of(&said, "chmod");
    assert!(
        !control.starts_with("0 ") && control.ends_with("No space left on device"),
        "a home that still takes a change of mode is not full: {said}"
    );
}

/// Her home filled until a round after the pool's sync writes nothing
/// ([`one_round_of_filling`]), within [`ROUNDS`].
fn home_filled(port: u16, (key, root): (&Path, &Path)) {
    for round in 1..=ROUNDS {
        let said = as_ada(port, key, &one_round_of_filling(round), "her home filled");
        println!("round {round}: {said}");
        if round > 1 && value_of(&said, "written") == "0" {
            return;
        }
        as_root(port, root, "zpool sync data");
    }
    panic!("her home took more after each of {ROUNDS} rounds");
}

/// What `ada`'s session says of the Secret Service's unit: the lines
/// `ActiveState=`, `Result=` and `NRestarts=`.
fn secret_service_unit(port: u16, key: &Path) -> String {
    as_ada(
        port,
        key,
        &format!("systemctl --user show -p ActiveState -p Result -p NRestarts {UNIT}"),
        "the Secret Service's unit",
    )
}

/// `secret` asked to be kept by `secret-tool` -- libsecret's client, which
/// the test lays on its machine ([`super::secrets::CLIENT`]), never the
/// product -- with the attribute `purpose`: what it said, and its exit
/// status, the line `stored=`.
fn secret_asked_to_be_kept(port: u16, key: &Path, secret: &str, purpose: &str) -> String {
    as_ada(
        port,
        key,
        &format!(
            "printf %s '{secret}' | secret-tool store --label='{purpose}' purpose {purpose} 2>&1\n\
             echo \"stored=$?\"\n"
        ),
        "a secret asked to be kept",
    )
}

/// What `secret-tool` reads of the attribute `purpose`: the line `read=`,
/// and its exit status, `found=`.
fn secret_looked_up(port: u16, key: &Path, purpose: &str) -> String {
    as_ada(
        port,
        key,
        &format!(
            "read=$(secret-tool lookup purpose {purpose}); echo \"found=$?\"; echo \"read=$read\""
        ),
        "a secret looked up",
    )
}

/// The step on the machine of
/// [`super::versions::a_desktop_whose_home_is_a_dataset`], reached through
/// `port` as `ada` by `key` and as root by `root`.
pub(crate) fn secrets_are_served_from_a_full_home(port: u16, (key, root): (&Path, &Path)) {
    let kept = secret_asked_to_be_kept(port, key, BEFORE, BEFORE_PURPOSE);
    assert_eq!(value_of(&kept, "stored"), "0", "{kept}");
    let before = secret_looked_up(port, key, BEFORE_PURPOSE);
    assert_eq!(value_of(&before, "read"), BEFORE, "{before}");

    // Stopped, to be started anew on the full home, as a session started
    // on it starts it: by a client's first call.
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {UNIT}"),
        "the Secret Service stopped",
    );
    home_filled(port, (key, root));
    home_full(port, key);

    // Started on the full home by the client that asks for what it holds.
    let held = secret_looked_up(port, key, BEFORE_PURPOSE);
    assert_eq!(value_of(&held, "read"), BEFORE, "{held}");
    let unit = secret_service_unit(port, key);
    println!("{unit}");
    for line in ["ActiveState=active", "Result=success", "NRestarts=0"] {
        assert!(unit.lines().any(|said| said == line), "{line}: {unit}");
    }

    // A change it cannot keep: refused with the reason, undone -- nothing
    // of it is found -- and said in the journal as an error. The home full
    // still, as the control says.
    home_full(port, key);
    let refused = secret_asked_to_be_kept(port, key, DURING, DURING_PURPOSE);
    println!("{refused}");
    assert_ne!(value_of(&refused, "stored"), "0", "{refused}");
    assert!(
        refused.contains("the change could not be kept on disk, and was undone")
            && refused.contains("No space left on device"),
        "{refused}"
    );
    let undone = secret_looked_up(port, key, DURING_PURPOSE);
    assert_eq!(value_of(&undone, "found"), "1", "{undone}");
    let journal = as_root(
        port,
        root,
        &entries::command(
            &format!("-b _SYSTEMD_USER_UNIT={UNIT} PRIORITY=3"),
            &["PRIORITY"],
        ),
    );
    let said = entries::texts(&journal, &[&SECRET_SERVICE_CHANGE_UNDONE]);
    assert!(
        said.len() == 1 && said[0].contains("No space left on device"),
        "{journal}"
    );
    // Nothing restarted it, and it serves still.
    let unit = secret_service_unit(port, key);
    assert!(unit.lines().any(|said| said == "NRestarts=0"), "{unit}");

    // Room made again: the files taken away, and their blocks freed --
    // ZFS frees them as its transaction groups are written, which
    // `zpool sync` writes and `zpool wait -t free` waits for.
    as_ada(port, key, "rm -f ~/filled-*", "her home's room made again");
    as_root(
        port,
        root,
        "zpool sync data && zpool wait -t free data && zpool sync data",
    );
    let kept = secret_asked_to_be_kept(port, key, DURING, DURING_PURPOSE);
    assert_eq!(value_of(&kept, "stored"), "0", "{kept}");
    let after = secret_looked_up(port, key, DURING_PURPOSE);
    assert_eq!(value_of(&after, "read"), DURING, "{after}");
    let still = secret_looked_up(port, key, BEFORE_PURPOSE);
    assert_eq!(value_of(&still, "read"), BEFORE, "{still}");
}
