// SPDX-License-Identifier: Apache-2.0

//! The device vault on a full pool (decision 0033; Q-643): a
//! keep the file system refuses for want of room (`ENOSPC`) leaves what the
//! keyring holds, and the file, as they were -- an entry it was to replace
//! among them -- and the same keep once there is room is kept.
//!
//! The pool is a tmpfs of a few pages, mounted in a mount namespace of the
//! test's own, in a user namespace of its own, so that the system fails the
//! write as a full pool does, the keyring's code unchanged. A process with
//! more than one thread is refused a user namespace (`unshare(2)`), and
//! libtest's harness starts its threads before any test runs: so this
//! target is `harness = false`, its `main` enters the namespaces on the one
//! thread there is, mounts the pool, gives every capability up, and hands
//! the tests to the one harness, atomos-test-harness (M3.224). Listing the
//! tests (`--list`) enters nothing.

mod holding;
mod made;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::password::Cost;
use atomos_keyring::device_vault::{self, Place};
use atomos_output::Output;
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall::thread::{CapabilitySet, CapabilitySets};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Arguments, Failed, Threads, Trial};
use atomos_vault::Vault;

use crate::holding::holds_exactly;
use crate::made::opened_or_made;

/// The pool's size: four pages, the device vault's file well within it.
const POOL: &str = "size=16k,mode=0700";

#[expect(
    clippy::disallowed_methods,
    reason = "the test program's entry makes the process's one display (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn main() -> ExitCode {
    // The help, the version and a refused command line are answered through
    // the process's one display, made for them alone; a run's is made once
    // the pool is mounted, on the one thread there is.
    let arguments = match Arguments::of_process(|| Output::new(false)) {
        Ok(arguments) => arguments,
        Err(status) => return status,
    };
    let directory = tempfile::Builder::new()
        .prefix("atomos-keyring-full-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let pool = directory.path().to_owned();
    let mounted = if arguments.lists() {
        Ok(())
    } else {
        mounted(&pool)
    };
    let making = pool.join("making");
    let refused = mounted.clone();
    let trials = vec![
        Trial::test(
            "a_full_pool_leaves_the_held_state_and_the_file_as_they_were",
            move || {
                mounted.map_err(Failed::from)?;
                a_full_pool_leaves_the_held_state_and_the_file_as_they_were(&pool);
                Ok(())
            },
        ),
        Trial::test(
            "a_making_on_a_full_pool_makes_nothing_and_the_next_start_with_room_makes_it",
            move || {
                refused.map_err(Failed::from)?;
                a_making_on_a_full_pool_makes_nothing_and_the_next_start_with_room_makes_it(
                    &making,
                );
                Ok(())
            },
        ),
    ];
    // One after the other: both fill the one pool.
    let conclusion =
        atomos_test_harness::run(&arguments, Threads::Main, trials, &Output::new(false));
    // The pool gone before its directory is: a mount point is not removed.
    let _ = atomos_syscall::mount::unmount(directory.path(), UnmountFlags::DETACH);
    conclusion.exit_code()
}

/// The calling process, which has no other thread yet, given a user and a
/// mount namespace of its own, a pool of [`POOL`] mounted at `pool`, and
/// then no capability: what failed where it did not.
#[expect(
    clippy::disallowed_methods,
    reason = "a test that gives up every capability once its pool is mounted: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
fn mounted(pool: &Path) -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(failed("a user and a mount namespace"))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        std::fs::write(file, written).map_err(|why| format!("{file}: {why}"))?;
    }
    atomos_syscall::mount::mount(
        "atomos-keyring-full",
        pool,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        POOL,
    )
    .map_err(failed("the pool mounted"))?;
    let none = CapabilitySet::empty();
    atomos_syscall::thread::set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .map_err(failed("its capabilities given up"))
}

/// What the kernel answered `what`, as the test's failure says it.
fn failed(what: &'static str) -> impl Fn(Errno) -> String {
    move |why| format!("{what}: {why}")
}

fn a_full_pool_leaves_the_held_state_and_the_file_as_they_were(pool: &Path) {
    // State transition (decision 0033: kept on the pool before it answers;
    // Q-643): a device vault holding one entry, on a pool then filled, is
    // refused a keep of a new name and of the name held -- the system's
    // `ENOSPC`, said with the file -- and holds, in memory and on the pool
    // byte for byte, what it held before; with room again, the same keep is
    // kept.
    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    let vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    let secret = |text: &[u8]| Buffer::from(text);
    let file = pool.join(device_vault::FILE);
    let open = || {
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("opened")
        .0
    };
    let mut kept = open();
    kept.keep(&[("ssh_host_ed25519_key", &secret(b"the first key"))])
        .expect("kept");
    let mut model = BTreeMap::from([("ssh_host_ed25519_key", &b"the first key"[..])]);
    let before = std::fs::read(&file).expect("the file");

    let filler = filled(pool);

    for name in ["ssh_host_ed25519_key", "peer_member"] {
        let refused = kept
            .keep(&[(name, &secret(b"the next key"))])
            .expect_err("no room");
        assert!(
            matches!(&refused, device_vault::Failure::File { path, source }
                if *path == file && source.kind() == std::io::ErrorKind::StorageFull),
            "{name}: {}",
            atomos_error::said(&refused)
        );
        assert!(holds_exactly(&kept, &model), "{name}: {kept:?}");
        assert_eq!(std::fs::read(&file).expect("the file"), before, "{name}");
        assert!(holds_exactly(&open(), &model), "{name}");
    }

    // Room again: kept, in memory and on the pool.
    std::fs::remove_file(&filler).expect("the filler gone");
    kept.keep(&[("ssh_host_ed25519_key", &secret(b"the next key"))])
        .expect("kept");
    model.insert("ssh_host_ed25519_key", b"the next key");
    assert!(holds_exactly(&kept, &model), "{kept:?}");
    assert!(holds_exactly(&open(), &model));
}

/// The rest of the pool `at` is part of filled by a file of its own, until
/// the system says it is full: that file.
fn filled(at: &Path) -> std::path::PathBuf {
    let filler = at.join("filler");
    let mut filling = std::fs::File::create(&filler).expect("a filler");
    let full = loop {
        if let Err(full) = filling.write_all(&[0xa5; 4096]) {
            break full;
        }
    };
    assert_eq!(full.kind(), std::io::ErrorKind::StorageFull, "{full}");
    filler
}

/// Verifies: REQ-VAULT-343, REQ-VAULT-56, REQ-VAULT-249. Technique:
/// fault-injection -- the pool full as the start whose pool's record holds
/// the device vault planned makes it. Oracle: specification (decision 0033
/// as amended 2026-12-27; Q-315): refused for this start as not made, the
/// system's `ENOSPC` said with the file, nothing left in its directory; the
/// next start, with room again, makes it.
fn a_making_on_a_full_pool_makes_nothing_and_the_next_start_with_room_makes_it(at: &Path) {
    use atomos_keyring::device_vault::{Failure, Kept, Refusal};
    use atomos_testkit::faults::Tree;

    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    let vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    std::fs::create_dir(at).expect("the device vault's directory");
    let file = at.join(device_vault::FILE);
    let filler = filled(at);
    let before = Tree::of(at);
    let mut kept = Kept::open(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("not there yet");
    let refused = kept.make().expect_err("no room");
    assert!(
        matches!(&refused, Failure::File { path, source }
            if *path == file && source.kind() == std::io::ErrorKind::StorageFull),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(matches!(
        kept.refusal(),
        Some(Refusal::NotMade { path, why }) if *path == file && why.contains("No space left on device")
    ));
    assert_eq!(Tree::of(at), before, "nothing left");

    std::fs::remove_file(&filler).expect("the filler gone");
    let (made, _) = opened_or_made(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made at the next start");
    assert!(made.is_empty());
    assert!(holds_exactly(
        &opened_or_made(
            Place::File(file),
            vault.device_vault_key().expect("a key"),
            &vault,
            None
        )
        .expect("opened")
        .0,
        &BTreeMap::<&str, &[u8]>::new()
    ));
}
