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
//! thread there is, mounts the pool, gives every capability up but the one
//! it unmounts the pool with at the end -- held permitted, never in force
//! while a test runs -- and hands the tests to the one harness,
//! atomos-test-harness (M3.224); the pool unmounted, the test's directory
//! goes with the test (§5d rule 31). Listing the tests (`--list`) enters
//! nothing.

mod holding;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::password::Cost;
use atomos_keyring::device_vault::{self, Kept, Place};
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall::thread::{CapabilitySet, CapabilitySets};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Arguments, Failed, Threads, Trial};
use atomos_vault::Vault;

use crate::holding::holds_exactly;

/// The pool's size: four pages, the device vault's file well within it.
const POOL: &str = "size=16k,mode=0700";

fn main() -> ExitCode {
    let arguments = match Arguments::of_process() {
        Ok(arguments) => arguments,
        Err(status) => return status,
    };
    let directory = atomos_testkit::directory!();
    let pool = directory.path().to_owned();
    let mounted = if arguments.lists() {
        Ok(())
    } else {
        mounted(&pool)
    };
    let trials = vec![Trial::test(
        "a_full_pool_leaves_the_held_state_and_the_file_as_they_were",
        move || {
            mounted.map_err(Failed::from)?;
            a_full_pool_leaves_the_held_state_and_the_file_as_they_were(&pool);
            Ok(())
        },
    )];
    let conclusion = atomos_test_harness::run(&arguments, Threads::Asked, trials);
    // The pool gone before its directory is: a mount point is not removed.
    // A pool that cannot be unmounted leaves the directory, and its drop
    // fails the run saying so.
    if !arguments.lists() {
        let _ = atomos_syscall::thread::set_capabilities(CapabilitySets {
            effective: CapabilitySet::SYS_ADMIN,
            permitted: CapabilitySet::SYS_ADMIN,
            inheritable: CapabilitySet::empty(),
        })
        .and_then(|()| atomos_syscall::mount::unmount(directory.path(), UnmountFlags::DETACH));
    }
    conclusion.exit_code()
}

/// The calling process, which has no other thread yet, given a user and a
/// mount namespace of its own, a pool of [`POOL`] mounted at `pool`, and
/// then no capability in force -- `CAP_SYS_ADMIN` kept permitted alone, for
/// the pool's unmount once the tests ran: what failed where it did not.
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
        permitted: CapabilitySet::SYS_ADMIN,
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
        Kept::open(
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

    // The rest of the pool filled, until the system says it is full.
    let filler = pool.join("filler");
    let mut filling = std::fs::File::create(&filler).expect("a filler");
    let full = loop {
        if let Err(full) = filling.write_all(&[0xa5; 4096]) {
            break full;
        }
    };
    assert_eq!(full.kind(), std::io::ErrorKind::StorageFull, "{full}");
    drop(filling);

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
