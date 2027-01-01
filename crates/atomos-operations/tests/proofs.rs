// SPDX-License-Identifier: Apache-2.0

//! What an app's descriptors prove to the operations service (decision
//! 0335 §3): a folder's descriptor says nothing of what its opener may
//! read beneath it, as the kernel judges an open by the domain of the
//! thread that opens; the proofs an app makes beneath the destination
//! (`proof`) prove exactly what its own Landlock domain allows of each
//! proof's rights, and what they leave -- a file proof opened elsewhere
//! and moved in -- holds by the rule an app's confinement grants a folder
//! by alone; and no app is served before an app's view of the files can
//! be laid on its work's helper.
//!
//! Each app is a thread of the test's confined by Landlock, as an app's
//! process confines itself; the service's side runs in the test's
//! process, outside any domain.

mod common;

use std::fs;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_namespace::ReverseDomainName;
use atomos_operations::proof;
use atomos_operations::running::{self, Operation};
use atomos_operations::service;
use atomos_syscall::landlock::AccessFs;

use common::places::{directory, opened, proven_by};

/// What came of opening an item: opened, or refused by the kernel.
fn opening(opened: Result<OwnedFd, atomos_syscall_process::Errno>) -> &'static str {
    match opened.map_err(io::Error::from) {
        Ok(_) => "opened",
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => "refused",
        Err(_) => "failed otherwise",
    }
}

/// Landlock's layers, each its rules: a folder and what may be done
/// beneath it.
type Layers = Vec<Vec<(PathBuf, atomos_syscall::landlock::AccessFs)>>;

/// An app confined by `layers` in a thread of its own, reading alone
/// handled: what the kernel shows of it, what it opens -- `folder`, and
/// its `file` and `inner/deeper` through it -- and the folder's
/// descriptor it hands over.
fn app_layered(folder: &Path, layers: Layers) -> (OwnedFd, Vec<String>) {
    use std::io::Read as _;

    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall::landlock::{
        AccessFs, AccessNet, Handled, Scope, landlock_add_path_beneath, landlock_create_ruleset,
        landlock_restrict_self,
    };
    let folder = folder.to_owned();
    std::thread::spawn(move || {
        // Its status opened before it is confined, read after: what the
        // kernel shows of the thread as it is then.
        let mut status = fs::File::open("/proc/thread-self/status").expect("its status");
        atomos_syscall::thread::set_no_new_privs(true).expect("no_new_privs");
        for layer in &layers {
            let ruleset = landlock_create_ruleset(Handled {
                fs: AccessFs::READ_FILE | AccessFs::READ_DIR,
                net: AccessNet::empty(),
                scoped: Scope::empty(),
            })
            .expect("a ruleset");
            for (path, access) in layer {
                landlock_add_path_beneath(&ruleset, *access, opened(path)).expect("granted");
            }
            landlock_restrict_self(&ruleset).expect("confined");
        }
        let mut lines = String::new();
        status.read_to_string(&mut lines).expect("its status");
        let shows = if lines.to_lowercase().contains("landlock") {
            "yes"
        } else {
            "no"
        };
        let mut said = vec![format!(
            "the kernel shows its domain in its status: {shows}"
        )];
        let handed = fs::File::open(&folder).map(OwnedFd::from);
        said.push(format!(
            "the app opens the folder: {}",
            if handed.is_ok() { "opened" } else { "refused" }
        ));
        let handed = handed.expect("the folder");
        for name in ["file", "inner/deeper"] {
            let opened = atomos_syscall::fs::openat(&handed, name, OFlags::RDONLY, Mode::empty());
            said.push(format!(
                "the app opens {name} beneath it: {}",
                opening(opened)
            ));
        }
        (handed, said)
    })
    .join()
    .expect("the app's thread")
}

/// Verifies: REQ-OPS-13. Technique: scenario (an app confined by Landlock
/// in a thread of the test's -- by one layer that lets it list a folder
/// alone, and by two layers, the second of which lets it read beneath one
/// folder inside alone -- hands the folder it opened to a process of the
/// same user outside its domain, as an app hands the service a source).
/// Oracle: specification (landlock(7): a rule's rights hold beneath its
/// folder, each layer's are intersected with those before, and an open is
/// judged by the domain of the thread that opens, not by the descriptor
/// it opens beneath), as a trace of each open, the app's and the
/// service's -- the question of the coordinator's ruling of 2026-12-29:
/// whether a folder's descriptor tells the service that the app may read
/// everything beneath it. It does not: the app opens the folder and is
/// refused files beneath it, which the service opens through the app's
/// descriptor; and the kernel shows no thread's domain to another.
#[test]
fn a_folder_s_descriptor_from_a_confined_app_does_not_prove_it_may_read_beneath() {
    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall::landlock::AccessFs;
    let place = directory();
    let folder = place.path().join("folder");
    fs::create_dir_all(folder.join("inner")).expect("made");
    fs::write(folder.join("file"), b"file").expect("written");
    fs::write(folder.join("inner/deeper"), b"deeper").expect("written");
    let read = AccessFs::READ_FILE | AccessFs::READ_DIR;
    let cases: [(&str, Layers); 2] = [
        (
            "one layer, the folder listed alone",
            vec![vec![(folder.clone(), AccessFs::READ_DIR)]],
        ),
        (
            "two layers, the second reading inner alone",
            vec![
                vec![(folder.clone(), read)],
                vec![
                    (folder.clone(), AccessFs::READ_DIR),
                    (folder.join("inner"), read),
                ],
            ],
        ),
    ];
    let mut trace = Vec::new();
    for (case, layers) in cases {
        let (handed, said) = app_layered(&folder, layers);
        trace.push(format!("{case}:"));
        trace.extend(said);
        for name in ["file", "inner/deeper"] {
            let opened = atomos_syscall::fs::openat(&handed, name, OFlags::RDONLY, Mode::empty());
            trace.push(format!(
                "the service opens {name} through the app's descriptor: {}",
                opening(opened)
            ));
        }
    }
    assert_eq!(
        trace,
        [
            "one layer, the folder listed alone:",
            "the kernel shows its domain in its status: no",
            "the app opens the folder: opened",
            "the app opens file beneath it: refused",
            "the app opens inner/deeper beneath it: refused",
            "the service opens file through the app's descriptor: opened",
            "the service opens inner/deeper through the app's descriptor: opened",
            "two layers, the second reading inner alone:",
            "the kernel shows its domain in its status: no",
            "the app opens the folder: opened",
            "the app opens file beneath it: refused",
            "the app opens inner/deeper beneath it: opened",
            "the service opens file through the app's descriptor: opened",
            "the service opens inner/deeper through the app's descriptor: opened",
        ]
    );
}

/// Verifies: REQ-OPS-13, REQ-OPS-5. Technique: exhaustive property (every
/// set of the rights a copy uses that an app's own Landlock domain may
/// grant it beneath the destination). Oracle: invariant, the kernel's own
/// judgement -- what the service takes as proven is exactly what the
/// app's domain allows of each proof's rights, never more, and the
/// helper of each operation is granted a part of it.
#[test]
fn what_the_service_takes_as_proven_is_what_the_app_s_own_confinement_allows() {
    let place = directory();
    let copying = running::DESTINATION;
    let rights: Vec<AccessFs> = copying.iter().collect();
    for subset in 0_u32..1 << rights.len() {
        let allowed = rights
            .iter()
            .enumerate()
            .filter(|(bit, _)| subset & (1 << bit) != 0)
            .fold(AccessFs::empty(), |allowed, (_, right)| allowed | *right);
        let folder = place.path().join(subset.to_string());
        fs::create_dir(&folder).expect("made");
        let held = |proof: AccessFs| allowed.contains(proof);
        let file = held(proof::FILE.difference(AccessFs::TRUNCATE)) && held(proof::LISTING);
        let judged = proven_by(&folder, allowed).ok().map(|mut handed| {
            let proofs = handed.split_off(1);
            proof::proven(&handed[0], &proofs)
        });
        let expected = (file && held(AccessFs::TRUNCATE)).then(|| {
            [proof::FOLDER, proof::LINK]
                .into_iter()
                .filter(|proof| held(*proof))
                .fold(proof::LISTING | proof::FILE, |proven, proof| proven | proof)
        });
        match judged {
            Some(Ok(proven)) => {
                assert_eq!(Some(proven), expected, "{allowed:?}");
                assert!(allowed.contains(proven), "{allowed:?}: {proven:?}");
                for operation in Operation::ALL {
                    assert!(
                        allowed.contains(operation.destination().intersection(proven)),
                        "{operation:?} under {allowed:?}"
                    );
                }
            }
            Some(Err(why)) => {
                assert_eq!(expected, None, "{allowed:?}: {}", atomos_error::said(&why));
                assert!(file, "{allowed:?}: made a file proof, then refused");
            }
            None => assert!(!file, "{allowed:?}: no file proof made"),
        }
    }
}

/// Verifies: REQ-OPS-13. Technique: attack (a file opened for reading
/// and writing in a folder the app may write, moved into the destination,
/// where its confinement lets it make, remove and move files in but not
/// write them, and removed there). Oracle: specification (decision 0335
/// §3, amended 2026-12-24) -- the limit the proofs leave: where a file
/// proof was opened no descriptor tells, so the service takes reading,
/// writing and cutting as proven, and the rule that a folder is granted to
/// an app for writing whole, never moving without writing, holds it
/// (`atomos_confinement::layers::FolderGrant`, REQ-PERM-288).
#[test]
fn a_file_proof_opened_elsewhere_and_moved_in_proves_what_only_the_rule_holds() {
    let place = directory();
    let (to, other) = (place.path().join("to"), place.path().join("other"));
    fs::create_dir(&to).expect("made");
    fs::create_dir(&other).expect("made");
    let anchored = |path: &Path| {
        atomos_syscall::fs::open(
            path,
            atomos_syscall::fs::OFlags::PATH | atomos_syscall::fs::OFlags::DIRECTORY,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("opened")
    };
    let (to_rule, other_rule) = (anchored(&to), anchored(&other));
    let moving = AccessFs::READ_DIR | AccessFs::MAKE_REG | AccessFs::REMOVE_FILE | AccessFs::REFER;
    let writing = moving | AccessFs::READ_FILE | AccessFs::WRITE_FILE | AccessFs::TRUNCATE;
    let (destination, file, written) = std::thread::spawn(move || {
        use atomos_syscall::fs::{AtFlags, Mode, OFlags};
        use atomos_syscall::landlock::{self, AccessNet, Handled, Scope};
        use atomos_syscall_process::replacement::{self, Existing, Name};
        // A thread's own no_new_privs and domain, as an app's.
        atomos_syscall::thread::set_no_new_privs(true).expect("set");
        let ruleset = landlock::landlock_create_ruleset(Handled {
            fs: AccessFs::all(),
            net: AccessNet::empty(),
            scoped: Scope::empty(),
        })
        .expect("a ruleset");
        landlock::landlock_add_path_beneath(&ruleset, moving, &to_rule).expect("a rule");
        landlock::landlock_add_path_beneath(&ruleset, writing, &other_rule).expect("a rule");
        landlock::landlock_restrict_self(&ruleset).expect("confined");
        let open = |path: &PathBuf| {
            atomos_syscall::fs::open(
                path.as_path(),
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .expect("opened")
        };
        let (destination, elsewhere) = (open(&to), open(&other));
        let file = atomos_syscall::fs::openat(
            &elsewhere,
            "made",
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            Mode::from_bits_truncate(0o600),
        )
        .expect("made where it may write");
        let name = format!(
            "{}{}",
            proof::NAME,
            atomos_syscall::fs::fstat(&file).expect("its status").st_ino
        );
        replacement::moved(
            Name::in_directory(elsewhere.as_fd(), "made"),
            Name::in_directory(destination.as_fd(), name.as_str()),
            Existing::Refused,
        )
        .expect("moved in");
        atomos_syscall::fs::unlinkat(&destination, name.as_str(), AtFlags::empty())
            .expect("removed");
        // The app itself may not write a file in the destination.
        let written = atomos_syscall::fs::openat(
            &destination,
            "written",
            OFlags::WRONLY | OFlags::CREATE,
            Mode::from_bits_truncate(0o600),
        )
        .map(drop);
        (destination, file, written)
    })
    .join()
    .expect("the confined thread ended");
    assert_eq!(written, Err(atomos_syscall_process::Errno::ACCESS));
    assert_eq!(
        proof::proven(&destination, &[file]),
        Ok(proof::LISTING | proof::FILE)
    );
}

/// Verifies: REQ-OPS-13. Technique: error guessing (an app whose
/// confinement lets it make folders in the destination and not remove
/// them). Oracle: specification (`proof::made`'s own words: what the app
/// may make and not remove stays, under the name it then had).
#[test]
fn a_folder_proof_the_app_may_not_remove_stays_under_its_interim_name() {
    let place = directory();
    let allowed = proof::LISTING | proof::FILE | AccessFs::MAKE_DIR;
    let handed = proven_by(place.path(), allowed).expect("the file proof");
    assert_eq!(handed.len(), 2, "the folder and its file proof alone");
    let left: Vec<String> = fs::read_dir(place.path())
        .expect("listed")
        .map(|item| {
            item.expect("an item")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(
        left[0].starts_with(&format!("{}new-", proof::NAME)),
        "{left:?}"
    );
    assert!(place.path().join(&left[0]).is_dir());
}

/// Verifies: REQ-OPS-13. Technique: inspection (atomos's table of its
/// programs). Oracle: specification (the coordinator's ruling of
/// 2026-12-30: no app confined by a view of the files is served before
/// that view is laid on the work's helper).
#[test]
fn no_app_asks_the_service_before_an_app_s_view_can_be_laid_on_its_helper() {
    let asking: Vec<&str> = atomos_programs::PROGRAMS
        .iter()
        .filter_map(|program| program.identifier)
        .map(ReverseDomainName::word)
        .filter(|app| service::asks_the_service(app))
        .collect();
    assert_eq!(
        asking,
        Vec::<&str>::new(),
        "an app's program needs the service: hold here that its profile confines it by no view \
         of the files (atomos-app-profile's confinement section empty), which roadmap M22.3, \
         its part 3, lays on the work's helper before an app it confines is served"
    );
}
