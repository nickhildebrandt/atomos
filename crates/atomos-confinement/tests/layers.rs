// SPDX-License-Identifier: Apache-2.0

//! Each layer of a helper's confinement, laid in the test's own process:
//! the limits, which are the process's, and the three layers of a thread,
//! laid on a thread of the test's so that the rest of the process runs on
//! (decision 0139). The breakers of `confinement.rs` show what each keeps
//! a helper from; these show that each is laid, and what each says when it
//! cannot be.
//!
//! A binary of its own: laying the second layer makes the whole process
//! undumpable, and its `/proc` entry root's, which no other test of the
//! crate should find.

use std::io::ErrorKind;
use std::os::fd::AsFd as _;

use atomos_confinement::layers::{
    Beneath, Error, Limits, forbid_privileges, limit_resources, restrict_access,
    restrict_system_calls,
};
use atomos_confinement::system_calls::AllowList;
use atomos_syscall::landlock::AccessFs;
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit};

/// The calls a thread confined by its own filter makes from its last
/// statement on, as a seccomp listener's trace of one showed them in fifty
/// runs out of fifty: its alternate signal stack switched off and given
/// back (`sigaltstack`, `munmap`), its signals blocked while it ends, its
/// stack given back, its end -- and `futex`, for a lock of the allocator's
/// that a test running beside it may hold.
const THREAD_S_END: &str = "exit\nfutex\nmadvise\nmunmap\nrt_sigprocmask\nsigaltstack\n";

/// The limits the test process has, so that laying them takes nothing
/// from a later test: an unlimited one the largest a helper may be given,
/// 2^63 - 1.
fn unchanged() -> Limits {
    let hard = |resource| {
        getrlimit(resource)
            .expect("read")
            .maximum
            .map_or(i64::MAX.cast_unsigned(), |bytes| {
                bytes.min(i64::MAX.cast_unsigned())
            })
    };
    Limits {
        address_space: hard(Resource::AddressSpace),
        file_size: hard(Resource::FileSize),
        descriptors: hard(Resource::Nofile),
        processor_seconds: hard(Resource::ProcessorTime),
    }
}

/// Verifies: REQ-PERM-122. Technique: partition, fault-injection.
/// Oracle: observation (the limits as getrlimit(2) reads them from the kernel).
#[test]
fn the_limits_are_laid_soft_and_hard_and_a_dump_s_is_nought() {
    let limits = unchanged();
    limit_resources(&limits).expect("laid");
    let exact = |bytes| Rlimit {
        current: Some(bytes),
        maximum: Some(bytes),
    };
    assert_eq!(getrlimit(Resource::Core), Ok(exact(0)));
    assert_eq!(getrlimit(Resource::Nofile), Ok(exact(limits.descriptors)));
    assert_eq!(getrlimit(Resource::FileSize), Ok(exact(limits.file_size)));
    assert_eq!(
        getrlimit(Resource::ProcessorTime),
        Ok(exact(limits.processor_seconds))
    );
    // Tied to the end of the thread that started the process, and untied
    // again: the test's starter is cargo's, which outlives it.
    assert_eq!(
        atomos_syscall_process::process::parent_process_death_signal(),
        Ok(Some(atomos_syscall_process::process::Signal::KILL))
    );
    atomos_syscall_process::process::set_parent_process_death_signal(None).expect("untied");
    let raised = Limits {
        descriptors: limits.descriptors + 1,
        ..limits
    };
    // Beyond the kernel's largest: refused before any limit is set.
    let beyond = limit_resources(&Limits {
        file_size: u64::MAX - 1,
        ..limits
    });
    assert!(
        matches!(
            beyond,
            Err(Error::Beyond {
                resource: "RLIMIT_FSIZE",
                ..
            })
        ),
        "{beyond:?}"
    );
    let written = tempfile::tempfile().and_then(|mut file| {
        use std::io::Write as _;
        file.write_all(b"a write beside the limits")
    });
    assert!(written.is_ok(), "{written:?}");
    let refused = limit_resources(&raised);
    assert!(
        matches!(
            refused,
            Err(Error::Limit {
                resource: "RLIMIT_NOFILE",
                source: Errno::PERM
            })
        ),
        "{refused:?}"
    );
}

/// Whether the test's own process was started with `no_new_privs` set --
/// by a container or a unit that sets it -- where no layer could be shown
/// refused without it.
fn started_without_privileges() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .expect("the process's status")
        .lines()
        .any(|line| line == "NoNewPrivs:\t1")
}

/// Verifies: REQ-PERM-122. Technique: state-transition.
/// Oracle: observation (the kernel's answers to the confined thread).
#[test]
fn a_thread_confined_by_the_three_layers_opens_nothing_and_makes_its_calls() {
    assert!(
        !started_without_privileges(),
        "this host started the test with no_new_privs set, where a layer laid without it \
         cannot be shown refused: run it where it is not (decision 0139)"
    );
    let mut list = String::from(THREAD_S_END);
    list.push_str("openat\ngetppid\n");
    let list = AllowList::read(&list).expect("a list");
    let confined = std::thread::spawn(move || {
        let before = restrict_access(&[]);
        let unfiltered = restrict_system_calls(&list);
        forbid_privileges().expect("laid");
        restrict_access(&[]).expect("laid");
        restrict_system_calls(&list).expect("laid");
        let parent = std::os::unix::process::parent_id();
        let opened = std::fs::File::open("/etc/hostname").map(drop);
        (before, unfiltered, parent, opened)
    })
    .join()
    .expect("the thread ended");
    // No layer of a thread is laid before `no_new_privs`.
    assert!(
        matches!(confined.0, Err(Error::Domain(Errno::PERM))),
        "{:?}",
        confined.0
    );
    assert!(
        matches!(confined.1, Err(Error::Filter(Errno::ACCESS))),
        "{:?}",
        confined.1
    );
    assert_eq!(confined.2, std::os::unix::process::parent_id());
    // `openat` is on its list; Landlock refuses the file.
    assert_eq!(
        confined.3.map_err(|error| error.kind()),
        Err(ErrorKind::PermissionDenied)
    );
    assert_eq!(atomos_syscall::process::dumpable(), Ok(false));
    // The rest of the process is not confined.
    std::fs::File::open("/etc/hostname").expect("opened here");
}

/// Verifies: REQ-OPS-5. Technique: equivalence partitioning (the folder
/// handed, a folder beside it). Oracle: the kernel's answer to each open.
#[test]
fn a_thread_granted_rights_beneath_a_folder_it_was_handed_reaches_that_folder_alone() {
    let place = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(place.path().join("handed")).expect("made");
    std::fs::write(place.path().join("handed/inside"), b"in").expect("written");
    std::fs::write(place.path().join("beside"), b"out").expect("written");
    let handed = std::fs::File::open(place.path().join("handed")).expect("opened");
    let file = std::fs::File::open(place.path().join("beside")).expect("opened");
    let root = place.path().to_owned();
    let (refused, read, beside) = std::thread::spawn(move || {
        forbid_privileges().expect("laid");
        // A folder's right on a file is no grant.
        let refused = restrict_access(&[Beneath {
            descriptor: file.as_fd(),
            access: AccessFs::READ_DIR,
        }]);
        restrict_access(&[Beneath {
            descriptor: handed.as_fd(),
            access: AccessFs::READ_FILE | AccessFs::READ_DIR,
        }])
        .expect("laid");
        (
            refused,
            std::fs::read(root.join("handed/inside")).map_err(|error| error.kind()),
            std::fs::read(root.join("beside")).map_err(|error| error.kind()),
        )
    })
    .join()
    .expect("the thread ended");
    assert!(
        matches!(refused, Err(Error::Grant(Errno::INVAL))),
        "{refused:?}"
    );
    assert_eq!(read, Ok(b"in".to_vec()));
    assert_eq!(beside, Err(ErrorKind::PermissionDenied));
}

/// Verifies: REQ-PERM-288. Technique: scenario (a folder granted for
/// reading, one for writing, each by its rule alone, and every act of its
/// grant done in it). Oracle: the kernel's answer to each act -- where a
/// folder is listed its files are read, and where a file is made it is
/// written, cut, renamed, moved between folders and removed, and folders
/// and links are made and removed.
#[test]
fn a_folder_granted_by_its_rule_is_read_whole_or_written_whole() {
    use std::fs;
    use std::io::Write as _;

    use atomos_confinement::layers::FolderGrant;
    use atomos_syscall_process::replacement::{self, Existing, Name};

    let place = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (read, written) = (place.path().join("read"), place.path().join("written"));
    fs::create_dir(&read).expect("made");
    fs::create_dir_all(written.join("inner")).expect("made");
    fs::write(read.join("file"), b"read").expect("written");
    let (reading, writing) = (
        fs::File::open(&read).expect("opened"),
        fs::File::open(&written).expect("opened"),
    );
    let acts = std::thread::spawn(move || -> Result<(), std::io::Error> {
        forbid_privileges().expect("laid");
        restrict_access(&[
            FolderGrant::Reading.rule(reading.as_fd()),
            FolderGrant::Writing.rule(writing.as_fd()),
        ])
        .expect("laid");
        // Read whole: listed, its file read, nothing made.
        assert_eq!(fs::read_dir(&read)?.count(), 1);
        assert_eq!(fs::read(read.join("file"))?, b"read");
        assert_eq!(
            fs::write(read.join("made"), b"").map_err(|error| error.kind()),
            Err(ErrorKind::PermissionDenied)
        );
        // Written whole.
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(written.join("inner/made"))?;
        file.write_all(b"written")?;
        file.set_len(3)?;
        assert_eq!(fs::read(written.join("inner/made"))?, b"wri");
        // Moved between folders, renamed, and removed.
        let moved = |from: &str, to: &str| {
            replacement::moved(
                Name::path(&written.join(from)),
                Name::path(&written.join(to)),
                Existing::Refused,
            )
        };
        moved("inner/made", "moved")?;
        moved("moved", "renamed")?;
        fs::remove_file(written.join("renamed"))?;
        fs::create_dir(written.join("folder"))?;
        std::os::unix::fs::symlink("folder", written.join("link"))?;
        fs::remove_file(written.join("link"))?;
        fs::remove_dir(written.join("folder"))?;
        assert_eq!(fs::read_dir(&written)?.count(), 1, "the inner folder alone");
        Ok(())
    })
    .join()
    .expect("the thread ended");
    assert!(acts.is_ok(), "{acts:?}");
}
