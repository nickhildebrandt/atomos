// SPDX-License-Identifier: Apache-2.0

//! A file past the bound of locked memory the process is held to is not
//! held, and is said with its size and the kernel's answer: the bound in
//! bytes the unit sets (`LimitMEMLOCK=`, decision 0400) is the kernel's to
//! enforce. A test program of its own, as the bound is the process's.

use atomos_resident_interface::held::{Held, Unheld};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit};

#[test]
fn a_file_past_the_bound_is_refused_and_said_with_its_size() {
    let directory = tempfile::tempdir().expect("a directory");
    let page = atomos_syscall_process::memory::page_size().expect("a page size");
    let small = directory.path().join("small").display().to_string();
    let large = directory.path().join("large").display().to_string();
    std::fs::write(&small, vec![1; page]).expect("written");
    std::fs::write(&large, vec![2; 4 * page]).expect("written");
    let bound = u64::try_from(2 * page).expect("a bound");
    atomos_syscall_process::limit::setrlimit(
        Resource::MemoryLock,
        Rlimit {
            current: Some(bound),
            maximum: Some(bound),
        },
    )
    .expect("the bound lowered");
    let (held, unheld) = Held::of(&[large.clone(), small]);
    assert_eq!(held.files(), 1);
    assert_eq!(held.bytes(), u64::try_from(page).expect("a size"));
    match unheld.as_slice() {
        [Unheld::Locked { path, bytes, errno }] => {
            assert_eq!(path, &large);
            assert_eq!(*bytes, u64::try_from(4 * page).expect("a size"));
            assert!(
                *errno == Errno::NOMEM || *errno == Errno::PERM,
                "refused with {errno}"
            );
        }
        other => panic!("not refused as locked: {other:?}"),
    }
}
