// SPDX-License-Identifier: Apache-2.0

//! The process's table of descriptors, held full: what a server meets when
//! its clients or a leak have taken every descriptor it may have --
//! `accept(2)` and every `open(2)` fail with `EMFILE` -- made by the
//! process's own soft limit, never by opening descriptors until the kernel
//! refuses one.
//!
//! The limit is the whole process's: a test holds the table full only in a
//! process of its own, its test binary run again for that one test, so
//! that no other test of the run meets it.

use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The process's table of descriptors held full: its soft limit lowered to
/// the descriptors it holds, the last of them a spare the test frees
/// ([`Full::free`]) for one descriptor to be taken again; the limit as it
/// was once this is dropped.
///
/// ```standalone_crate
/// use atomos_testkit::descriptors::Full;
///
/// // A doc test of its own crate is a process of its own, as a test that
/// // holds the table full must be.
/// let mut full = Full::held();
/// let refused = std::fs::File::open("/dev/null").expect_err("no descriptor left");
/// assert_eq!(refused.raw_os_error(), Some(24));
/// // One freed, and taken: the table full again.
/// full.free();
/// let taken = std::fs::File::open("/dev/null")?;
/// assert!(std::fs::File::open("/dev/null").is_err());
/// // Dropped, the limit is as it was.
/// drop((taken, full));
/// std::fs::File::open("/dev/null")?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Full {
    spare: Option<OwnedFd>,
    before: Rlimit,
}

impl Full {
    /// The table held full from now on.
    ///
    /// # Panics
    ///
    /// Where the limit cannot be read or lowered, or `/dev/null` not
    /// opened: a test that cannot fill the table cannot run.
    #[must_use]
    pub fn held() -> Self {
        let before = getrlimit(Resource::Nofile).expect("the limit of descriptors read");
        // open(2) takes the lowest descriptor free: every one below the
        // spare is held already, and a limit one past it leaves none.
        let spare = OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null opened"));
        let past = u64::try_from(spare.as_raw_fd()).expect("a descriptor is no negative") + 1;
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(past),
                maximum: before.maximum,
            },
        )
        .expect("the limit of descriptors lowered");
        Self {
            spare: Some(spare),
            before,
        }
    }

    /// The spare closed: one descriptor is free, and the next taken fills
    /// the table again.
    pub fn free(&mut self) {
        self.spare = None;
    }
}

impl Drop for Full {
    fn drop(&mut self) {
        // The limit the process had before: raising the soft limit back to
        // what it was never exceeds the hard one, which was not lowered.
        let _ = setrlimit(Resource::Nofile, self.before);
    }
}

#[cfg(test)]
mod tests {
    use super::Full;

    /// The test that runs alone in a child, the table held full.
    const CHILD: &str = "ATOMOS_TESTKIT_DESCRIPTORS_CHILD";

    #[test]
    fn a_full_table_refuses_a_descriptor_until_the_spare_is_freed_and_then_one() {
        let name = "descriptors::tests::a_full_table_refuses_a_descriptor_until_the_spare_is_freed_and_then_one";
        if std::env::var_os(CHILD).is_none() {
            let output = crate::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(crate::timeout::Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let opened = || std::fs::File::open("/dev/null").map_err(|error| error.raw_os_error());
        let mut full = Full::held();
        assert_eq!(opened().err(), Some(Some(24)), "EMFILE while it is full");
        full.free();
        let taken = opened().expect("the freed descriptor taken");
        assert_eq!(opened().err(), Some(Some(24)), "full again after one");
        drop(full);
        let _another = opened().expect("the limit as it was");
        drop(taken);
    }
}
