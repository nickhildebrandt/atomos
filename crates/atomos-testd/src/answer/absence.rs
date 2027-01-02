// SPDX-License-Identifier: Apache-2.0

//! What the machine has not, asked of the kernel itself: a path nothing is
//! at, and an address family the kernel has no protocol for -- the two ways
//! a running machine shows that it has no Bluetooth (decision 0406), the
//! class of devices the stack registers as it loads absent, and its family
//! answered `EAFNOSUPPORT`.

use std::path::Path;

use atomos_error::said;
use atomos_program_manifest::facts;
use atomos_syscall::net::{AddressFamily, SocketType, socket};
use atomos_syscall_process::Errno;

use super::{Answer, value};

/// What the filesystem answered of a path nothing is at: the raw answer an
/// absence holds by (roadmap M0.268).
const NOT_THERE: &str = "no such file or directory";

/// Where the kernel says of the thread that asks whether a system call
/// filter holds it, in its `Seccomp:` line: a filter is a thread's
/// (seccomp(2)), and the thread that reads this is the one that then makes
/// the socket.
pub(super) const STATUS: &str = "/proc/thread-self/status";

/// Whether nothing of any kind is at `path`, asked of the filesystem
/// itself: a link is something, whatever it points at. Only "no such file
/// or directory" holds; a path that could not be looked at was not seen to
/// be absent.
pub(super) fn absent(path: &Path) -> Answer {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Answer::Ok(value(NOT_THERE)),
        Err(error) => Answer::Failed(format!(
            "{} could not be looked at: {}",
            path.display(),
            said(&error)
        )),
        Ok(found) => Answer::Failed(format!(
            "{} is there, {}",
            path.display(),
            if found.is_dir() {
                "a directory"
            } else if found.is_symlink() {
                "a symbolic link"
            } else {
                "a file"
            }
        )),
    }
}

/// Whether the kernel has no address family numbered `family`: `socket(2)`
/// of it answers `EAFNOSUPPORT`. Asked outside every system call filter,
/// or under the claims' unit's, which answers `EAFNOSUPPORT` for every
/// family it refuses too and passes the families of
/// [`facts::claims_passed`] to the kernel: under a filter, the answer for
/// one of those alone is the kernel's (the coordinator's ruling of
/// 2027-01-02, (a)). The asking thread's own `status`, [`STATUS`] on a
/// machine, says whether a filter holds.
pub(super) fn family_unsupported(status: &Path, family: u16) -> Answer {
    let status = match std::fs::read_to_string(status) {
        Ok(status) => status,
        Err(error) => {
            return Answer::Failed(format!(
                "{} could not be read, so whether a filter answers for the kernel is \
                 unknown: {}",
                status.display(),
                said(&error)
            ));
        }
    };
    let made = socket(AddressFamily::from_raw(family), SocketType::RAW, None).map(drop);
    let passed = facts::claims_passed().any(|number| number == u32::from(family));
    judged(family, filtering(&status).map(|mode| (mode, passed)), made)
}

/// The mode the `Seccomp:` line of a process's `status` names where it is
/// not `0`, the kernel's word for no filter at all; `None` where it is `0`.
/// A status without the line is said as the filter's mode unknown.
fn filtering(status: &str) -> Option<String> {
    let mode = status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))
        .map(str::trim);
    match mode {
        Some("0") => None,
        Some(mode) => Some(mode.to_owned()),
        None => Some("unknown".to_owned()),
    }
}

/// What the answer to `socket(2)` of `family`, `made`, says, asked under
/// the filter `filtered` names, if any, with whether that filter passes
/// the family to the kernel: the kernel has not the family where it
/// refused it with `EAFNOSUPPORT`, under no filter or one that passes the
/// family; under one that does not, the filter's own answer is no
/// witness.
fn judged(family: u16, filtered: Option<(String, bool)>, made: Result<(), Errno>) -> Answer {
    if let Some((mode, false)) = filtered {
        return Answer::Failed(format!(
            "the daemon runs under a system call filter (Seccomp: {mode}), which answers \
             EAFNOSUPPORT as the kernel does for a family it does not pass, and family \
             {family} is none it passes, so its answer is no witness"
        ));
    }
    match made {
        Err(errno) if errno == Errno::AFNOSUPPORT => Answer::Ok(value(format!(
            "socket(2) of family {family}: {}",
            said(&errno)
        ))),
        Err(errno) => Answer::Failed(format!(
            "socket(2) of family {family} was refused with {}, not as a family the kernel \
             has not: the kernel has it",
            said(&errno)
        )),
        Ok(()) => Answer::Failed(format!(
            "socket(2) of family {family} made a socket: the kernel has the family"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_error::said;
    use atomos_program_manifest::facts;
    use atomos_syscall::net::AddressFamily;
    use atomos_syscall_process::Errno;

    use super::super::value;
    use super::{Answer, NOT_THERE, STATUS, absent, family_unsupported, filtering, judged};

    /// Verifies: REQ-PERIPHERAL-133. Technique: partition. Oracle:
    /// specification (lstat(2)).
    #[test]
    fn a_path_is_absent_only_where_nothing_of_any_kind_is() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-absent-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        assert_eq!(absent(&at.join("nothing")), Answer::Ok(value(NOT_THERE)));
        std::fs::write(at.join("file"), b"").expect("written");
        std::os::unix::fs::symlink("nothing", at.join("dangling")).expect("linked");
        let failed = |name: &str| match absent(&at.join(name)) {
            Answer::Failed(why) => why,
            other => panic!("{name}: {other:?}"),
        };
        assert!(failed("file").ends_with("/file is there, a file"));
        assert!(failed(".").ends_with(" is there, a directory"));
        // A link is something, wherever it points.
        assert!(failed("dangling").ends_with("/dangling is there, a symbolic link"));
        // Below a file nothing can be looked for: not seen to be absent.
        assert!(
            failed("file/below").contains("/file/below could not be looked at: "),
            "{}",
            failed("file/below")
        );
    }

    /// Verifies: REQ-PERIPHERAL-133. Technique: decision-table. Oracle:
    /// specification (socket(2), `proc_pid_status(5)`).
    #[test]
    fn a_family_is_unsupported_only_where_the_kernel_says_so_outside_every_filter() {
        assert_eq!(
            filtering("Name:\ttestd\nSeccomp:\t0\nSeccomp_filters:\t0\n"),
            None
        );
        assert_eq!(
            filtering("Seccomp:\t2\nSeccomp_filters:\t1\n"),
            Some("2".to_owned())
        );
        assert_eq!(filtering("Name:\ttestd\n"), Some("unknown".to_owned()));

        let unsupported = Answer::Ok(value(format!(
            "socket(2) of family 31: {}",
            said(&Errno::AFNOSUPPORT)
        )));
        assert_eq!(judged(31, None, Err(Errno::AFNOSUPPORT)), unsupported);
        let failed = |filtered: Option<(String, bool)>, made: Result<(), Errno>| match judged(
            31, filtered, made,
        ) {
            Answer::Failed(why) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            failed(Some(("2".to_owned(), false)), Err(Errno::AFNOSUPPORT)),
            "the daemon runs under a system call filter (Seccomp: 2), which answers \
             EAFNOSUPPORT as the kernel does for a family it does not pass, and family 31 \
             is none it passes, so its answer is no witness"
        );
        assert_eq!(
            failed(None, Ok(())),
            "socket(2) of family 31 made a socket: the kernel has the family"
        );
        assert!(
            failed(None, Err(Errno::PERM)).starts_with("socket(2) of family 31 was refused with "),
            "{}",
            failed(None, Err(Errno::PERM))
        );
    }

    /// Verifies: REQ-PERIPHERAL-133 under the coordinator's ruling of
    /// 2027-01-02, (a) (2): under the claims' unit's filter, which passes
    /// Bluetooth's family to the kernel, the kernel's `EAFNOSUPPORT` is a
    /// witness, and a socket made or another refusal still fails; a family
    /// the unit does not pass stays no witness whatever is answered.
    /// Technique: decision-table. Oracle: specification (socket(2),
    /// systemd.exec(5) `RestrictAddressFamilies=`).
    #[test]
    fn under_the_claims_unit_s_filter_a_family_it_passes_alone_is_witnessed() {
        assert!(facts::claims_passed().any(|number| number == 31));
        assert!(
            !facts::claims_passed().any(|number| number == u32::from(AddressFamily::VSOCK.raw()))
        );
        let walled = |passed: bool, made: Result<(), Errno>| {
            judged(31, Some(("2".to_owned(), passed)), made)
        };
        assert_eq!(
            walled(true, Err(Errno::AFNOSUPPORT)),
            Answer::Ok(value(format!(
                "socket(2) of family 31: {}",
                said(&Errno::AFNOSUPPORT)
            )))
        );
        assert!(matches!(walled(true, Ok(())), Answer::Failed(why)
                if why == "socket(2) of family 31 made a socket: the kernel has the family"));
        assert!(matches!(walled(true, Err(Errno::PERM)), Answer::Failed(why)
                if why.starts_with("socket(2) of family 31 was refused with ")));
        for made in [Err(Errno::AFNOSUPPORT), Ok(()), Err(Errno::PERM)] {
            assert!(
                matches!(walled(false, made), Answer::Failed(why) if why.ends_with("is no witness")),
                "{made:?}"
            );
        }
    }

    /// Verifies: REQ-PERIPHERAL-133. Technique: scenario. Oracle:
    /// specification (unix(7): every kernel has the local family).
    #[test]
    fn a_family_every_kernel_has_is_no_family_it_has_not() {
        // Whatever filter holds the test, the local family is never
        // answered as missing: a socket made, or the filter said.
        let asked = family_unsupported(Path::new(STATUS), AddressFamily::UNIX.raw());
        assert!(
            matches!(&asked, Answer::Failed(why) if why.ends_with("the kernel has the family")
                || why.ends_with("is no witness")),
            "{asked:?}"
        );
        // And a status that cannot be read leaves it unjudged as a failure.
        let unread = family_unsupported(Path::new("/nonexistent/status"), 31);
        assert!(
            matches!(&unread, Answer::Failed(why)
                if why.starts_with("/nonexistent/status could not be read, so whether a filter")),
            "{unread:?}"
        );
    }
}
