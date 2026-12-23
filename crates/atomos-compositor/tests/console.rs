// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's filter against switching the consoles (decision 0293,
//! rule 2), run by the kernel: a test puts a thread of its own under it,
//! which leaves the rest of the test's process as it was, or runs itself
//! again in a process the filter may end.

use std::os::unix::process::ExitStatusExt as _;
use std::process::Stdio;

use atomos_compositor::console;
use atomos_syscall::fs::{ioctl_blksszget, ioctl_vt_openqry};
use atomos_syscall::seccomp::Action;
use atomos_syscall_process::Errno;

/// Set in the test's own process when it runs itself again.
const CHILD: &str = "ATOMOS_COMPOSITOR_CONSOLE_TEST_CHILD";

/// `SIGSYS`, which a seccomp filter's `KillProcess` ends a process by.
const SIGSYS: i32 = 31;

/// What a pipe is answered for a request of the console's kind and for one
/// of a block device's, asked in a thread under `install`.
fn asked_under(
    install: impl FnOnce() -> Result<(), console::Error> + Send + 'static,
) -> (Result<u32, Errno>, Result<u32, Errno>) {
    std::thread::spawn(move || {
        install().expect("the filter is put in place");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        (ioctl_vt_openqry(&reader), ioctl_blksszget(&reader))
    })
    .join()
    .expect("the thread ended")
}

#[test]
fn a_request_of_the_console_s_kind_is_answered_by_the_filter_and_every_other_runs() {
    // Unfiltered, a pipe is no console and no block device: the kernel
    // answers both requests `ENOTTY`.
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    assert_eq!(ioctl_vt_openqry(&reader), Err(Errno::NOTTY));
    assert_eq!(ioctl_blksszget(&reader), Err(Errno::NOTTY));
    // Under the filter, answered as a call the kernel lacks so the thread
    // lives to tell: `VT_OPENQRY`, the kind's first request, is never made,
    // and `BLKSSZGET` (0x1268) runs as it did.
    let answers = asked_under(|| {
        atomos_syscall::thread::set_no_new_privs(true).map_err(console::Error::NoNewPrivs)?;
        atomos_syscall::seccomp::seccomp_set_mode_filter(&console::filter(Action::Unsupported)?)
            .map_err(console::Error::Filter)
    });
    assert_eq!(answers, (Err(Errno::NOSYS), Err(Errno::NOTTY)));
}

#[test]
fn the_compositor_s_own_filter_ends_it_at_a_console_s_request() {
    if std::env::var_os(CHILD).is_some() {
        // The test again, in a process of its own: put under the
        // compositor's filter, a request of another kind runs, and the
        // console's ends the process before the call is made.
        console::refuse_console_switches().expect("the filter is put in place");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(ioctl_blksszget(&reader), Err(Errno::NOTTY));
        let survived = ioctl_vt_openqry(&reader);
        panic!("a console's request was answered {survived:?}");
    }
    let status = atomos_testkit::run::command(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "the_compositor_s_own_filter_ends_it_at_a_console_s_request",
        ])
        .env(CHILD, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("the test again");
    assert_eq!(status.signal(), Some(SIGSYS), "{status:?}");
    // In this process, the filter in a thread of its own, which asks
    // nothing of the console's kind: the request of another kind runs there
    // as well.
    let answer = std::thread::spawn(|| {
        console::refuse_console_switches().expect("the filter is put in place");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        ioctl_blksszget(&reader)
    })
    .join()
    .expect("the thread ended");
    assert_eq!(answer, Err(Errno::NOTTY));
}
