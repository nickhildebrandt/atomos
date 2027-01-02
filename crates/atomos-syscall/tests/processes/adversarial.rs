// SPDX-License-Identifier: MIT OR Apache-2.0

//! The adversarial cases of archreview-r37's strand Q2 (`r37q2b.rs`), each
//! a test of its own: what a receive says of a record cut to its buffer,
//! the most descriptors a message carries beside its sender's credentials,
//! a directory read once it is removed and records of it that are none, a
//! child followed through its pidfd, and the Landlock ABI. The strand's
//! three cases of `io::take_inherited` and its unmapped sender are tests of
//! the `io` and `net` topics already:
//!
//! - its socket and its file made after the start, at the number a
//!   variable names -- refused since the record of the start (SC-21),
//!   where the strand saw its socket taken:
//!   `a_descriptor_made_after_the_start_at_a_number_named_is_refused`; and
//!   a file handed that is no socket:
//!   `a_variable_that_names_no_socket_or_no_number_is_refused`;
//! - its second thread: `a_process_running_a_second_thread_takes_nothing`;
//! - its unmapped sender:
//!   `an_unmapped_peer_is_the_overflow_user_to_both_readers`.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixDatagram;

use atomos_error::said;
use atomos_syscall::fs::{Dir, DirEntry};
use atomos_syscall::net::sockopt::set_socket_passcred;
use atomos_syscall::net::{
    AddressFamily, MAX_DESCRIPTORS, RecvFlags, SendFlags, SocketAddrUnix, SocketType, bind,
    recvmsg, sendmsg, sendto, socket,
};
use atomos_syscall::process::{
    ChildStatus, PidfdFlags, pidfd_ended, pidfd_open, pidfd_send_signal, waitid_pidfd,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, WaitIdOptions};
use atomos_test_harness::Failed;

use crate::{Part, Test};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_datagram_cut_to_the_buffer_is_said_cut_with_and_without_asking_its_length",
        body: a_datagram_cut_to_the_buffer_is_said_cut_with_and_without_asking_its_length,
    },
    Test {
        name: "the_most_descriptors_a_message_carries_come_beside_the_sender_s_credentials",
        body: the_most_descriptors_a_message_carries_come_beside_the_sender_s_credentials,
    },
    Test {
        name: "a_removed_directory_is_read_as_one_error",
        body: a_removed_directory_is_read_as_one_error,
    },
    Test {
        name: "a_directory_record_of_a_length_that_is_none_or_without_its_nul_is_refused",
        body: a_directory_record_of_a_length_that_is_none_or_without_its_nul_is_refused,
    },
    Test {
        name: "a_child_is_stopped_continued_ended_and_reaped_once_through_its_pidfd",
        body: a_child_is_stopped_continued_ended_and_reaped_once_through_its_pidfd,
    },
    Test {
        name: "a_running_child_s_pidfd_waits_for_nothing_where_it_is_asked_not_to",
        body: a_running_child_s_pidfd_waits_for_nothing_where_it_is_asked_not_to,
    },
    Test {
        name: "a_realtime_signal_s_number_is_kept_in_the_end_it_caused",
        body: a_realtime_signal_s_number_is_kept_in_the_end_it_caused,
    },
    Test {
        name: "the_kernel_says_its_landlock_abi",
        body: the_kernel_says_its_landlock_abi,
    },
];

/// The topic's child parts: none, as each test runs in the parent.
pub(crate) const PARTS: &[Part] = &[];

/// A datagram socket bound beneath `directory`, one to send from, and the
/// address of the first.
fn bound(directory: &std::path::Path) -> Result<(OwnedFd, OwnedFd, SocketAddrUnix), Failed> {
    let name = SocketAddrUnix::new(directory.join("r")).map_err(|error| said(&error))?;
    let made = || socket(AddressFamily::UNIX, SocketType::DGRAM, None);
    let receiver = made().map_err(|error| said(&error))?;
    bind(&receiver, &name).map_err(|error| said(&error))?;
    let sender = made().map_err(|error| said(&error))?;
    Ok((receiver, sender, name))
}

/// Technique: boundary (64 bytes into 16, with `MSG_TRUNC` and without);
/// oracle: unix(7) and recvmsg(2) -- `MSG_TRUNC` in the message's flags
/// where a datagram was longer than the buffer, and with `MSG_TRUNC` asked
/// the datagram's whole length returned (archreview-r28 Q2-1, r20 H-1).
#[expect(
    clippy::disallowed_methods,
    reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
)]
fn a_datagram_cut_to_the_buffer_is_said_cut_with_and_without_asking_its_length()
-> Result<(), Failed> {
    let directory =
        atomos_testkit::shallow::directory("syscall-datagram").map_err(|error| said(&error))?;
    let (receiver, sender, name) = bound(directory.path())?;
    let message = [7_u8; 64];
    let mut buffer = [0_u8; 16];
    sendto(&sender, &message, &name).map_err(|error| said(&error))?;
    let asked = recvmsg(&receiver, &mut buffer, RecvFlags::TRUNC).map_err(|error| said(&error))?;
    assert_eq!(
        (asked.length, asked.full_length, asked.data_cut),
        (16, 64, true)
    );
    sendto(&sender, &message, &name).map_err(|error| said(&error))?;
    let unasked =
        recvmsg(&receiver, &mut buffer, RecvFlags::empty()).map_err(|error| said(&error))?;
    assert_eq!(
        (unasked.length, unasked.data_cut, unasked.descriptors_cut),
        (16, true, false)
    );
    Ok(())
}

/// Technique: boundary (`MAX_DESCRIPTORS` descriptors, the kernel's
/// `SCM_MAX_FD`, with `SO_PASSCRED` on); oracle: unix(7) -- the receive's
/// control data holds every descriptor and the credentials, nothing cut
/// (archreview-r28 Q2-3).
fn the_most_descriptors_a_message_carries_come_beside_the_sender_s_credentials()
-> Result<(), Failed> {
    let (one, two) = UnixDatagram::pair().map_err(|error| said(&error))?;
    set_socket_passcred(&two, true).map_err(|error| said(&error))?;
    let file = std::fs::File::open("/dev/null").map_err(|error| said(&error))?;
    let many: Vec<BorrowedFd<'_>> = (0..MAX_DESCRIPTORS).map(|_| file.as_fd()).collect();
    sendmsg(&one, b"x", &many, SendFlags::empty()).map_err(|error| said(&error))?;
    let mut buffer = [0_u8; 4];
    let heard = recvmsg(&two, &mut buffer, RecvFlags::empty()).map_err(|error| said(&error))?;
    assert_eq!(
        (
            heard.descriptors.len(),
            heard.descriptors_cut,
            heard.credentials.is_some()
        ),
        (MAX_DESCRIPTORS, false, true)
    );
    Ok(())
}

/// Technique: state transition (a directory opened, then removed);
/// oracle: getdents64(2) -- `ENOENT` for a directory removed -- and the
/// iterator's contract that an error is yielded once and ends the reading
/// (archreview-r28 Q2-6).
fn a_removed_directory_is_read_as_one_error() -> Result<(), Failed> {
    let gone = tempfile::tempdir().map_err(|error| said(&error))?;
    let opened = OwnedFd::from(std::fs::File::open(gone.path()).map_err(|error| said(&error))?);
    drop(gone);
    let read: Vec<_> = Dir::read_from(&opened)
        .map_err(|error| said(&error))?
        .collect();
    assert!(matches!(read.as_slice(), [Err(_)]), "{read:?}");
    Ok(())
}

/// A `linux_dirent64` record of the regular file `name`, of its own length
/// or of `length`.
fn record(name: &[u8], length: Option<u16>) -> Vec<u8> {
    let whole = (19 + name.len() + 1).div_ceil(8) * 8;
    let mut record = vec![0_u8; whole];
    let said = length.unwrap_or_else(|| u16::try_from(whole).unwrap_or(u16::MAX));
    record[16..18].copy_from_slice(&said.to_ne_bytes());
    record[18] = libc::DT_REG;
    record[19..19 + name.len()].copy_from_slice(name);
    record
}

/// Technique: boundary (a record length of 4, below the header; 0; 65535,
/// beyond the bytes; a name filling its record with no NUL); oracle: the
/// kernel's `linux_dirent64` -- a record holds its header and a NUL-ended
/// name within its length -- and the reader's contract that one that does
/// not is refused, never read past (archreview-r20 H-6).
fn a_directory_record_of_a_length_that_is_none_or_without_its_nul_is_refused() -> Result<(), Failed>
{
    for length in [4_u16, 0, u16::MAX] {
        let mut bytes = record(b"first", None);
        bytes.extend(record(b"second", Some(length)));
        bytes.extend(record(b"third", None));
        if let Ok(read) = DirEntry::read(&bytes) {
            return Err(format!("a record length of {length} read as {read:?}").into());
        }
    }
    let mut unended = record(b"abc", None);
    let end = unended.len();
    unended[19..end].fill(b'z');
    match DirEntry::read(&unended) {
        Ok(read) => Err(format!("a name without its NUL read as {read:?}").into()),
        Err(_) => Ok(()),
    }
}

/// A child sleeping `seconds`, and its pidfd opened with `flags`.
fn sleeping(seconds: &str, flags: PidfdFlags) -> Result<(std::process::Child, OwnedFd), Failed> {
    let child = atomos_testkit::run::command("/bin/sleep")
        .arg(seconds)
        .spawn()
        .map_err(|error| format!("started: {}", said(&error)))?;
    let pid = Pid::from_child(child.id()).ok_or("no ID")?;
    let process = pidfd_open(pid, flags).map_err(|error| said(&error))?;
    Ok((child, process))
}

/// Technique: state transition (running, stopped, continued, ended by
/// `SIGTERM`, reaped, waited for again), ported from rustix's
/// `tests/process/pidfd.rs` `test_pidfd_send_signal`; oracle:
/// `pidfd_send_signal(2)` and waitid(2) with `P_PIDFD` -- the end said by
/// its signal, `ECHILD` once it is reaped, and the pidfd readable from its
/// end on.
fn a_child_is_stopped_continued_ended_and_reaped_once_through_its_pidfd() -> Result<(), Failed> {
    let (mut child, process) = sleeping("30", PidfdFlags::empty())?;
    assert_eq!(pidfd_ended(&process), Ok(false));
    for signal in [Signal::STOP, Signal::CONT, Signal::TERM] {
        pidfd_send_signal(&process, signal).map_err(|error| said(&error))?;
    }
    let ended = waitid_pidfd(&process, WaitIdOptions::EXITED);
    assert_eq!(ended, Ok(Some(ChildStatus::Killed(Signal::TERM))));
    let again = waitid_pidfd(&process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
    assert_eq!(again, Err(Errno::CHILD));
    assert_eq!(pidfd_ended(&process), Ok(true));
    // Reaped through the pidfd already: the standard library finds none.
    let _ = child.try_wait();
    Ok(())
}

/// Technique: state transition (a pidfd made non-blocking, its child
/// running, then ended), ported from rustix's `tests/process/pidfd.rs`
/// `test_pidfd_poll`; oracle: `pidfd_open(2)`'s `PIDFD_NONBLOCK` --
/// `EAGAIN` from a wait of a running child -- `WNOHANG`, and poll(2) on
/// the pidfd, readable once the child ended.
#[expect(
    clippy::disallowed_methods,
    reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
fn a_running_child_s_pidfd_waits_for_nothing_where_it_is_asked_not_to() -> Result<(), Failed> {
    let (mut child, process) = sleeping("1", PidfdFlags::NONBLOCK)?;
    assert_eq!(
        waitid_pidfd(&process, WaitIdOptions::EXITED),
        Err(Errno::AGAIN)
    );
    let unwaited = waitid_pidfd(&process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
    assert!(
        matches!(unwaited, Ok(None) | Err(Errno::AGAIN)),
        "{unwaited:?}"
    );
    let mut asked = [atomos_syscall::event::PollFd::new(
        &process,
        atomos_syscall::event::PollFlags::IN,
    )];
    atomos_syscall::event::poll(&mut asked, None).map_err(|error| said(&error))?;
    assert_eq!(
        waitid_pidfd(&process, WaitIdOptions::EXITED),
        Ok(Some(ChildStatus::Exited(0)))
    );
    let _ = child.try_wait();
    Ok(())
}

/// Technique: partition (a realtime signal, `SIGRTMIN` + 3, which no
/// constant names); oracle: waitid(2)'s `si_status` -- the number of the
/// signal that ended the child, kept by `Signal::from_raw`.
fn a_realtime_signal_s_number_is_kept_in_the_end_it_caused() -> Result<(), Failed> {
    let (mut child, process) = sleeping("30", PidfdFlags::empty())?;
    let realtime = Signal::from_raw(libc::SIGRTMIN() + 3);
    pidfd_send_signal(&process, realtime).map_err(|error| said(&error))?;
    let ended = waitid_pidfd(&process, WaitIdOptions::EXITED);
    let _ = child.try_wait();
    assert!(
        matches!(ended, Ok(Some(ChildStatus::Killed(signal))) if signal.as_raw() == libc::SIGRTMIN() + 3),
        "{ended:?}"
    );
    Ok(())
}

/// Technique: scenario; oracle: landlock(7) -- `landlock_create_ruleset`
/// with `LANDLOCK_CREATE_RULESET_VERSION` answers the ABI the kernel speaks
/// (archreview-r28 Q2-5).
fn the_kernel_says_its_landlock_abi() -> Result<(), Failed> {
    let version = atomos_syscall::landlock::landlock_abi_version().map_err(|error| said(&error))?;
    assert!(version >= 1, "ABI {version}");
    Ok(())
}
