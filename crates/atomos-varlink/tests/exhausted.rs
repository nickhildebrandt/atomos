// SPDX-License-Identifier: Apache-2.0

//! A connection whose process can open no more descriptors: the kernel
//! hands over what fits and says it cut the rest (`MSG_CTRUNC`), and the
//! connection ends rather than read a message without the descriptors that
//! came with it -- or, told to mark them, reads that message marked and
//! goes on. A test binary of its own, since it lowers the limit of the
//! whole process for its length.

use std::fs::File;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_varlink::connection::{Connection, Descriptors, Error, Filled};

/// How many descriptors the process has open.
fn open() -> u64 {
    let count = std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count();
    u64::try_from(count).expect("a count")
}

/// One read of `connection`, a message with sixteen descriptors sent on
/// `theirs` first, while the process has room for two of them.
fn filled_with_room_for_two(
    connection: &mut Connection,
    theirs: &UnixStream,
) -> Result<Filled, Error> {
    let file = File::open("/proc/self/stat").expect("a file");
    let copies = vec![file.as_fd(); 16];
    sendmsg(
        theirs,
        b"{\"parameters\":{}}\0",
        &copies,
        SendFlags::NOSIGNAL,
    )
    .expect("sent");
    let before = getrlimit(Resource::Nofile).expect("the limit");
    // Room for two of the sixteen, the listing of the directory counted.
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(open() + 1),
            maximum: before.maximum,
        },
    )
    .expect("lowered");
    let filled = connection.fill();
    setrlimit(Resource::Nofile, before).expect("restored");
    filled
}

/// Verifies: R22.33. Technique: fault-injection. Oracle: observation.
///
/// The kernel's cut, injected by the process's descriptor limit (the
/// review archreview-r21's R21-11): a connection that takes descriptors
/// ends; one that marks them reads the message marked, with the two the
/// kernel handed over, and reads the next message whole.
#[test]
fn descriptors_the_kernel_could_not_hand_over_end_the_connection_or_mark_their_message() {
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Taken);
    let filled = filled_with_room_for_two(&mut connection, &theirs);
    let error = filled.expect_err("cut");
    assert!(matches!(error, Error::DescriptorsCut));
    assert_eq!(
        error.to_string(),
        "descriptors that came were cut by the kernel"
    );
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Marked);
    assert_eq!(
        filled_with_room_for_two(&mut connection, &theirs).expect("read"),
        Filled::Read
    );
    let marked = connection
        .received()
        .expect("a message")
        .expect("the message read");
    assert!(marked.cut);
    assert_eq!(marked.descriptors.len(), 2);
    sendmsg(&theirs, b"{\"parameters\":{}}\0", &[], SendFlags::NOSIGNAL).expect("sent");
    assert_eq!(connection.fill().expect("read"), Filled::Read);
    let whole = connection
        .received()
        .expect("a message")
        .expect("the message read");
    assert!(!whole.cut);
    assert_eq!(whole.descriptors.len(), 0);
}
