// SPDX-License-Identifier: Apache-2.0

//! A connection whose process can open no more descriptors: the kernel
//! hands over what fits and says it cut the rest (`MSG_CTRUNC`), and the
//! connection ends rather than read a message without the descriptors that
//! came with it. A test binary of its own, since it lowers the limit of the
//! whole process for its length.

use std::fs::File;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_varlink::connection::{Connection, Descriptors, Error};

/// How many descriptors the process has open.
fn open() -> u64 {
    let count = std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count();
    u64::try_from(count).expect("a count")
}

#[test]
fn descriptors_the_kernel_could_not_hand_over_end_the_connection() {
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let mut connection = Connection::new(ours, 64, Descriptors::Taken);
    let file = File::open("/proc/self/stat").expect("a file");
    let copies = vec![file.as_fd(); 16];
    sendmsg(&theirs, b"{}\0", &copies, SendFlags::NOSIGNAL).expect("sent");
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
    let error = filled.expect_err("cut");
    assert!(matches!(error, Error::DescriptorsCut));
    assert_eq!(
        error.to_string(),
        "descriptors that came were cut by the kernel"
    );
}
