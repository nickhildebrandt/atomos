// SPDX-License-Identifier: Apache-2.0

//! The steerer's side as the tests stand it up: a model of the kernel, a
//! model of the TPM's record of the time the machine vouches for, and the
//! steerer's socket in a directory of the test's own.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use atomos_syscall::net::{
    AddressFamily, SocketAddrUnix, SocketType, bind, connect, listen, socket,
};
use atomos_time::steering::{Change, Kernel, Moment};
use atomos_time::vouched::{Anchor, INDEX};

/// Nanoseconds in a second.
pub(crate) const NANOSECONDS: i64 = 1_000_000_000;

/// The kernel as a model: a wall clock, the last change, nothing
/// refused.
#[derive(Debug, Default)]
pub(crate) struct Model {
    /// The wall clock, in nanoseconds since 1970.
    pub(crate) wall: i64,
    /// Every change taken, in turn.
    pub(crate) changes: Vec<Change>,
}

impl Kernel for Model {
    fn now(&mut self) -> Result<Moment, i32> {
        Ok(Moment {
            seconds: self.wall.div_euclid(NANOSECONDS),
            nanoseconds: u32::try_from(self.wall.rem_euclid(NANOSECONDS)).expect("a fraction"),
        })
    }

    fn marked_synchronised(&mut self) -> Result<bool, i32> {
        Ok(false)
    }

    fn boottime(&mut self) -> Result<i64, i32> {
        Ok(0)
    }

    fn change(&mut self, change: Change) -> Result<(), i32> {
        if let Change::Step(nanoseconds) = change {
            self.wall += nanoseconds;
        }
        self.changes.push(change);
        Ok(())
    }
}

/// The TPM's record of the latest time the machine vouches for, as a
/// model shared with the test that reads it after the steerer took it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Record(pub(crate) Arc<Mutex<Held>>);

/// What [`Record`] holds.
#[derive(Debug, Default)]
pub(crate) struct Held {
    /// The count written last: none where none was.
    pub(crate) count: Option<u64>,
    /// Whether the TPM holds no record at all.
    pub(crate) missing: bool,
    /// Every count written, in turn.
    pub(crate) written: Vec<u64>,
}

impl Record {
    /// A record that holds `count`.
    pub(crate) fn holding(count: Option<u64>) -> Self {
        Self(Arc::new(Mutex::new(Held {
            count,
            ..Held::default()
        })))
    }

    /// A TPM that holds no record.
    pub(crate) fn missing() -> Self {
        Self(Arc::new(Mutex::new(Held {
            missing: true,
            ..Held::default()
        })))
    }

    /// Every count written into it, in turn.
    pub(crate) fn written(&self) -> Vec<u64> {
        self.0.lock().expect("the record").written.clone()
    }
}

impl Anchor for Record {
    fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error> {
        let held = self.0.lock().expect("the record");
        if held.missing {
            return Err(atomos_tpm::Error::Missing(INDEX));
        }
        Ok(held.count)
    }

    fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error> {
        let mut held = self.0.lock().expect("the record");
        if held.missing {
            return Err(atomos_tpm::Error::Missing(INDEX));
        }
        held.count = Some(count);
        held.written.push(count);
        Ok(())
    }
}

/// A `SOCK_SEQPACKET` socket bound in `directory`, by its descriptor
/// (§5d rule 31), and listening.
pub(crate) fn listening(directory: &std::path::Path) -> (OwnedFd, std::fs::File) {
    let opened = std::fs::File::open(directory).expect("the directory");
    let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
    let address = SocketAddrUnix::new(format!("/proc/self/fd/{}/steer", opened.as_raw_fd()))
        .expect("an address");
    bind(&listener, &address).expect("bound");
    listen(&listener, 4).expect("listening");
    (listener, opened)
}

/// A connection to the socket in `directory`.
pub(crate) fn connected(opened: &std::fs::File) -> OwnedFd {
    let client = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
    let address = SocketAddrUnix::new(format!("/proc/self/fd/{}/steer", opened.as_raw_fd()))
        .expect("an address");
    connect(&client, &address).expect("connected");
    client
}

/// The path a client connects to the socket [`listening`] bound in the
/// directory `opened` holds open: under `/proc/self/fd`, which this process
/// alone reads as the directory.
pub(crate) fn socket_path(opened: &std::fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/steer", opened.as_raw_fd()))
}
