// SPDX-License-Identifier: Apache-2.0

//! What the observers' tests in a namespace of their own share: the
//! namespace entered ([`entered`]) and its kernel asked over route netlink
//! ([`Rtnetlink`]); and what the shipper's oracle tests share: the digest
//! every schema they read is pinned by -- OpenTelemetry's protocol files
//! (`protoc.rs`) and OCSF's schema (`ocsf.rs`), each held to its
//! `SHA256SUMS` ([`sha256`]).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::os::fd::OwnedFd;

use atomos_netlink::route::RouteNetlinkMessage;
use atomos_netlink::{Heard, Requests, flags};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::thread::UnshareFlags;

/// The kernel of the namespace, asked over route netlink, each request's
/// acknowledgement read by the one reading of netlink (decision 0312).
pub(crate) struct Rtnetlink {
    socket: OwnedFd,
    requests: Requests,
}

impl Rtnetlink {
    pub(crate) fn new() -> Result<Self, String> {
        let socket = atomos_syscall::net::netlink::socket(
            atomos_syscall::net::netlink::ROUTE,
            Waiting::Blocks,
        )
        .map_err(|errno| format!("a route netlink socket: {}", atomos_error::said(&errno)))?;
        Ok(Self {
            socket,
            requests: Requests::default(),
        })
    }

    /// `message` asked with `asked`'s flags, and its acknowledgement read: the
    /// kernel's refusal said as `what`'s.
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests set and take away neighbours in their namespace over route netlink, a netlink request (ci/raw-datagram-senders.tsv)"
    )]
    pub(crate) fn requested(
        &mut self,
        message: &RouteNetlinkMessage,
        asked: u16,
        what: &str,
    ) -> Result<(), String> {
        let request = self.requests.framed(message, flags::ACKNOWLEDGE | asked);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(|errno| format!("{what}: {}", atomos_error::said(&errno)))?;
        let mut answer = request.answer();
        let mut heard = vec![0; 8192];
        loop {
            let size = atomos_syscall::net::recv(&self.socket, &mut heard, RecvFlags::empty())
                .map_err(|errno| format!("{what}: {}", atomos_error::said(&errno)))?
                .length;
            match answer.read(&heard[..size], |_: RouteNetlinkMessage| {}) {
                Ok(Heard::Acknowledged) => return Ok(()),
                Ok(_) => {}
                Err(error) => return Err(format!("{what}: {}", atomos_error::said(&error))),
            }
        }
    }
}

/// The process given a user and a network namespace of its own, its user
/// and group mapped to themselves: what a process with one thread may --
/// and IPv6 off on every card made in it, so that its neighbour table holds
/// what the tests write alone: a card that is up and has a carrier ([`wire`])
/// otherwise holds an entry for each IPv6 multicast group it sends to
/// (seen on a build VM as 201 of the 200 neighbours written dumped).
pub(crate) fn entered() -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET).map_err(
        |errno| {
            format!(
                "a user and a network namespace: {}",
                atomos_error::said(&errno)
            )
        },
    )?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
        (
            "/proc/sys/net/ipv6/conf/default/disable_ipv6",
            "1".to_owned(),
        ),
    ] {
        std::fs::write(file, written)
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
    Ok(())
}

/// The SHA-256 of `bytes`, in hexadecimal, as `SHA256SUMS` writes it.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}
