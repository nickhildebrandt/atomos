// SPDX-License-Identifier: Apache-2.0

//! The assertion daemon running inside the guest, `atomos-testd COMMAND`:
//! its words read by its tree ([`atomos_testd::command_line`]), which
//! answers `--help` and `--version` and refuses what it does not read with
//! the usage status, and the command they name run ([`program::run`]). A
//! test image's unit starts it as `verify`; every other command is the
//! daemon run again by a prober, a claim's script, a breaker or a test.
//!
//! It reads the claims the build derived from the configuration, asks the
//! machine about each of them, and says what it found. It is in **test images
//! only**: a shipped image contains neither this binary nor anything that
//! talks to it ([§5](../../../CONTRIBUTING.md)).
//!
//! That is also why it runs without the hardening baseline every other unit
//! gets. A checker confined to what the hardening allows it to see would be
//! answering a different question from the one it was asked — and it is in no
//! image an operator ever boots.
//!
//! Handed another machine's claims through QEMU's firmware configuration
//! device, it is also the prober on the other end of that machine's wires
//! (Q-144, [`probe`]): what the machine itself can only say is asked
//! elsewhere -- a port from a network, traffic between two -- it asks from
//! there. To be the network a machine joins and what a probe reaches, it runs
//! itself again inside a network namespace, as `serve-dhcp` and `listen`; to
//! be the world's resolvers, over UDP, TCP and TLS, as `serve-dns` ([`dns`]);
//! and to be the provider the machine keeps its domain with, as
//! `serve-update` and, behind socat's TLS, `serve-provider` ([`provider`]); and to be the server of a page the
//! project's tests ask the machine for, behind socat's TLS again, as
//! `serve-page` ([`page`]). To be the scanners of a person's network, it
//! stands them up behind the machine, published by multicast DNS, as
//! `serve-scanners`, and asks the machine's scan service about them as an
//! app does, as `ask-scanner` ([`scanners`]). On a machine that joins a WLAN it stands
//! for the access point, as `air`: a simulated radio of its own, bridged to
//! the prober's wire ([`radios`]). A TLS server of the machine's it audits
//! from there as `audit-tls` ([`tls`]), its SSH server as `audit-ssh`
//! ([`ssh`]), and holds a certificate to its
//! horizon as `horizon` -- from there, and on a machine that asks another
//! ([`horizon`]); and a handshake from a forged
//! source, and a flood of them, it sends and watches for there as
//! `send-syn`, `watch-segments` and `flood-syns` ([`probe::forged`]). And
//! on the machine itself it runs the ingress program in a process of its
//! own as `xdp-stopped`, which it stops and continues as the runs go on
//! (`xdp-verdicts`). And, run by an operator's test of a measurement's, it
//! times what reading the system from its slot costs, as `read-cost`
//! ([`read_cost`]).
//!
//! The format it reads and the report it writes are one document,
//! [`docs/boot/testd.md`](../../../docs/boot/testd.md), because the other half
//! of both is in a crate this one may not depend on (§5).

#![forbid(unsafe_code)]

mod answer;
mod arc;
mod asked;
mod attacks;
mod breaking;
mod claim;
mod confinement;
mod coverage;
mod desktop;
mod dhcp;
mod disc;
mod dns;
mod evidence;
mod fill;
mod fixtures;
mod full;
mod hardware;
mod horizon;
mod ingress;
mod journal;
mod memory;
mod nts;
mod page;
mod probe;
mod program;
mod provider;
mod radios;
mod read_cost;
mod scanners;
mod service_manager;
mod settling;
mod signer;
mod ssh;
mod systemd;
mod threads;
mod tls;
mod tracked;
mod way;

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_testd::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    program::run(&invocation)
}
