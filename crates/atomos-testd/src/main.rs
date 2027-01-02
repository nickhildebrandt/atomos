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
//! That is also why its unit lifts the walls of the hardening baseline that
//! would hide the machine from it, each with its reason
//! (`atomos_modules::systemd::tested`, roadmap M3.259). A checker confined to
//! what the hardening allows it to see would be answering a different question
//! from the one it was asked — and it is in no image an operator ever boots.
//!
//! Handed another machine's claims through QEMU's firmware configuration
//! device, it is also the prober on the other end of that machine's wires
//! (Q-144, [`probe`]): what the machine itself can only say is asked
//! elsewhere -- a port from a network, traffic between two -- it asks from
//! there. To be the network a machine joins and what a probe reaches, it runs
//! itself again inside a network namespace, as `serve-dhcp` and `listen`; to
//! be the world's resolvers, over UDP, TCP and TLS, as `serve-dns` ([`dns`]);
//! and to be the provider the machine keeps its domain with, as
//! `serve-update` and `serve-provider`, over TLS it holds itself
//! ([`provider`]); and to be the server of a page the project's tests ask
//! the machine for, over its HTTPS again, as `serve-page` ([`page`]). To be the scanners of a person's network, it
//! stands them up behind the machine, published by multicast DNS, as
//! `serve-scanners`, and asks the machine's scan service about them as an
//! app does, as `ask-scanner` ([`scanners`]). On a machine that joins a WLAN it stands
//! for the access point, as `air`: a simulated radio of its own, bridged to
//! the prober's wire ([`radios`]). A TLS server of the machine's it audits
//! from there as `audit-tls` ([`tls`]), its SSH server as `audit-ssh`
//! ([`ssh`]), reads a page it asks by curl again through atomos's one
//! client as `ask-page` ([`probe::pages`]), and holds a certificate to its
//! horizon as `horizon` -- from there, and on a machine that asks another
//! ([`horizon`]); and a handshake from a forged
//! source, and a flood of them, it sends and watches for there as
//! `send-syn`, `watch-segments` and `flood-syns` ([`probe::forged`]). And
//! on the machine itself it runs the ingress program in a process of its
//! own as `xdp-stopped`, which it stops and continues as the runs go on
//! (`xdp-verdicts`), and marks its clock unsynchronised where it stands, for
//! a claim that needs the clock not set, as `mark-unsynchronised`
//! ([`unsynchronised`]); asks the time service's steerer as a synchronising
//! process taken over would -- a step ahead, the mark, its time kept at
//! once -- as `steer-ahead` ([`usurped`]); and, started as the program of
//! a unit a claim makes, reads the credentials systemd handed it by their
//! names, never saying what they hold, as `read-credentials`
//! ([`credentials`]). And, run by an operator's test of a measurement's, it
//! times what reading the system from its slot costs, as `read-cost`
//! ([`read_cost`]). On the machine under test, just before its first
//! summary, it says what coming up took -- as it started and as every claim
//! was answered, the moment and the processor time the machine had spent,
//! and the memory each unit holds -- which the bench's image scenarios
//! compare ([`measured`]). And, run by the desktop session's QEMU test as
//! root, it traces a rest of the desktop's through the kernel, its wakeups
//! and its frames, as `trace-rest` ([`rest_trace`]); and, for a test of the
//! way to sleep, it says which of the system's files are in memory and which
//! grew since a snapshot, as `resident-pages` ([`resident_pages`]). A breaker
//! that sets a zone in a network's view of the resolver, gives it a name's
//! address, and takes it away again, runs it as `view-local-zone`,
//! `view-local-data` and `view-local-zone-remove`, and the claim that nothing
//! leaves in the clear has the resolver forget the servers it found out of
//! reach and list its authority zones as `flush-infra` and `list-auth-zones`
//! -- each over Unbound's control socket by atomos's own client
//! ([`resolver`], decision 0313); run by the
//! same test as the person, it holds the accessibility bus's name on her
//! session bus and says every call it is asked, as
//! `hold-accessibility-bus` ([`accessibility_bus`]). And run by the units
//! a test's fittings lay at rest (decision 0414, point 2), which it starts
//! and stops on its line ([`fitted`]): it floods a namespace of the journal
//! and measures what each file size of the journal costs a reader, as
//! `flood-journal` and `measure-journals` ([`journal_sizes`]); and it stands
//! in the compositor's place in a person's session, as a compositor taken
//! over would, as `stand-in-compositor` ([`taken_over`]).
//!
//! The format it reads and the report it writes are one document,
//! [`docs/boot/testd.md`](../../../docs/boot/testd.md), because the other half
//! of both is in a crate this one may not depend on (§5).

#![forbid(unsafe_code)]

mod accessibility_bus;
mod alone;
mod answer;
mod arc;
mod asked;
mod attacks;
mod breaking;
mod claim;
mod confinement;
mod counters;
mod coverage;
mod credentials;
mod desktop;
mod devices;
mod dhcp;
mod disc;
mod dns;
mod draft_writes;
mod early;
mod endurance;
mod enforced;
mod evidence;
mod fill;
mod fitted;
mod fixtures;
mod fresh_run;
mod full;
mod handed;
mod hardware;
mod held;
mod horizon;
mod ingress;
mod io_uring;
mod iommu;
mod isolation;
mod journal;
mod journal_sizes;
mod loads;
mod manager;
mod mapping;
mod measured;
mod memory;
mod mount_table;
mod mounted;
mod neighbours;
mod network_state;
mod nts;
mod opened_beneath;
mod opening;
mod page;
mod page_asked;
mod pam_asks;
mod pods;
mod pool_services;
mod probe;
mod profiles;
mod program;
mod provider;
mod quorum;
mod radios;
mod read_cost;
mod refusals;
mod reloaded;
mod resident_pages;
mod resolved;
mod resolver;
mod rest_trace;
mod restricted;
mod routes;
mod scanners;
mod service_manager;
mod settling;
mod signer;
mod slice_units;
mod sockets;
mod sources;
mod ssh;
mod started;
mod systemd;
mod taken;
mod taken_over;
mod threads;
mod tls;
mod tracked;
mod transcript;
mod translated;
mod undumpable;
mod units;
mod unsynchronised;
mod usurped;
mod warned;
mod watched;
mod way;
mod windows;
mod wireguard;
mod woken;
mod write_execute;
mod write_execute_held;
mod written;

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_testd::command_line::COMMAND_LINE;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    program::run(&invocation)
}
