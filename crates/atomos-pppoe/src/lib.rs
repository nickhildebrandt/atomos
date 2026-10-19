// SPDX-License-Identifier: Apache-2.0

//! A provider's access concentrator, for a machine under test that dials one
//! (Q-157): as much of PPPoE (RFC 2516) and PPP -- LCP (RFC 1661), PAP
//! (RFC 1334), IPCP (RFC 1332) -- as a session needs to come up, the one
//! thing a provider checks, the account and its password, and the IP the
//! session carries, to and from the world beyond the provider.
//!
//! ## Why it is a crate of its own
//!
//! Two sides run it and they do not know each other: the acceptance tests,
//! whose machines dial a provider, and `atomos test`, which stands one in front
//! of every network an image dials. What is outside the image under test is
//! simulated by atomos's own software (CONTRIBUTING §7), and what it does --
//! and is made to do badly -- is ours to say. It depends on nothing of this
//! project.
//!
//! ## Two wires, no network
//!
//! It answers the frames of a machine's card, which QEMU hands to a datagram
//! socket (`-netdev dgram`) rather than to a network: no bridge, no tap device
//! and no root, and nothing but the machine under test ever reaches it. Where
//! there is a world beyond -- the prober `atomos test` runs -- a second card,
//! on a second pair of sockets, is the world's side of the provider: the
//! concentrator answers there for the machine's address, and hands what the
//! session carries to the world and the world's answers to the session.
//!
//! The addresses are the specification's
//! ([`docs/boot/testd.md`](../../../docs/boot/testd.md)), and the prober's
//! are the same: [`PROVIDER`], [`MACHINE`] and [`BEYOND`], in TEST-NET-3,
//! which nothing routes (RFC 5737).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod beyond;
mod frame;
mod provider;

use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use secrecy::SecretBox;

use crate::beyond::Beyond;
use crate::provider::{Out, Provider};

/// The provider's own address on the session: the far end of the machine's
/// link.
pub const PROVIDER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

/// The address the provider hands the machine.
pub const MACHINE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);

/// The world beyond the provider, where there is one: the prober, which is
/// also the name server the provider hands out.
pub const BEYOND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 254);

/// What the concentrator saw, a line a step: what a test reads to say why a
/// session did not come up. Never a password.
pub type Seen = Arc<Mutex<Vec<String>>>;

/// How long a socket is waited on before the concentrator looks whether it is
/// to stop.
const LOOKING: Duration = Duration::from_millis(100);

/// The provider's side of a session and of the world beyond it, which both
/// wires' threads answer through.
struct Concentrated {
    provider: Provider,
    beyond: Beyond,
}

/// A concentrator answering one card, for as long as it lives.
#[derive(Debug)]
pub struct Concentrator {
    netdev: String,
    beyond_netdev: Option<String>,
    seen: Seen,
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
    sockets: Vec<PathBuf>,
}

impl Concentrator {
    /// One for a card whose sockets go into `at`, letting in `account` with
    /// `password` and nobody else -- and, where `beyond`, with a second card
    /// for the world beyond the provider to stand on.
    ///
    /// # Errors
    ///
    /// Where a socket cannot be made: a provider a machine cannot reach.
    pub fn start(
        at: &Path,
        account: &str,
        password: SecretBox<[u8]>,
        beyond: bool,
    ) -> std::io::Result<Self> {
        let seen = Seen::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (ours, card) = (at.join("provider.sock"), at.join("card.sock"));
        let machine_side = bound(&ours, &card)?;
        let mut sockets = vec![ours.clone(), card.clone()];
        let world = if beyond {
            let (ours, theirs) = (at.join("beyond.sock"), at.join("world.sock"));
            let world_side = bound(&ours, &theirs)?;
            sockets.extend([ours.clone(), theirs.clone()]);
            Some((world_side, ours, theirs))
        } else {
            None
        };
        // Sent to by name: QEMU binds the cards' ends when it starts, which is
        // after this.
        let world_card = world.as_ref().map(|(_, _, theirs)| theirs.clone());
        let state = Arc::new(Mutex::new(Concentrated {
            provider: Provider::new(account, password, Arc::clone(&seen)),
            beyond: Beyond::new(Arc::clone(&seen)),
        }));

        let mut workers = Vec::new();
        let to_world = world
            .as_ref()
            .map(|(socket, _, _)| socket.try_clone())
            .transpose()?;
        let to_machine = machine_side.try_clone()?;
        {
            let (stop, state, card) = (Arc::clone(&stop), Arc::clone(&state), card.clone());
            workers.push(std::thread::spawn(move || {
                listen(&machine_side, &stop, |frame| {
                    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
                    for out in state.provider.answer(frame) {
                        match out {
                            Out::Machine(reply) => {
                                let _ = machine_side.send_to(&reply, &card);
                            }
                            Out::Beyond(packet) => {
                                if let (Some(world), Some(world_card)) = (&to_world, &world_card) {
                                    for frame in state.beyond.out(&packet) {
                                        let _ = world.send_to(&frame, world_card);
                                    }
                                }
                            }
                        }
                    }
                });
            }));
        }
        let beyond_netdev = match world {
            Some((world_side, ours, theirs)) => {
                let (stop, state) = (Arc::clone(&stop), Arc::clone(&state));
                let (card, world_card) = (card.clone(), theirs.clone());
                workers.push(std::thread::spawn(move || {
                    listen(&world_side, &stop, |frame| {
                        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
                        let (replies, packets) = state.beyond.answer(frame);
                        for reply in replies {
                            let _ = world_side.send_to(&reply, &world_card);
                        }
                        for packet in packets {
                            if let Some(frame) = state.provider.carried(&packet) {
                                let _ = to_machine.send_to(&frame, &card);
                            }
                        }
                    });
                }));
                Some(netdev(&theirs, &ours))
            }
            None => None,
        };
        Ok(Self {
            netdev: netdev(&card, &ours),
            beyond_netdev,
            seen,
            stop,
            workers,
            sockets,
        })
    }

    /// The QEMU network the machine's card is put on to reach it.
    #[must_use]
    pub fn netdev(&self) -> &str {
        &self.netdev
    }

    /// The QEMU network the world's card is put on, where there is one.
    #[must_use]
    pub fn beyond_netdev(&self) -> Option<&str> {
        self.beyond_netdev.as_deref()
    }

    /// What it saw, a line a step.
    #[must_use]
    pub fn seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Concentrator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        for socket in &self.sockets {
            let _ = std::fs::remove_file(socket);
        }
    }
}

/// A datagram socket bound at `ours`, for a card whose end QEMU binds at
/// `theirs` -- neither left over from an earlier run -- waiting no longer than
/// [`LOOKING`] for a frame.
fn bound(ours: &Path, theirs: &Path) -> std::io::Result<UnixDatagram> {
    let _ = std::fs::remove_file(ours);
    let _ = std::fs::remove_file(theirs);
    let socket = UnixDatagram::bind(ours)?;
    socket.set_read_timeout(Some(LOOKING))?;
    Ok(socket)
}

/// Hand every frame `socket` receives to `answer`, until `stop`.
fn listen(socket: &UnixDatagram, stop: &AtomicBool, mut answer: impl FnMut(&[u8])) {
    let mut frame = [0_u8; 2048];
    while !stop.load(Ordering::Relaxed) {
        if let Ok(length) = socket.recv(&mut frame) {
            answer(&frame[..length]);
        }
    }
}

/// The QEMU network of a card whose end is `local`, talking to `remote`:
/// each path with its commas doubled, which is how a comma that ends no
/// option is written to QEMU.
fn netdev(local: &Path, remote: &Path) -> String {
    let quoted = |path: &Path| path.display().to_string().replace(',', ",,");
    format!(
        "dgram,local.type=unix,local.path={},remote.type=unix,remote.path={}",
        quoted(local),
        quoted(remote)
    )
}
