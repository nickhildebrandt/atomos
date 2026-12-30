// SPDX-License-Identifier: Apache-2.0

//! A request's memory, looked at once it is freed (REQ-NETLINK-32): a
//! WireGuard setting that carries a device's private key and a peer's
//! preshared key, written, framed and dropped, leaves no copy of either
//! anywhere in the process's memory, freed or not; a plain vector that
//! held a key and was dropped -- the breaker -- leaves one the same look
//! finds.
//!
//! **The look is the process's own memory** (`/proc/self/maps` and
//! `/proc/self/mem`): every writable mapping of no file's -- the heap and
//! every arena of the allocator -- but this thread's stack, read whole.
//! An allocator of the test's own would need `unsafe`, which CONTRIBUTING
//! §3 grants seven modules of the workspace alone; reading the memory the
//! allocator freed sees the same bytes. A key's bytes are computed where
//! they are compared ([`key_byte`]), never kept, so that the look finds no
//! copy of its own, and what the look reads with is made before the key
//! is, so that the look allocates nothing in a place it is to read.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use atomos_netlink::Requests;
use atomos_netlink::flags::ACKNOWLEDGE;
use atomos_netlink::wireguard::{
    Allowed, AllowedChange, Interface, KeyChange, PeerConfiguration, PeerSetting, PublicKey,
    Setting,
};
use atomos_secret::{KEY, Key};

/// How much of the process's memory is read at a time.
const PART: usize = 64 * 1024;

/// The byte at `at` of the key `salt` names: 32 bytes no other memory of
/// the process holds.
fn key_byte(salt: u8, at: usize) -> u8 {
    let at = u8::try_from(at).unwrap_or(u8::MAX);
    at.wrapping_mul(29).wrapping_add(0x5b) ^ salt.wrapping_mul(0x6d)
}

/// The key `salt` names, made in its box.
fn key(salt: u8) -> Key {
    Key::init_with_mut(|key| {
        for (at, byte) in key.iter_mut().enumerate() {
            *byte = key_byte(salt, at);
        }
    })
}

/// What the look reads with, made before anything it looks for.
struct Look {
    /// The text of `/proc/self/maps`.
    maps: String,
    /// A part of memory read.
    part: Vec<u8>,
}

impl Look {
    fn new() -> Self {
        Self {
            maps: String::with_capacity(4 << 20),
            part: vec![0; PART],
        }
    }

    /// Whether the key `salt` names is anywhere in the process's writable
    /// memory of no file's but this thread's stack.
    fn finds(&mut self, salt: u8) -> bool {
        self.maps.clear();
        File::open("/proc/self/maps")
            .and_then(|mut maps| maps.read_to_string(&mut self.maps))
            .expect("this process's maps");
        let mut memory = File::open("/proc/self/mem").expect("this process's memory");
        let here = u64::try_from(std::ptr::from_ref(&salt).addr()).expect("an address");
        for line in self.maps.lines() {
            // start-end permissions offset device inode [path]
            let words: Vec<&str> = line.split_whitespace().collect();
            let anonymous = words.len() == 5 || words.get(5) == Some(&"[heap]");
            if !words[1].starts_with("rw") || words[4] != "0" || !anonymous {
                continue;
            }
            let (start, end) = words[0].split_once('-').expect("a range");
            let start = u64::from_str_radix(start, 16).expect("a start");
            let end = u64::from_str_radix(end, 16).expect("an end");
            if (start..end).contains(&here) {
                continue;
            }
            let mut at = start;
            while at < end {
                let length = usize::try_from(end - at).map_or(PART, |left| left.min(PART));
                let read = memory
                    .seek(SeekFrom::Start(at))
                    .and_then(|_| memory.read_exact(&mut self.part[..length]));
                if read.is_ok()
                    && self.part[..length].windows(KEY).any(|window| {
                        window
                            .iter()
                            .enumerate()
                            .all(|(place, byte)| *byte == key_byte(salt, place))
                    })
                {
                    return true;
                }
                if length < PART {
                    break;
                }
                // The next part overlaps this one by a key less a byte, so
                // that no key is cut between two.
                at += u64::try_from(PART - (KEY - 1)).expect("a length");
            }
        }
        false
    }
}

/// A setting of `wg0` with the private key `private`, forty peers and the
/// first's preshared key `preshared` -- more than a buffer's first room,
/// so that it grows past the keys --, written, framed and dropped: the
/// number of bytes framed.
#[inline(never)]
fn framed_and_dropped(private: u8, preshared: u8) -> usize {
    let private = key(private);
    let preshared = key(preshared);
    let allowed = [
        Allowed::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).expect("a prefix"),
        Allowed::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).expect("a prefix"),
    ];
    let peers: Vec<PeerSetting<'_>> = (0..40_u8)
        .map(|peer| {
            PeerSetting::Set(PeerConfiguration {
                public_key: PublicKey::new([peer; KEY]),
                only_if_present: false,
                preshared_key: if peer == 0 {
                    KeyChange::Set(&preshared)
                } else {
                    KeyChange::Kept
                },
                endpoint: Some(SocketAddr::from(([192, 0, 2, peer], 51_820))),
                keepalive: Some(25),
                allowed: AllowedChange::Replaced(&allowed),
            })
        })
        .collect();
    let setting = Setting {
        interface: Interface::Name("wg0"),
        private_key: KeyChange::Set(&private),
        port: Some(51_820),
        mark: None,
        replace_peers: true,
        peers: &peers,
    };
    let mut requests = Requests::default();
    let mut framed = 0;
    for command in setting.commands().expect("written") {
        framed += requests
            .framed(&command.to(0x1e), ACKNOWLEDGE)
            .bytes()
            .len();
    }
    framed
}

/// A key held by a plain vector that grew and was dropped, as a buffer that
/// wipes nothing leaves it.
#[inline(never)]
fn left_in_a_plain_vector(salt: u8) {
    let mut plain = vec![0_u8; 64];
    plain.extend((0..KEY).map(|at| key_byte(salt, at)));
    plain.extend_from_slice(&[0; 64]);
    drop(std::hint::black_box(plain));
}

/// Verifies: REQ-NETLINK-32. Technique: scenario. Oracle: observation.
/// A setting's requests, written and framed in one buffer that wipes, once
/// a key is written into it, what it leaves as it grows and when it goes,
/// leave neither key in the
/// process's memory once they are dropped.
#[test]
fn no_key_a_request_carried_stays_in_memory_once_it_is_dropped() {
    let mut look = Look::new();
    let framed = framed_and_dropped(0x11, 0x22);
    assert!(
        framed > 1024,
        "the requests grew past a buffer's first room: {framed}"
    );
    assert!(!look.finds(0x11), "the private key stayed in memory");
    assert!(!look.finds(0x22), "the preshared key stayed in memory");
}

/// Verifies: REQ-NETLINK-32. Technique: scenario. Oracle: observation --
/// the breaker of the look: a key a plain vector held, dropped unwiped, is
/// found where the allocator freed it.
#[test]
fn a_key_a_plain_vector_held_is_found_in_freed_memory() {
    let mut look = Look::new();
    left_in_a_plain_vector(0x33);
    assert!(look.finds(0x33), "the look does not see freed memory");
}
