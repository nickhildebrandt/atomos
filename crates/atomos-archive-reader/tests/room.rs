// SPDX-License-Identifier: GPL-3.0-or-later

//! A decompression bomb extracted: a file compressed alone, whose size the
//! archive does not say, held by the model's room as it is written. The
//! reader decodes it without a bound of its own (`decoding::STREAMED`):
//! what holds it is the room the destination has, and the test claims the
//! extraction is refused there -- before the file system fills, and with
//! nothing of the file left behind.
//!
//! The destination is a small tmpfs of the test's own, in a user and mount
//! namespace where the test holds the capabilities to mount one, its user
//! mapped to itself (`common::namespaces`): a disk's free space
//! is too large to fill, and not the test's to fill. The namespaces are
//! unshared by `main` before any thread is made, which the kernel requires;
//! a libtest harness starts its threads first.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::process::ExitCode;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_manager_model::control::Control;
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Request};
use atomos_archive_manager_model::time::Utc;
use atomos_archive_methods::Zstd;
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_test_harness::{Failed, Threads, Trial};

use common::{namespaces, opened, said, scratch, tree};

/// The room the destination's file system has: 4 MiB.
const ROOM: u64 = 4 << 20;

/// What the bomb decodes to: sixteen times the room.
const DECODED: usize = 64 << 20;

fn main() -> ExitCode {
    // The one test runs on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() {
            Ok(())
        } else {
            namespaces()
        };
        vec![Trial::test(
            "a_compressed_file_decoding_past_the_destination_s_room_is_refused_before_it_fills",
            move || {
                entered.map_err(|why| {
                    Failed::from(format!("no namespaces of the test's own: {why}"))
                })?;
                a_compressed_file_decoding_past_the_destination_s_room_is_refused_before_it_fills();
                Ok(())
            },
        )]
    })
}

/// Verifies: REQ-SEC-24. Technique: boundary. Oracle: specification.
fn a_compressed_file_decoding_past_the_destination_s_room_is_refused_before_it_fills() {
    let root = scratch();
    let path = root.path().join("bomb.bin.zst");
    fs::write(&path, bomb()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    // One file, its size unsaid: the room alone holds it.
    assert_eq!(archive.listing.entries().len(), 1);
    assert_eq!(archive.listing.entries()[0].size, None);
    let out = root.path().join("out");
    fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_syscall::mount::mount(
        "room",
        &out,
        "tmpfs",
        MountFlags::empty(),
        format!("mode=0700,size={ROOM}").as_str(),
    )
    .unwrap_or_else(|errno| panic!("the room mounted: {}", said(&errno)));
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let free = destination.available().expect("the room's free space");
    assert!(
        free <= ROOM,
        "the destination is the room: {free} bytes free"
    );
    let request = Request {
        keep_structure: true,
        ..Request::default()
    };
    let result = extraction::extract(&archive, &request, &destination, &Utc, &Control::new());
    assert!(
        matches!(result, Err(Error::NoSpace { needed, available }) if available == free && needed > free),
        "{result:?}"
    );
    // Refused before the room filled, and nothing of the file is left in it.
    assert_eq!(destination.available(), Some(free));
    assert_eq!(tree(&out), BTreeMap::new());
    drop(destination);
    atomos_syscall::mount::unmount(&out, UnmountFlags::empty())
        .unwrap_or_else(|errno| panic!("the room unmounted: {}", said(&errno)));
}

/// A file of [`DECODED`] zero bytes, compressed by Zstandard to a few
/// kilobytes: a bomb of the kind any archive of an empty disk is.
fn bomb() -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Zstd(Zstd(3)), Vec::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let zeros = vec![0_u8; 1 << 20];
    for _ in 0..DECODED / zeros.len() {
        encoder
            .write_all(&zeros)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let bomb = encoder
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(bomb.len() < 64 << 10, "a bomb: {} bytes", bomb.len());
    bomb
}
