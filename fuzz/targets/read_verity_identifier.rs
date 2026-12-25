// SPDX-License-Identifier: Apache-2.0

//! The verified root's identifier as the kernel shows it,
//! `/sys/block/<device>/dm/uuid`, which `atomos-update` reads as the root
//! hash the running system was verified against (§7: every parser
//! boundary). `atomos-init` makes it `ATOMOS-VERITY-` and 64 lower-case
//! hexadecimal digits, but whoever holds `CAP_SYS_ADMIN` may make a device
//! with any identifier and name it `root` once the real one is renamed:
//! the reading ends in a root hash or a reason -- never a panic, and never
//! a root hash read from part of one.
//!
//! What is read is checked against the one way it is written: the
//! identifier `atomos-init` makes for the root hash read
//! (`Root::identifier`, of a root its command line names), ended by a
//! line's end, is the very input. And the input's first 32 bytes, as the
//! root hash of such a root, read back as those bytes. Its seeds are the
//! identifier as written, in capitals, cut, lengthened, unended, ended
//! twice, another subsystem's, and none.

use atomos_init::verity::{Root, identifier};

/// The root a command line names with `root_hash`, as `atomos-init` reads
/// the line a build writes (`atomos_init::verity::read`).
fn root_of(root_hash: &[u8; 32]) -> Root {
    let line = format!(
        "roothash={} systemd.verity_root_options=superblock=false,format=1,hash=sha256,\
         data-block-size=4096,hash-block-size=4096,data-blocks=1,hash-offset=4096,\
         salt={},fec-offset=4096,fec-roots=2",
        atomos_hexadecimal::encode(root_hash),
        atomos_hexadecimal::encode([9u8; 32]),
    );
    match atomos_init::verity::system(&line) {
        Ok(root) => root,
        Err(error) => panic!("the line a build writes, refused: {error}"),
    }
}

/// One run: the input read as what the kernel shows; then its first 32
/// bytes, as a root's root hash, its identifier read back.
fn exercise(data: &[u8]) {
    if let Ok(shown) = std::str::from_utf8(data) {
        match identifier::read(shown) {
            Ok(root_hash) => assert_eq!(
                format!("{}\n", root_of(&root_hash).identifier()),
                shown,
                "a root hash read from what is not its one identifier"
            ),
            Err(refused) => assert!(!refused.to_string().is_empty(), "a reason unsaid"),
        }
    }
    let mut root_hash = [0u8; 32];
    for (byte, given) in root_hash.iter_mut().zip(data) {
        *byte = *given;
    }
    assert_eq!(
        identifier::read(&format!("{}\n", root_of(&root_hash).identifier())),
        Ok(root_hash),
        "an identifier atomos-init makes, read as another root hash"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_verity_identifier: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
