// SPDX-License-Identifier: Apache-2.0

//! The tunnel a project brings itself (roadmap M3.193, M3.242): the
//! natives' QEMU test builds it, static, from this one file of the
//! standard library alone, and the project places it under `/opt` by
//! `files`. It does what a tunnel's program does first, as its grants let
//! it, and says each step on its journal: it reads the key the unit hands
//! it as a credential, opens the kernel's tunnel device, and makes its node
//! key at its first start where the image keeps it. Then it runs until it
//! is stopped.
//!
//! A step it may not take it says, and ends unsuccessfully: its test reads
//! the journal and the unit's state.

use std::io::Write as _;

/// Where its unit lays its credentials (systemd.exec(5)).
const CREDENTIALS: &str = "CREDENTIALS_DIRECTORY";

/// The credential its key is handed as.
const KEY: &str = "auth-key";

/// The kernel's tunnel device (Documentation/networking/tuntap.rst).
const DEVICE: &str = "/dev/net/tun";

/// Its node key, which it makes at its first start and keeps: the image
/// links it to its state directory.
const NODE_KEY: &str = "/etc/tunnel/node.key";

fn main() {
    if let Err(why) = tunnelled() {
        eprintln!("tunnel: {why}");
        std::process::exit(1);
    }
    loop {
        std::thread::park();
    }
}

/// Its key read, its device opened and its node key made, each said on its
/// standard output, which the journal keeps: or the step it could not
/// take, and why.
fn tunnelled() -> Result<(), String> {
    let credentials = std::env::var_os(CREDENTIALS)
        .ok_or_else(|| format!("no {CREDENTIALS}: its unit hands it no credential"))?;
    let key = std::fs::read(std::path::Path::new(&credentials).join(KEY))
        .map_err(|error| format!("its credential {KEY}: {}", io_said(&error)))?;
    println!("tunnel: credential {KEY} of {} bytes", key.len());
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(DEVICE)
        .map_err(|error| format!("{DEVICE}: {}", io_said(&error)))?;
    println!("tunnel: opened {DEVICE}");
    if std::fs::exists(NODE_KEY).map_err(|error| format!("{NODE_KEY}: {}", io_said(&error)))? {
        println!("tunnel: kept {NODE_KEY}");
    } else {
        let mut made = std::fs::File::create(NODE_KEY)
            .map_err(|error| format!("{NODE_KEY}: {}", io_said(&error)))?;
        made.write_all(b"a node key a test's tunnel made\n")
            .map_err(|error| format!("{NODE_KEY}: {}", io_said(&error)))?;
        println!("tunnel: made {NODE_KEY}");
    }
    std::io::stdout()
        .flush()
        .map_err(|error| format!("its journal: {}", io_said(&error)))
}

/// What went wrong with a call to the system, as its kind and the system's
/// own number say it.
fn io_said(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(number) => format!("{:?} (errno {number})", error.kind()),
        None => format!("{:?}", error.kind()),
    }
}
