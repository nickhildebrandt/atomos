// SPDX-License-Identifier: Apache-2.0

//! A DRM descriptor's fdinfo as the hardware test harness's `gpu` claim
//! reads it (§7: every parser boundary; decision 0263): the kernel's
//! `drm-usage-stats` keys, the driver, the client's id, the PCI device and
//! each engine's busy time in nanoseconds or its clock's cycles.
//!
//! What reads is written again in the kernel's form and reads back as
//! itself.
//!
//! Checksums: none.

use atomos_hardware_harness::claims::gpu::read;

/// One run: read the input as an fdinfo.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(client) = read(text) else {
        return;
    };
    let mut written = format!(
        "drm-driver:\t{}\ndrm-client-id:\t{}\n",
        client.driver.trim(),
        client.id
    );
    if let Some(device) = &client.device {
        written.push_str(&format!("drm-pdev:\t{device}\n"));
    }
    for (engine, busy) in &client.engines {
        written.push_str(&format!("drm-engine-{engine}:\t{busy} ns\n"));
    }
    for (engine, busy) in &client.cycles {
        written.push_str(&format!("drm-cycles-{engine}:\t{busy}\n"));
    }
    assert_eq!(read(&written).ok().as_ref(), Some(&client));
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_drm_fdinfo: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
