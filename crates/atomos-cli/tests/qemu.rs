// SPDX-License-Identifier: Apache-2.0

//! A configuration, all the way to a machine that has started.
//!
//! Every other test in this repository asks whether a piece of the build did
//! what it meant to. This one asks the only question an operator has: **does
//! the file this tool produced start a computer.** It is the last link in the
//! chain and the one nothing else can stand in for — a squashfs that unpacks,
//! a PE that objdump likes and an initramfs GNU cpio reads are three true
//! statements that together do not prove a boot.
//!
//! Behind the `qemu` feature, because it boots a machine. The `effect` stage
//! turns it on and reports a skip when the host cannot.

#![cfg(feature = "qemu")]

use std::path::Path;
use std::time::Duration;

use atomos_engine::build::{self, Delivery};
use atomos_engine::deliver::Fitting;
use atomos_engine::store::Cache;
use atomos_modulekit::Sources;
use atomos_testkit::qemu::{Firmware, Machine, plain, workspace};

/// The flagship example: two networks, a firewall with a route, packages, an
/// account, SSH, and a clock. If anything in this project does not survive
/// contact with a real kernel, it is in here.
const CONFIGURATION: &str = "../../examples/office-gateway.atomos.yaml";

/// Where `atomos-init` is, built the way it ships: static, against musl (§5).
///
/// Built by the `effect` stage before the tests run, not from inside one: a
/// `cargo build` nested in a `cargo test` waits on the outer run's lock on the
/// target directory.
fn init() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/x86_64-unknown-linux-musl/release/atomos-init");
    std::fs::read(&path).unwrap_or_else(|_| {
        panic!(
            "{} is not there. The effect stage builds it; running this test by hand needs\n  \
             cargo build -p atomos-init --release --target x86_64-unknown-linux-musl",
            path.display()
        )
    })
}

#[test]
fn a_configuration_becomes_a_machine_that_starts() {
    let at = workspace("built-image");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(CONFIGURATION);
    let text = std::fs::read_to_string(&source).expect("the example is readable");
    let config = atomos_config::parse("office-gateway.atomos.yaml", &text)
        .unwrap_or_else(|error| panic!("the example does not check out: {error}"));

    let registry = atomos_modules::registry().expect("it registers");
    // Told which program to re-enter as the inside of the sandbox: the one
    // this test builds, not the test binary, which would read `apt`'s
    // arguments as its own.
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join("sandbox"),
        env!("CARGO_BIN_EXE_atomos"),
        "__sandbox",
    );

    // A cache of its own, so this proves a build from nothing rather than a
    // build from whatever the last one left behind.
    let mut image = Vec::new();
    let built = build::build(
        &config,
        &registry,
        &Sources::new(source.parent().expect("the example is in a directory")),
        &sandbox,
        &Cache::none(),
        Delivery {
            init: &init(),
            // The image that ships, with a serial console on it: what a
            // harness proves has to be what an operator gets (Q-021).
            fitting: Fitting::Test,
        },
        &mut image,
    )
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    assert_eq!(
        built.bytes,
        image.len() as u64,
        "the size a person is told is the file they get"
    );
    assert!(
        built.root < built.bytes,
        "the root filesystem travels inside it: {} in {}",
        built.root,
        built.bytes
    );
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), &image).expect("a writable ESP");

    let machine = Machine::boot(&Firmware::find(), &at.join("esp"), &at);
    // Long enough for firmware to read a hundred and eighty megabytes off an
    // emulated disk and for systemd to finish; short enough that a hang is a
    // failed test rather than a stopped pipeline.
    // Without the terminal's own half of it: a boot is coloured, and a test
    // asserting on a sentence with escape sequences in the middle of it is a
    // test about a terminal.
    let said = plain(&machine.until(
        &["login:", "Reached target multi-user.target"],
        Duration::from_secs(180),
    ));

    // --- the handover, which is atomos-init's whole job -----------------
    assert!(
        said.contains("Run /init as init process"),
        "the kernel did not reach our init:\n{}",
        tail(&said)
    );
    assert!(
        !said.contains("cannot start this system"),
        "atomos-init refused to hand over:\n{}",
        tail(&said)
    );

    // --- and then the system the configuration describes ----------------
    assert!(
        said.contains("Reached target multi-user.target"),
        "systemd did not finish starting:\n{}",
        tail(&said)
    );
    for what in [
        // The build's own description, out of os-release, which is the
        // `identity` module's claim made true.
        "Welcome to Gateway and app host for the Berlin office!",
        // The hostname, from `system.hostname`.
        "gw01",
        // Keys generated on the machine rather than in the build sandbox.
        "generating new host keys",
        "Started ssh.service",
        // The clock, which no configuration asked for.
        "Started chrony.service",
    ] {
        assert!(said.contains(what), "{what:?} is missing:\n{}", tail(&said));
    }

    // --- what is known not to work yet, named rather than tolerated -----
    //
    // dnsmasq is told to serve a network called `private`, and nothing in the
    // image gives an interface that name: assigning hardware is the
    // installer's half and is not built (Q-038). The test asserts the *shape*
    // of that failure, so that the day it is built this line fails and
    // somebody deletes it -- rather than the failure quietly staying.
    assert!(
        said.contains("dnsmasq: unknown interface private"),
        "the one known failure changed its shape:\n{}",
        tail(&said)
    );
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start"))
        .collect();
    assert!(
        failures.iter().all(|line| line.contains("dnsmasq")),
        "something else failed to start as well: {failures:?}"
    );
}

/// The end of what a machine said, which is where a failure is.
fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}
