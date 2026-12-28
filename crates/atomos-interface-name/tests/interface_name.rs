// SPDX-License-Identifier: Apache-2.0

//! The one rule of a network interface's name
//! (`atomos_interface_name`) held to systemd's own reading
//! of it: systemd's network generator, which takes a card's name from the
//! kernel's command line (`ifname=<name>:<address>`) and refuses the whole
//! line where `ifname_valid` refuses the name, is asked each name of a
//! partition of the rule's parts, and takes exactly the names the rule
//! takes.
//!
//! The oracle is Debian's systemd 257.13, the pinned one (ci/oracles.tsv);
//! the rule was written from v263's source, the base line's
//! (`src/basic/socket-util.c` `ifname_valid_char`/`ifname_valid_full`,
//! `src/basic/parse-util.c` `parse_ifindex`, `safe_atoi`, `mangle_base`).
//! On every name below 257.13 agrees with the rule read from v263. The
//! base line's own systemd as the oracle, and where v263's sources differ
//! from 257.13's, are roadmap M3.347's.

use std::path::Path;

use atomos_interface_name::InterfaceName;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// systemd's network generator, by the path the image installs it at.
const GENERATOR: &str = "/usr/lib/systemd/systemd-network-generator";

/// The bodies of the names asked: numbers in each base the reader of an
/// index takes, prefixes with no digit after them, and names.
const BODIES: [&str; 22] = [
    "7",
    "0",
    "00",
    "07",
    "08",
    "0x7",
    "0X1f",
    "0x",
    "0xg",
    "0b1",
    "0B1",
    "0b2",
    "0b",
    "0o7",
    "0o8",
    "2147483647",
    "2147483648",
    "0x80000000",
    "a99",
    "99a",
    "eth0",
    "eth%d",
];

/// Whether the generator takes `name` as a card's: it ends well and writes
/// the card's link file into the root it was given.
fn generator_takes(root: &Path, name: &str) -> bool {
    let mut argv = atomos_testkit::oracle::words(GENERATOR);
    let line = format!("ifname={name}:52:54:00:12:34:56");
    argv.push(format!("--root={}", root.display()).into());
    argv.extend(["--".into(), line.into()]);
    let out = Run::new(&argv[0])
        .args(&argv[1..])
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = root
        .join("run/systemd/network")
        .join(format!("70-{name}.link"))
        .is_file();
    assert_eq!(
        out.status.success(),
        written,
        "{name:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    written
}

/// Verifies: REQ-NET-827. Technique: differential, partition. Oracle:
/// reference implementation (systemd's `ifname_valid`, as its network
/// generator reads a name from the kernel's command line).
#[test]
#[ignore = "an oracle: needs the pinned systemd-network-generator, and the mechanism stage runs it"]
fn systemd_s_network_generator_takes_the_names_the_rule_takes() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-interface-name-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let mut names: Vec<String> = ["", "+", "-", "+-"]
        .into_iter()
        .flat_map(|sign| BODIES.map(|body| format!("{sign}{body}")))
        .collect();
    names.extend(
        [
            "all",
            "default",
            "All",
            ".",
            "..",
            "...",
            "foo.bar",
            "xxxxxxxxxxxxxxx",
            "xxxxxxxxxxxxxxxx",
            "0b+1",
            "0o+7",
            "0b0b1",
            "0B0b1",
            "0b+0b1",
            "0b-0b1",
            "0b0b2",
            "0o0o7",
            "0o0x7",
        ]
        .map(str::to_owned),
    );
    let mut differing = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let root = directory.path().join(index.to_string());
        std::fs::create_dir(&root).expect("a root of the name's own");
        let taken = generator_takes(&root, name);
        if InterfaceName::read(name).is_ok() != taken {
            differing.push(format!("{name:?}: systemd takes it: {taken}"));
        }
    }
    assert!(differing.is_empty(), "{differing:#?}");
}
