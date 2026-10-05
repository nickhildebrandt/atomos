// SPDX-License-Identifier: Apache-2.0

//! A small stand-in for the base image.
//!
//! Modules read what is already there — the accounts a distribution ships, the
//! zones it compiled, the mode it gave `/etc/shadow` — so a test against an
//! empty tree tests a situation that never happens. This is the smallest tree
//! that is still recognisably a Debian root filesystem: the parts modules
//! actually look at, with the values the real one has.
//!
//! The real thing is pulled and packed by the network test in `atomos-engine`.
//! What this is for is the hundred tests that should not need a registry.

#![allow(dead_code)] // every test binary compiles all of this fixture and none uses all of it

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// The accounts a Debian image ships, shortened to the interesting ones: the
/// first id, an id in the middle of the system range, and the last.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      _apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n\
                      nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

/// The groups an account is likely to be asked to join.
const GROUP: &str = "root:x:0:\nadm:x:4:\nsudo:x:27:\naudio:x:29:\nshadow:x:42:\nvideo:x:44:\n\
                     nogroup:x:65534:\n";

/// `*` rather than `!`: a distribution's own accounts are not locked, they
/// have no password at all, and the two are written differently.
const SHADOW: &str = "root:*:20714:0:99999:7:::\ndaemon:*:20714:0:99999:7:::\n";

/// The group half of the same.
const GSHADOW: &str = "root:*::\nadm:*::\n";

/// The zones a test is likely to ask for. The real image has a few hundred.
const ZONES: &[&str] = &["UTC", "Etc/UTC", "Europe/Berlin", "America/Sao_Paulo"];

/// A tree with the parts of a base image that modules read.
#[must_use]
pub(crate) fn image() -> Rootfs {
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();

    // The password files, with the modes and owners a Debian image gives
    // them. /etc/shadow being 0640 root:shadow is the one a module must not
    // change, so a test tree that got it wrong would prove nothing.
    for (path, contents, mode, owner) in [
        ("etc/passwd", PASSWD, 0o644, Owner::ROOT),
        ("etc/group", GROUP, 0o644, Owner::ROOT),
        ("etc/shadow", SHADOW, 0o640, Owner::user(0, 42)),
        ("etc/gshadow", GSHADOW, 0o640, Owner::user(0, 42)),
    ] {
        entries.insert(path.to_owned(), Entry::file(contents, mode).owned_by(owner));
    }

    for zone in ZONES {
        entries.insert(
            format!("usr/share/zoneinfo/{zone}"),
            Entry::file("TZif2", 0o644),
        );
    }
    // The link the image ships, which a module has to be able to replace.
    entries.insert(
        "etc/localtime".to_owned(),
        Entry {
            content: Content::Symlink("/usr/share/zoneinfo/Etc/UTC".to_owned()),
            mode: 0o777,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        },
    );

    // What the image says it is. The package module reads the release out of
    // here rather than taking it from the configuration, because the sources file
    // has to match the packages already in the tree -- so a test tree without it
    // is a tree no package can be installed into.
    entries.insert(
        "usr/lib/os-release".to_owned(),
        Entry::file(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n\
             NAME=\"Debian GNU/Linux\"\n\
             VERSION_ID=\"13\"\n\
             VERSION_CODENAME=trixie\n\
             ID=debian\n",
            0o644,
        ),
    );

    for directory in [
        "etc",
        "etc/default",
        "usr",
        "usr/lib",
        "usr/share",
        "usr/share/zoneinfo",
        // The regions, which a real image carries as entries of their own.
        "usr/share/zoneinfo/Etc",
        "usr/share/zoneinfo/Europe",
        "usr/share/zoneinfo/America",
    ] {
        entries
            .entry(directory.to_owned())
            .or_insert_with(|| Entry::directory(0o755));
    }

    Rootfs::seeded(entries).expect("a tree the image can hold")
}

/// The directory a configuration would have come with.
///
/// Most modules read nothing from it, and the ones that do are given a real
/// one by the tests that are about reading.
#[must_use]
pub(crate) fn nothing_to_read() -> Sources {
    Sources::new("/nonexistent")
}

/// A sandbox that runs nothing and hands the image straight back.
///
/// Every image installs at least one package — the firewall is always on and
/// `nftables` is not in the base image — so every build needs a sandbox, and a
/// test that is not about installing needs one that does nothing. What a
/// module asks a sandbox for is checked where that is the point.
pub(crate) struct Nothing;

impl Sandbox for Nothing {
    fn run(
        &self,
        image: &Rootfs,
        _: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        Ok(Rootfs::seeded(image.entries().clone()).expect("a tree the image can hold"))
    }
}

/// One of the examples, built in process: what the modules write, without
/// what packages bring.
pub(crate) fn example(example: &str) -> (atomos_config::Config, Rootfs) {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let source = std::fs::read_to_string(examples.join(example)).expect("the example");
    let config = atomos_config::parse(example, &source).expect("the example parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new(&examples);
    let auxiliary = atomos_engine::plan::gather(
        &config,
        &registry,
        &sources,
        &atomos_modulekit::Generated::default(),
    )
    .expect("what the steps read");
    let plan = atomos_engine::plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let mut image = image();
    atomos_engine::run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &Nothing,
        &atomos_engine::store::Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{example}: {}", atomos_modulekit::said(&error)));
    (config, image)
}
