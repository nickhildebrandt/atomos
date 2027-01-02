// SPDX-License-Identifier: Apache-2.0

//! The image's preset, held to systemd's own reading of it (§7): what
//! `systemctl preset-all` makes and takes of a tree is what atomos's
//! evaluation makes and takes of the same tree (`atomos_modulekit::preset`,
//! applied by `atomos_modules::systemd::presets`).
//!
//! Requirement: Q-398 and the unitpresets block -- what may start is the
//! preset evaluated. Technique: differential testing against the reference
//! implementation, combinatorial over the lines' verbs, their order, globs
//! and a template's instances, over units whose `[Install]` sections cover
//! `WantedBy=`, `RequiredBy=`, `UpheldBy=`, `Alias=`, `Also=` and
//! `DefaultInstance=`, and over links a package's script left. Oracle:
//! systemd's `systemctl --root`, which writes only into the tree it is given.
//! And for the example projects' machines the module tests build against
//! the stand-in image -- the office's two, the CI runner and the lobby's
//! kiosk; the studio's need the keys `atomos build` makes in the vault, and
//! the laptop's person joins `kvm`, which only a package's script makes: `systemctl --root preset-all --dry-run` would change nothing --
//! the preset declares every unit that starts, atomos's own and the
//! packages', and the links are what it says.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use atomos_modulekit::preset::{self, Presets, Rule, Verb};
use atomos_modulekit::rootfs::{Content, Rootfs};
use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof, proptest};

/// The units of the trees, each with its `[Install]` section.
const UNITS: &[(&str, &str)] = &[
    (
        "pk.service",
        "WantedBy=multi-user.target\nAlias=pk-alias.service",
    ),
    (
        "off.service",
        "WantedBy=multi-user.target\nAlso=main.service",
    ),
    (
        "main.service",
        "WantedBy=multi-user.target\nAlso=also.service",
    ),
    ("also.service", "WantedBy=multi-user.target"),
    (
        "keygen.service",
        "WantedBy=ssh.service sshd@.service\nRequiredBy=x.target\nUpheldBy=y.target",
    ),
    (
        "inst@.service",
        "WantedBy=multi-user.target tpl@.target\nAlias=ali@.service",
    ),
    ("nodef@.service", "WantedBy=multi-user.target tpl@.target"),
    (
        "def@.service",
        "WantedBy=multi-user.target\nDefaultInstance=dflt\nAlias=dali@.service",
    ),
    ("timer.timer", "WantedBy=timers.target"),
    ("static.service", ""),
];

/// The links a package's script might have left: `(link, unit)`.
const LEFT: &[(&str, &str)] = &[
    ("multi-user.target.wants/off.service", "off.service"),
    ("multi-user.target.wants/pk.service", "pk.service"),
    ("pk-alias.service", "pk.service"),
    ("timers.target.wants/timer.timer", "timer.timer"),
    ("multi-user.target.wants/def@dflt.service", "def@.service"),
    ("ssh.service.wants/keygen.service", "keygen.service"),
];

/// Where a package's units are, and where links go.
const VENDOR: &str = "usr/lib/systemd/system";
const LINKS: &str = "etc/systemd/system";

/// The tree of `preset` and the links `left`, as an image: open to
/// systemd's directories, as a package's tree is, since what it lays there
/// is the packages' and their scripts'.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays a tree as a package's, systemd's directories open to it (ci/owners.tsv)"
)]
fn image(preset: &str, left: &[(&str, &str)]) -> Rootfs {
    let mut image = Rootfs::payload();
    for (unit, install) in UNITS {
        image
            .write(
                &format!("/{VENDOR}/{unit}"),
                format!("[Service]\nExecStart=/bin/true\n\n[Install]\n{install}\n").as_bytes(),
                0o644,
            )
            .expect("written");
    }
    image
        .write(
            "/usr/lib/systemd/system-preset/00-atomos.preset",
            preset.as_bytes(),
            0o644,
        )
        .expect("written");
    for (link, unit) in left {
        image
            .link(&format!("/{LINKS}/{link}"), &format!("/{VENDOR}/{unit}"))
            .expect("linked");
    }
    image
}

/// The same tree on disk, under `root`.
fn on_disk(image: &Rootfs, root: &Path) {
    for (path, entry) in image.entries() {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        match &entry.content {
            Content::File(bytes) => std::fs::write(&at, bytes).expect("written"),
            Content::Symlink(target) => std::os::unix::fs::symlink(target, &at).expect("linked"),
            Content::Directory => std::fs::create_dir_all(&at).expect("made"),
            Content::HardLink(_) => panic!("no hard link in these trees"),
        }
    }
}

/// Every link under /etc/systemd/system of the tree at `root`: where it is,
/// and where it points.
fn links_on_disk(root: &Path) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut left = vec![root.join(LINKS)];
    while let Some(directory) = left.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("an entry").path();
            let kind = std::fs::symlink_metadata(&path).expect("there");
            if kind.file_type().is_symlink() {
                let target = std::fs::read_link(&path).expect("a link");
                let relative = path.strip_prefix(root).expect("below the root");
                found.insert(
                    format!("/{}", relative.display()),
                    target.display().to_string(),
                );
            } else if kind.is_dir() {
                left.push(path);
            }
        }
    }
    found
}

/// Every link under /etc/systemd/system of `image`.
fn links_of(image: &Rootfs) -> BTreeMap<String, String> {
    image
        .entries()
        .iter()
        .filter(|(path, _)| path.starts_with(&format!("{LINKS}/")))
        .filter_map(|(path, entry)| match &entry.content {
            Content::Symlink(target) => Some((format!("/{path}"), target.clone())),
            _ => None,
        })
        .collect()
}

/// What `systemctl --root preset-all` leaves of `image`'s links, and what
/// atomos's evaluation leaves of them over every unit the tree has.
fn both(image: Rootfs) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-presets-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    on_disk(&image, temporary.path());
    let out = atomos_testkit::run::command("systemctl")
        .arg(format!("--root={}", temporary.path().display()))
        .arg("preset-all")
        .env("LANG", "C")
        .output()
        .expect("systemctl runs");
    assert!(
        out.status.success(),
        "systemctl preset-all: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let theirs = links_on_disk(temporary.path());
    let mut ours = image;
    let units: BTreeSet<String> = UNITS.iter().map(|(unit, _)| (*unit).to_owned()).collect();
    let presets = Presets::of_image(&ours).expect("read");
    preset::apply(&mut ours, &presets, &units, common::granted()).expect("applied");
    (theirs, links_of(&ours))
}

#[test]
#[ignore = "an oracle: needs systemctl, and the mechanism stage runs it"]
fn systemctl_presets_a_tree_as_atomos_does_every_kind_of_link_among_them() {
    let preset = "enable pk.service\nenable main.service\nenable keygen.service\n\
                  enable inst@.service a b\nenable nodef@.service\nenable def@.service\n\
                  enable static.service\ndisable *\n";
    let (theirs, ours) = both(image(preset, LEFT));
    assert_eq!(ours, theirs);
    // And the tree is the case it is meant to be: what a script left of a
    // unit no line enables is gone, and the enabled units' links are made.
    assert!(!theirs.contains_key("/etc/systemd/system/multi-user.target.wants/off.service"));
    assert!(theirs.contains_key("/etc/systemd/system/tpl@.target.wants/inst@b.service"));
    assert!(theirs.contains_key("/etc/systemd/system/y.target.upholds/keygen.service"));
}

/// A rule of a preset over the trees' units.
fn rule() -> impl Strategy<Value = Rule> {
    let verb = prop_oneof![Just(Verb::Enable), Just(Verb::Disable), Just(Verb::Ignore)];
    let pattern = prop::sample::select(vec![
        "pk.service",
        "off.service",
        "main.service",
        "also.service",
        "keygen.service",
        "inst@.service",
        "def@.service",
        "timer.timer",
        "*.timer",
        "*@.service",
        "[mo]*",
        "*",
    ]);
    (verb, pattern, prop::collection::vec("[ab]", 0..3)).prop_map(|(verb, pattern, instances)| {
        let instances = if verb == Verb::Enable && pattern == "inst@.service" {
            instances
        } else {
            Vec::new()
        };
        Rule {
            verb,
            pattern: pattern.to_owned(),
            instances,
        }
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    #[ignore = "an oracle: needs systemctl, and the mechanism stage runs it"]
    fn systemctl_presets_agree_with_atomos_s_for_every_order_of_lines(
        rules in prop::collection::vec(rule(), 0..6),
        left in prop::sample::subsequence(LEFT.to_vec(), 0..=LEFT.len()),
    ) {
        let preset = rules.iter().fold(String::new(), |mut preset, rule| {
            let _ = writeln!(preset, "{}", rule.line());
            preset
        });
        let (theirs, ours) = both(image(&preset, &left));
        prop_assert_eq!(ours, theirs, "{}", preset);
    }
}

/// The example projects' machines the stand-in image builds, by their path
/// under `examples/`: those the module tests build (`installs.rs`,
/// `claims.rs`).
const EXAMPLE_MACHINES: [&str; 4] = [
    "ci/runner.atomos.yaml",
    "lobby/kiosk01.atomos.yaml",
    "office/files.atomos.yaml",
    "office/gw01.atomos.yaml",
];

#[test]
#[ignore = "an oracle: needs systemctl, and the mechanism stage runs it"]
fn systemctl_presets_change_nothing_of_the_example_machines_images() {
    for machine in EXAMPLE_MACHINES {
        let built = common::built_example(machine);
        let temporary = tempfile::Builder::new()
            .prefix("atomos-presets-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        // What systemd reads of units and presets, and nothing else.
        let read = [
            "etc/systemd/system/",
            "usr/lib/systemd/system/",
            "usr/lib/systemd/system-preset/",
        ];
        for (path, entry) in built.image.entries() {
            if !read.iter().any(|place| path.starts_with(place)) {
                continue;
            }
            let at = temporary.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            match &entry.content {
                Content::File(bytes) => std::fs::write(&at, bytes).expect("written"),
                Content::Symlink(target) => {
                    std::os::unix::fs::symlink(target, &at).expect("linked");
                }
                Content::Directory => std::fs::create_dir_all(&at).expect("made"),
                Content::HardLink(to) => {
                    std::fs::write(&at, built.image.read(&format!("/{to}")).unwrap_or_default())
                        .expect("written");
                }
            }
        }
        let out = atomos_testkit::run::command("systemctl")
            .arg(format!("--root={}", temporary.path().display()))
            .args(["preset-all", "--dry-run"])
            .env("LANG", "C")
            .output()
            .expect("systemctl runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{machine}: {said}");
        let changes: Vec<&str> = said
            .lines()
            .filter(|line| line.starts_with("Created symlink") || line.starts_with("Removed"))
            .collect();
        assert!(
            changes.is_empty(),
            "{machine}: preset-all would change:\n{}",
            changes.join("\n")
        );
        // And the case is the one it is meant to be: the image's preset is
        // there, and atomos's own units are among its lines.
        let preset = String::from_utf8_lossy(
            built
                .image
                .read("/usr/lib/systemd/system-preset/00-atomos.preset")
                .expect("the image's preset"),
        )
        .into_owned();
        assert!(
            preset.contains("enable systemd-pstore.service\n"),
            "{machine}: {preset}"
        );
        assert!(preset.ends_with("disable *\n"), "{machine}: {preset}");
    }
}
