// SPDX-License-Identifier: Apache-2.0

//! Every claim about a path holds for the image the modules write.
//!
//! A claim's needle and the line it looks for live in two crates, and they
//! drift apart without a word: dnsmasq's range line gained a tag, its claim
//! went on looking for the old line, and only a booted machine would have
//! said so. So the examples are built here, in process, and every file claim
//! is asked of that image -- the files a module writes, that is: what a
//! package brings is not in an image built without a sandbox, and is asked of
//! the booted one.

mod common;

use std::collections::BTreeSet;

use atomos_config::expectations;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_test_world::claim::{Check, PathKind};

/// Whether `wanted` -- a name, or an id as a number -- is the name `id` has
/// in the image's own account or group file, as the daemon on the machine
/// decides it. `None` when the image holds no such file to ask.
fn named(image: &Rootfs, id: u32, database: &str, wanted: &str) -> Option<bool> {
    if let Ok(number) = wanted.parse::<u32>() {
        return Some(number == id);
    }
    let contents = String::from_utf8_lossy(image.read(database)?).into_owned();
    Some(contents.lines().any(|line| {
        let mut parts = line.split(':');
        let name = parts.next();
        let number = parts.nth(1).and_then(|number| number.parse::<u32>().ok());
        name == Some(wanted) && number == Some(id)
    }))
}

/// What a claim about a path says of the image, the way the daemon on the
/// machine answers it: a link is what it is, not what it points at, when the
/// claim is about what is there; mode and owners follow it, and a claim on a
/// link is then left to the booted machine. `None` for a path a module did
/// not write, and for claims a file cannot answer.
fn holds(image: &Rootfs, check: &Check) -> Option<bool> {
    let text = |path: &str| {
        image
            .read(path)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    };
    let not_a_link = |path: &str| {
        image
            .entry(path)
            .filter(|entry| !matches!(entry.content, Content::Symlink(_)))
    };
    match check {
        // The image's list of its packages: the build writes it once the
        // steps have run and the package tooling has gone (Q-402), from what
        // dpkg installed -- which the stand-in sandbox does not run.
        Check::FileContains { path, .. } if path == expectations::PACKAGE_LIST => None,
        Check::FileContains { path, needle } => text(path).map(|found| found.contains(needle)),
        Check::FileEquals { path, content } => text(path).map(|found| found.trim() == content),
        // A device node is the kernel's, made on the booted machine: no image
        // holds one, and the booted machine answers it.
        Check::PathIs {
            kind: PathKind::CharacterDevice,
            ..
        } => None,
        Check::PathIs { path, kind } => image.entry(path).map(|entry| match kind {
            PathKind::Anything => true,
            PathKind::File => matches!(entry.content, Content::File(_) | Content::HardLink(_)),
            PathKind::Directory => matches!(entry.content, Content::Directory),
            PathKind::CharacterDevice => false,
        }),
        Check::SymlinkTargetEndsWith { path, suffix } => {
            image.entry(path).map(|entry| match &entry.content {
                Content::Symlink(target) => target.ends_with(suffix.as_str()),
                _ => false,
            })
        }
        Check::FileMode { path, bits } => {
            not_a_link(path).map(|entry| entry.mode & 0o7777 == *bits)
        }
        Check::FileOwner { path, owner } => {
            named(image, not_a_link(path)?.owner.uid, "/etc/passwd", owner)
        }
        Check::FileGroup { path, group } => {
            named(image, not_a_link(path)?.owner.gid, "/etc/group", group)
        }
        // As the daemon reads it: the account's password field begins with
        // `!` or `*`. An account no module wrote -- root, base-passwd's --
        // is the booted machine's to answer.
        Check::PasswordLocked { account } => text("/etc/shadow")?.lines().find_map(|line| {
            let mut fields = line.split(':');
            (fields.next() == Some(account.as_str())).then(|| {
                fields
                    .next()
                    .is_some_and(|field| field.starts_with(['!', '*']))
            })
        }),
        _ => None,
    }
}

/// The path a claim asks about, when it asks about one.
fn path_of(check: &Check) -> Option<&str> {
    match check {
        Check::FileContains { path, .. }
        | Check::FileEquals { path, .. }
        | Check::PathIs { path, .. }
        | Check::SymlinkTargetEndsWith { path, .. }
        | Check::FileMode { path, .. }
        | Check::FileOwner { path, .. }
        | Check::FileGroup { path, .. } => Some(path),
        _ => None,
    }
}

/// Where an image built in process has nothing to ask, and a booted one has:
/// what the kernel shows of itself -- its devices among it, `/dev/zfs`
/// (`storage:zfs_device`), which the kernel makes and udev gives its mode
/// -- the list of its packages the build writes
/// from what dpkg installed once the steps have run (Q-402), and a link a
/// module made into /run, which a daemon fills once
/// the machine is up -- the resolver file NetworkManager writes -- and the
/// Varlink sockets systemd makes in /run as it starts, whose mode the
/// hardening asks (`hardening:varlink_for_root/<socket>`). Anywhere
/// else, a claim about a path no module wrote is a claim about the wrong path
/// -- which is the drift this file is for.
fn only_a_running_machine_has(image: &Rootfs, path: &str) -> bool {
    let into_run = image.entry(path).is_some_and(|entry| {
        matches!(&entry.content, Content::Symlink(target) if target.trim_start_matches("../").starts_with("run/"))
    });
    into_run
        || expectations::VARLINK_FOR_ROOT
            .iter()
            .any(|socket| socket.path == path)
        || path.starts_with("/proc/")
        || path.starts_with("/sys/")
        || path.starts_with("/dev/")
        || path == expectations::PACKAGE_LIST
}

/// Which kind of claim, for saying which kinds were asked.
fn kind(check: &Check) -> &'static str {
    match check {
        Check::FileContains { .. } | Check::FileEquals { .. } => "contents",
        Check::PathIs { .. } => "path",
        Check::SymlinkTargetEndsWith { .. } => "link",
        Check::FileMode { .. } => "mode",
        Check::FileOwner { .. } | Check::FileGroup { .. } => "owner",
        Check::PasswordLocked { .. } => "password",
        _ => "other",
    }
}

#[test]
fn every_file_claim_holds_for_the_files_the_modules_write() {
    let mut asked = 0;
    let mut kinds: BTreeSet<&'static str> = BTreeSet::new();
    let mut wrong = Vec::new();
    for example in [
        "office/gw01.atomos.yaml",
        "office/files.atomos.yaml",
        "ci/runner.atomos.yaml",
        "lobby/kiosk01.atomos.yaml",
    ] {
        let (config, image) = common::example(example);
        for claim in expectations::derive(&config) {
            match holds(&image, &claim.check) {
                // Not written by a module: a package brings it, and the booted
                // machine is asked.
                None => {
                    if let Some(path) = path_of(&claim.check)
                        && !only_a_running_machine_has(&image, path)
                    {
                        wrong.push(format!(
                            "{example}: {} asks about {path}, which nothing in the image is",
                            claim.id
                        ));
                    }
                }
                Some(true) => {
                    asked += 1;
                    kinds.insert(kind(&claim.check));
                }
                Some(false) => wrong.push(format!("{example}: {} does not hold", claim.id)),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for kind in ["contents", "path", "link", "owner", "password"] {
        assert!(kinds.contains(kind), "no {kind} claim was asked: {kinds:?}");
    }
    assert!(
        asked >= 20,
        "only {asked} file claims were asked: the examples stopped reaching the modules"
    );
}

/// Verifies: REQ-SEC-3. Technique: partition over the examples, and a
/// planted file the rule must name. Oracle: the audit's own rule
/// (`audit::no_file_raises_a_privilege`).
#[test]
fn no_file_of_an_example_image_raises_a_privilege() {
    // Every example machine that builds in process: no file the modules
    // write is set-user-ID or set-group-ID or carries capabilities (decision
    // 0325). The laptop's account joins a group a package makes, and the
    // studio's site backup needs keys `atomos build` makes in the vault; the
    // image's audit asks the same of every file of every image, once its
    // packages are in.
    let mut last = None;
    for example in [
        "ci/runner.atomos.yaml",
        "lobby/kiosk01.atomos.yaml",
        "office/files.atomos.yaml",
        "office/gw01.atomos.yaml",
        "studio/desk.atomos.yaml",
    ] {
        let (_, image) = common::example(example);
        assert!(image.len() > 100, "{example}: the modules wrote the image");
        if let Err(raising) = atomos_engine::audit::no_file_raises_a_privilege(&image) {
            panic!("{example}: {}", atomos_error::said(&raising));
        }
        last = Some(image);
    }
    // A module that wrote one would be named: the check can fail.
    let mut image = last.expect("an example");
    image
        .write("/usr/local/bin/elevates", b"\x7fELF", 0o4755)
        .expect("written");
    let Err(atomos_engine::audit::Carries::RaisesPrivilege { path, .. }) =
        atomos_engine::audit::no_file_raises_a_privilege(&image)
    else {
        panic!("a set-user-ID file a module wrote");
    };
    assert_eq!(path, "/usr/local/bin/elevates");
}
