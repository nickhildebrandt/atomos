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
use std::fmt::Write as _;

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
/// have no password at all, and the two are written differently. A line for
/// every account, as Debian's has: shadow's own checker reads the two files
/// together.
const SHADOW: &str = "root:*:20714:0:99999:7:::\ndaemon:*:20714:0:99999:7:::\n\
                      _apt:*:20714:0:99999:7:::\nnobody:*:20714:0:99999:7:::\n";

/// The group half of the same, a line for every group.
const GSHADOW: &str =
    "root:*::\nadm:*::\nsudo:*::\naudio:*::\nshadow:*::\nvideo:*::\nnogroup:*::\n";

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
    // Root's home, closed, as Debian's base image has it.
    entries.insert("root".to_owned(), Entry::directory(0o700));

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
        _: &mut Rootfs,
        _: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        Ok(())
    }
}

/// A machine of one of the example projects -- `office/gateway.atomos.yaml`
/// -- assembled as `atomos validate` assembles it, and what it copies, read
/// from its project's directory.
pub(crate) fn assembled(example: &str) -> (atomos_config::Config, Sources) {
    use atomos_config::project;
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(example);
    let directory = file.parent().expect("a project's directory");
    let read = |path: &std::path::Path| std::fs::read_to_string(path).expect("the example");
    let shown = format!("{}/{}", directory.display(), project::FILE);
    let read_project =
        project::read(&shown, &read(&directory.join(project::FILE))).expect("the project reads");
    let machines = read_project
        .machines
        .iter()
        .map(|entry| {
            let path = directory.join(entry.file());
            let machine = project::machine(&path.display().to_string(), &read(&path), entry)
                .expect("the machine reads");
            (entry, path.display().to_string(), machine)
        })
        .collect();
    let config = project::assemble_every(&read_project, &shown, machines)
        .unwrap_or_else(|error| panic!("{example} assembles: {error}"))
        .into_iter()
        .find_map(|(_, path, config)| (std::path::Path::new(&path) == file).then_some(config))
        .unwrap_or_else(|| panic!("{example} is none of its project's machines"));
    (config, Sources::new(directory))
}

/// One of the examples, built in process: what the modules write, without
/// what packages bring.
pub(crate) fn example(example: &str) -> (atomos_config::Config, Rootfs) {
    let (config, sources) = assembled(example);
    let registry = atomos_modules::registry().expect("it registers");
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

/// A sandbox that installs nothing and keeps every command it was asked to
/// run, in order: what a module asked apt for is a question of what it asked.
#[derive(Default)]
pub(crate) struct Recording {
    asked: std::sync::Mutex<Vec<Vec<String>>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(commands.iter().cloned());
        Ok(())
    }
}

/// A configuration built in process against the stand-in image: its plan, the
/// tree the modules wrote, what each step's module wrote itself, and what the
/// sandbox was asked to run.
pub(crate) struct Built {
    pub(crate) config: atomos_config::Config,
    pub(crate) plan: atomos_engine::plan::Plan,
    pub(crate) report: atomos_engine::run::Report,
    pub(crate) image: Rootfs,
    pub(crate) asked: Vec<Vec<String>>,
}

/// Build `source` -- a whole configuration -- as a build would, but for the
/// sandbox, which runs nothing.
pub(crate) fn built(source: &str) -> Built {
    built_from(source, &nothing_to_read())
}

/// One of the examples, built as [`built`] builds a case, with what it
/// copies beside it.
pub(crate) fn built_example(example: &str) -> Built {
    let (config, sources) = assembled(example);
    built_config(config, &sources, None)
}

/// The router of a project of three, `lan`'s provider, told of the other
/// two: `files` at an address of its own serving `wiki`, and `desk`, which
/// takes its address by DHCP, serving `board`.
pub(crate) fn neighbouring_router() -> atomos_config::Config {
    router_of(true)
}

/// The router of [`neighbouring_router`]'s project -- or, not `named`, of
/// one with no domain and no subdomain, whose machines serve no site.
pub(crate) fn router_of(named: bool) -> atomos_config::Config {
    office(named).swap_remove(0)
}

/// `files` of [`neighbouring_router`]'s project: on `lan` at an address of
/// its own, which the router runs.
pub(crate) fn the_router_s_neighbour() -> atomos_config::Config {
    office(true).swap_remove(1)
}

/// `desk` of [`neighbouring_router`]'s project, whose project file ends in
/// `tests`: those it asks of the others among them.
pub(crate) fn the_desk_testing(tests: &str) -> atomos_config::Config {
    office_testing(true, tests).swap_remove(2)
}

/// Berlin's router of a project of two sites linked by `WireGuard` (Q-274):
/// it runs `lan-ber`, goes out by `uplink-ber` with an address its provider
/// hands it, and dials Hamburg's router at its fixed address, `lan-ham`
/// behind it.
pub(crate) fn linked_router() -> atomos_config::Config {
    use atomos_config::project;
    let source = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
                  networks:\n  - name: uplink-ber\n    public: true\n  - name: uplink-ham\n    \
                  public: true\n  - name: lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - \
                  name: lan-ham\n    range: 192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: \
                  gw-berlin\n    instances: one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  \
                  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n";
    let router = |lan: &str, uplink: &str, address: &str| {
        format!(
            "networks:\n  - name: {lan}\n    role: provider\n  - name: {uplink}\n    role: \
             consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nvault:\n  unlock: passphrase\n"
        )
    };
    let files = [
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ];
    let office = project::read("atomos.project.yaml", source).expect("the project");
    let read = office
        .machines
        .iter()
        .zip(&files)
        .map(|(entry, text)| {
            let machine = project::machine(&entry.file(), text, entry).expect("read");
            (entry, entry.file(), machine)
        })
        .collect();
    let mut berlin = project::assemble_every(&office, "atomos.project.yaml", read)
        .expect("assembled")
        .swap_remove(0)
        .2;
    // As the build reads it, from where `atomos vault wireguard` wrote it.
    berlin.links[0].peer.key = Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned());
    berlin
}

/// The machines of [`router_of`]'s project, assembled: the router, `files`
/// and `desk`.
fn office(named: bool) -> Vec<atomos_config::Config> {
    office_testing(named, "")
}

/// [`office`], its project file ending in `tests`.
fn office_testing(named: bool, tests: &str) -> Vec<atomos_config::Config> {
    use atomos_config::project;
    let source = format!(
        "name: office\n{}sites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n{}    dhcp: \
         192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: one\n  - name: \
         files\n    instances: one\n  - name: desk\n    instances: one\n{tests}",
        if named {
            "domain: office.example.com\n"
        } else {
            ""
        },
        if named { "    subdomain: lan\n" } else { "" },
    );
    let serving = |address: &str, app: &str| {
        let on = format!("networks:\n  - name: lan\n    role: consumer\n    address: {address}\n");
        if !named {
            return on;
        }
        format!(
            "{on}apps:\n  - name: {app}\n    description: A site\n    command: \
             [/usr/bin/sleep, infinity]\n    isolated: false\n    port: 8080\n    \
             reachable_from: [lan]\nvault:\n  unlock: passphrase\n"
        )
    };
    let files = [
        // No way out: the router answers its own names and the project's
        // (Q-268) -- and, with a domain, serves its clock over NTS, from the
        // vault (Q-263).
        if named {
            "networks:\n  - name: lan\n    role: provider\nvault:\n  unlock: passphrase\n"
        } else {
            "networks:\n  - name: lan\n    role: provider\n"
        }
        .to_owned(),
        serving("192.168.10.5", "wiki"),
        serving("dhcp", "board"),
    ];
    let office = project::read("atomos.project.yaml", &source).expect("the project");
    let read = office
        .machines
        .iter()
        .zip(&files)
        .map(|(entry, text)| {
            let machine = project::machine(&entry.file(), text, entry).expect("read");
            (entry, entry.file(), machine)
        })
        .collect();
    project::assemble_every(&office, "atomos.project.yaml", read)
        .expect("assembled")
        .into_iter()
        .map(|(_, _, config)| config)
        .collect()
}

/// A configuration already read -- a machine of a project, assembled --
/// built as [`built`] builds a case.
pub(crate) fn built_assembled(config: atomos_config::Config) -> Built {
    built_config(config, &nothing_to_read(), None)
}

fn built_from(source: &str, sources: &Sources) -> Built {
    built_with(source, sources, None)
}

/// [`built`], for a configuration whose containers' images are kept in
/// `cache`, each named by digest ([`kept_image`]): asked what each names,
/// and fetched and folded from there as a build does.
pub(crate) fn built_with_images(source: &str, cache: &atomos_engine::store::Cache) -> Built {
    built_with(source, &nothing_to_read(), Some(cache))
}

fn built_with(
    source: &str,
    sources: &Sources,
    kept: Option<&atomos_engine::store::Cache>,
) -> Built {
    let config = atomos_config::parse("case.yaml", source)
        .unwrap_or_else(|error| panic!("the case parses: {error}"));
    built_config(config, sources, kept)
}

fn built_config(
    config: atomos_config::Config,
    sources: &Sources,
    kept: Option<&atomos_engine::store::Cache>,
) -> Built {
    let registry = atomos_modules::registry().expect("it registers");
    let auxiliary = atomos_engine::plan::gather(
        &config,
        &registry,
        sources,
        &atomos_modulekit::Generated::default(),
    )
    .expect("what the steps read");
    let plan = atomos_engine::plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let mut image = image();
    let sandbox = Recording::default();
    let fetching = kept.map(|cache| {
        atomos_engine::images::Fetching::asked(plan.pulls(), cache)
            .unwrap_or_else(|(reference, error)| panic!("{reference}: {error}"))
    });
    let catalogue = atomos_engine::index::Catalogue::default();
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Err("no archive".to_owned()) };
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        fetch: &fetch,
        images: fetching.as_ref(),
        builds: None,
    };
    let report = atomos_engine::run::watched(
        &plan,
        &registry,
        &mut image,
        sources,
        (&sandbox, kept.map(|_| &supplies)),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::progress::Silent,
    )
    .unwrap_or_else(|error| panic!("the case builds: {}", atomos_modulekit::said(&error)));
    let asked = sandbox
        .asked
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Built {
        config,
        plan,
        report,
        image,
        asked,
    }
}

impl Built {
    /// Whether apt was asked to install `package`.
    pub(crate) fn installs(&self, package: &str) -> bool {
        self.asked.iter().flatten().any(|word| word == package)
    }

    /// Every module that wrote anything itself, once each, in the plan's
    /// order.
    pub(crate) fn writers(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for (planned, wrote) in self.plan.steps.iter().zip(&self.report.wrote) {
            if !wrote.is_empty() && !out.contains(&planned.module) {
                out.push(planned.module);
            }
        }
        out
    }

    /// Everything `module` wrote itself, as text: each path, with its kind,
    /// mode and owner, and a file's contents -- not what the programs its
    /// steps ran in the sandbox wrote, which are the packages'.
    pub(crate) fn written_by(&self, module: &str) -> String {
        let paths: std::collections::BTreeSet<&str> = self
            .plan
            .steps
            .iter()
            .zip(&self.report.wrote)
            .filter(|(planned, _)| planned.module == module)
            .flat_map(|(_, wrote)| wrote.iter().map(String::as_str))
            .collect();
        let mut out = String::new();
        for path in paths {
            match self.image.entries().get(path) {
                Some(entry) => out.push_str(&describe(path, entry)),
                None => {
                    let _ = writeln!(out, "== /{path}  taken away");
                }
            }
        }
        out
    }

    /// `module`'s files held to their golden copy, `tests/golden/<case>.txt`:
    /// a difference is a failure, unless `ATOMOS_BLESS=1` says the new is the
    /// right one -- and then it is written, for a person to review as a diff.
    pub(crate) fn golden(&self, module: &str, case: &str) {
        let written = self.written_by(module);
        assert!(!written.is_empty(), "{module} wrote nothing for {case}");
        golden_text(module, case, &written);
    }
}

/// `written`, what `what` came to, held to the golden copy of `case`; with
/// `ATOMOS_BLESS=1` written as the golden copy instead.
pub(crate) fn golden_text(what: &str, case: &str, written: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{case}.txt"));
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the golden directory");
        std::fs::write(&path, written).expect("the golden copy");
        return;
    }
    let golden = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "{} is not there: write it with ATOMOS_BLESS=1 and read what it holds",
            path.display()
        )
    });
    assert!(
        golden == written,
        "{what} writes other than {} holds; if the change is meant, ATOMOS_BLESS=1 \
         writes it again, for the diff to be read\n{}",
        path.display(),
        difference(&golden, written)
    );
}

/// One entry as a golden copy holds it: a line saying what it is, then a
/// file's text, or the size and digest of what is not text.
fn describe(path: &str, entry: &Entry) -> String {
    let what = match &entry.content {
        Content::Directory => "directory".to_owned(),
        Content::File(_) => "file".to_owned(),
        Content::Symlink(target) => format!("link to {target}"),
        Content::HardLink(other) => format!("another name for /{other}"),
    };
    let mut out = format!(
        "== /{path}  {what}, {:04o}, {}:{}\n",
        entry.mode, entry.owner.uid, entry.owner.gid
    );
    for (name, value) in &entry.xattrs {
        let _ = writeln!(out, "   {name} = {}", value.escape_ascii());
    }
    let Content::File(bytes) = &entry.content else {
        return out;
    };
    if let Ok(text) = std::str::from_utf8(bytes) {
        out.push_str(text);
        if !text.is_empty() && !text.ends_with('\n') {
            out.push_str("\n(no newline at the end)\n");
        }
    } else {
        let digest =
            atomos_engine::keys::digest(bytes)
                .iter()
                .fold(String::new(), |mut hex, byte| {
                    let _ = write!(hex, "{byte:02x}");
                    hex
                });
        let _ = writeln!(out, "({} bytes, not text, SHA-256 {digest})", bytes.len());
    }
    out
}

/// What differs between two golden copies, line by line: the first lines
/// that do, with their numbers.
fn difference(golden: &str, written: &str) -> String {
    let (golden, written): (Vec<&str>, Vec<&str>) =
        (golden.lines().collect(), written.lines().collect());
    let mut out = String::new();
    let mut shown = 0;
    for index in 0..golden.len().max(written.len()) {
        let (was, is) = (golden.get(index), written.get(index));
        if was == is {
            continue;
        }
        let _ = writeln!(
            out,
            "line {}:\n  golden:  {}\n  written: {}",
            index + 1,
            was.unwrap_or(&"(nothing)"),
            is.unwrap_or(&"(nothing)")
        );
        shown += 1;
        if shown == 10 {
            out.push_str("...\n");
            break;
        }
    }
    out
}

/// An image whose parts are kept in `cache`, named by the digest of its
/// manifest: one layer, a program file and what it says.
pub(crate) fn kept_image(cache: &atomos_engine::store::Cache, says: &str) -> String {
    kept_image_as(cache, says, "", None)
}

/// [`kept_image`], whose configuration says it runs as `user` -- empty for
/// root, as it says nothing -- with an `/etc/passwd` of `passwd` where there
/// is one.
pub(crate) fn kept_image_as(
    cache: &atomos_engine::store::Cache,
    says: &str,
    user: &str,
    passwd: Option<&str>,
) -> String {
    use std::io::Write as _;
    let digest = |bytes: &[u8]| -> String {
        let mut out = "sha256:".to_owned();
        for byte in atomos_engine::keys::digest(bytes) {
            let _ = write!(out, "{byte:02x}");
        }
        out
    };
    let mut tar = tar::Builder::new(Vec::new());
    let mut files = vec![
        ("bin/serve", &b"#!/bin/sh\n"[..], 0o755),
        ("etc/says", says.as_bytes(), 0o644),
    ];
    if let Some(passwd) = passwd {
        files.push(("etc/passwd", passwd.as_bytes(), 0o644));
    }
    for (path, contents, mode) in files {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(mode);
        header.set_size(contents.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, path, contents).expect("added");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar.into_inner().expect("a tar"))
        .expect("compressed");
    let layer = gzip.finish().expect("compressed");
    let runs_as = if user.is_empty() {
        String::new()
    } else {
        format!(r#","User":"{user}""#)
    };
    let config = format!(
        r#"{{"architecture":"amd64","os":"linux","created":"2026-10-22T00:00:00Z","config":{{"Cmd":["/bin/serve"]{runs_as}}},"rootfs":{{"type":"layers","diff_ids":[]}}}}"#
    )
    .into_bytes();
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":{}}}]}}"#,
        digest(&config),
        config.len(),
        digest(&layer),
        layer.len()
    )
    .into_bytes();
    for bytes in [&layer, &config, &manifest] {
        let wanted = atomos_oci::Digest::parse(&digest(bytes)).expect("a digest");
        cache.keep_blob(&wanted, bytes).expect("kept");
    }
    format!("ghcr.io/atomos-test/{says}@{}", digest(&manifest))
}
