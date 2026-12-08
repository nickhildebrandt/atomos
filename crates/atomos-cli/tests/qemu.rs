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

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use atomos_pppoe::{Concentrator, Proof, Terms};
use atomos_testkit::qemu::{
    Beside, Card, Disk, Firmware, MEMORY, Machine, NETWORK_CARD, SNAKEOIL_CERTIFICATE,
    SNAKEOIL_KEY, SNAKEOIL_PASSPHRASE, plain, workspace,
};
use atomos_testkit::served::Served;

/// The flagship example: two networks, a firewall with a route, packages, an
/// account, SSH, and a clock. If anything in this project does not survive
/// contact with a real kernel, it is in here.
const CONFIGURATION: &str = "../../examples/office/gateway.atomos.yaml";

/// One of the programs that run on the target, built the way it ships: a
/// release build, linked dynamically against Debian's libraries (decision
/// 0039).
///
/// Built by the `effect` stage before the tests run, not from inside one: a
/// `cargo build` nested in a `cargo test` waits on the outer run's lock on the
/// target directory.
fn shipped(program: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/release")
        .join(program);
    assert!(
        path.is_file(),
        "{} is not there. The effect stage builds it; running this test by hand needs\n  \
         cargo build -p {program} --release",
        path.display()
    );
    path
}

#[test]
fn a_configuration_becomes_a_machine_that_starts() {
    let at = workspace("built-image");
    let image = build_the_image(&at);
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), &image).expect("a writable ESP");

    let machine = Machine::boot(&Firmware::find(), &at.join("esp"), &at);
    // Long enough for firmware to read a hundred and eighty megabytes off an
    // emulated disk and for systemd to finish; short enough that a hang is a
    // failed test rather than a stopped pipeline.
    //
    // Without the terminal's own half of it: a boot is coloured, and a test
    // asserting on a sentence with escape sequences in the middle of it is a
    // test about a terminal.
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(180),
    ));

    it_handed_over(&said);
    the_system_came_up(&said);
    every_claim_it_makes_about_itself(&said, NOT_BUILT_YET, 40);
    nothing_failed_to_start(&said, NOT_MOUNTED_YET);
    // The instance's root, which its build was given: among the
    // authorities every client on the machine reads (round 15).
    let reported = reported(&said);
    for claim in ["trust:root_installed", "trust:root_trusted"] {
        assert!(
            reported
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not asked and held:\n{}",
            tail(&said)
        );
    }
}

/// Build the flagship example as it ships, and the image made from it for a
/// test: its UKI. With the instance's root made -- its file server serves a
/// site of the internal CA, so the gateway trusts the root -- in the keys
/// directory the build is given, where `atomos vault ca` writes it.
fn build_the_image(at: &Path) -> Vec<u8> {
    with_a_root(at);
    build_from(at, CONFIGURATION)
}

/// The instance's root, as `atomos vault ca` makes one, in the keys
/// directory a build in `at` is given: a certificate OpenSSL made, which is
/// all a machine that trusts it needs.
fn with_a_root(at: &Path) -> PathBuf {
    let keys = at.join("keys");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    let root = keys.join("ca-root.crt");
    let made = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
        ])
        .args([
            "-nodes",
            "-keyout",
            "/dev/null",
            "-subj",
            "/CN=office root",
            "-days",
            "30",
        ])
        .arg("-out")
        .arg(&root)
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    root
}

/// `atomos build`: the program itself, from its arguments to the file and its
/// record, with the init a release puts beside it -- and the image made from
/// what it built for a test, by the engine's own function (Q-184).
fn build_from(at: &Path, configuration: &str) -> Vec<u8> {
    built(at, configuration, true, None)
}

/// The same, for the one machine these settings describe (Q-052).
fn build_for(at: &Path, configuration: &str, settings: &str) -> Vec<u8> {
    let file = at.join("machine.settings.yaml");
    std::fs::write(&file, settings).expect("a writable settings file");
    built(at, configuration, true, Some(&file))
}

/// A wire between two machines, as QEMU is told of one end: a Unix socket in
/// `at`, which the machine that starts first listens on and the other
/// connects to. A file in the test's own directory, where a port on the
/// loopback is one a test running beside this one could take first.
fn wire(at: &Path, index: usize, listens: bool) -> String {
    format!(
        "stream,server={},addr.type=unix,addr.path={}",
        if listens { "on" } else { "off" },
        at.join(format!("wire{index}.sock")).display()
    )
}

/// The file of one format, as the build named it after `--output`.
fn output(at: &Path, ending: &str) -> PathBuf {
    at.join(format!("image.{ending}"))
}

/// `atomos build`, as the image ships; and, for a test, the image made from it
/// for one -- what `atomos test` makes, made by the function it makes it with,
/// [`atomos_engine::deliver::tested`] (Q-184). What a machine here is started
/// from: for a UKI, the test image's; for a disk, the disk as the build wrote
/// it, and beside it [`started_from`], around the test image's UKI.
///
/// The harness boots what it builds itself, rather than through `atomos
/// test`: what it asks of a machine -- a passphrase on the serial line, a
/// credential from the hypervisor, a provider on a wire -- is more than a
/// test of an image asks.
fn built(at: &Path, configuration: &str, test: bool, settings: Option<&Path>) -> Vec<u8> {
    built_answering(at, configuration, (test, settings), &[])
}

/// [`built`], with `typed` on standard input, a line each, under `--yes`:
/// the project's vault's passphrase, for a machine of a project whose vault
/// opens at boot.
fn built_answering(
    at: &Path,
    configuration: &str,
    (test, settings): (bool, Option<&Path>),
    typed: &[&str],
) -> Vec<u8> {
    use std::io::Write as _;
    let mut build = atomos_build(at, configuration, settings);
    let out = if typed.is_empty() {
        build.output().expect("atomos runs")
    } else {
        let mut child = build
            .arg("--yes")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("atomos runs");
        let mut input = child.stdin.take().expect("a pipe");
        for line in typed {
            writeln!(input, "{line}").expect("it is still listening");
        }
        drop(input);
        child.wait_with_output().expect("it finishes")
    };
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the build failed:\n{said}");

    // The first format the configuration names, which is the one a machine is
    // started from here: the UKI, or a virtual machine's qcow2.
    let first = if said.contains("image.qcow2") {
        "qcow2"
    } else {
        "efi"
    };
    let bytes = std::fs::read(output(at, first)).expect("the image is where it was asked to be");
    let record = std::fs::read_to_string(at.join("image.manifest.json"))
        .expect("the record is beside the image");
    every_file_is_the_one_the_record_names(&record, at, &said);
    the_record_is_of_this_build(&record, &said);
    let sbom = std::fs::read_to_string(at.join("image.cdx.json"))
        .expect("the bill of materials is beside the image");
    the_sbom_is_the_records(&sbom, &record);
    // Out of the UKI, which a virtual machine's disk holds where no search
    // through its file can be sure to find it whole.
    if first == "efi" {
        the_build_said_what_it_built(&said, &bytes);
        the_rescue_shell_runs(&bytes, at);
    }
    if !test {
        return bytes;
    }
    let shipped_uki = atomos_image::read::image(&output(at, first))
        .unwrap_or_else(|why| panic!("the image the build wrote: {why}"))
        .uki;
    let fitted = atomos_engine::deliver::tested(
        &shipped_uki,
        &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        atomos_engine::deliver::TestParts::default(),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    if first == "efi" {
        return fitted;
    }
    around(&started_from(at), &fitted);
    bytes
}

/// The disk a machine [`built`] as a disk for a test starts from: written to
/// as the machine's own is, so that the ID it keeps on the ESP it started from
/// is there when it starts again (Q-130).
fn started_from(at: &Path) -> PathBuf {
    at.join("started-from.qcow2")
}

/// A disk around a UKI, as `atomos test` wraps one: an ESP with it where the
/// firmware looks, written by the build's own disk writer.
fn around(disk: &Path, uki: &[u8]) {
    use atomos_image::disk::{Layout, write};
    use atomos_image::gpt::Guid;
    let mut file = std::fs::File::create(disk).expect("a writable disk file");
    write(
        &Layout {
            guid: Guid::from_bytes(*b"atomos test disk"),
            esp: Guid::from_bytes(*b"atomos test esp "),
            uki,
            beside: &[],
            data: Vec::new(),
            whole: None,
        },
        &mut file,
    )
    .expect("a disk around the test image");
}

/// A machine built as a disk for a test, as it starts: from the disk around
/// its test image, its own beside it.
fn tested<'a>(disk: &'a Path, started_from: &'a Path) -> Disk<'a> {
    Disk::of(disk).started_from(started_from)
}

/// `atomos build` of `configuration` into `at`, as the image ships, with the
/// programs a release puts beside it.
///
/// Into a cache of its own, so every step runs and the base image is folded
/// again: a build from nothing but its downloads, rather than from whatever
/// the last one left behind. The downloads are shared across runs and tests,
/// under `target/` -- the base image's blobs and Debian's packages (Q-081),
/// linked into that cache. Nothing in either can be stale -- a blob is checked
/// against its digest, a package against the signed index -- and fetching
/// them is proved by the network tests of `atomos-oci` and the apt cache test,
/// not here.
fn atomos_build(at: &Path, configuration: &str, settings: Option<&Path>) -> Command {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(configuration);
    let cache = at.join("cache");
    shared_with_every_test(&cache);

    let image = at.join("image");
    let mut build = Command::new(env!("CARGO_BIN_EXE_atomos"));
    build.arg("build").arg(&source);
    if std::fs::read_to_string(&source).is_ok_and(|text| text.contains("\nvault:")) {
        build.arg("--keyring").arg(shipped("atomos-keyring"));
    }
    if std::fs::read_to_string(&source).is_ok_and(|text| text.contains("\ndyndns:")) {
        build.arg("--dyndns").arg(shipped("atomos-dyndns"));
    }
    if let Some(settings) = settings {
        build.arg("--settings").arg(settings);
    }
    build
        .arg("--init")
        .arg(shipped("atomos-init"))
        .arg("--cache")
        .arg(&cache)
        // The examples ask for no generated key; were one to, the private
        // halves would go here rather than beside the example.
        .arg("--keys")
        .arg(at.join("keys"))
        .arg("--output")
        .arg(&image);
    build
}

/// Every file the build wrote is the one its record names, by size and by
/// hash -- the raw disk's holes included, which is what `sha256sum` reads --
/// and the report names it (Q-085).
fn every_file_is_the_one_the_record_names(record: &str, at: &Path, said: &str) {
    let manifest: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    let outputs = manifest["outputs"].as_array().expect("a list of files");
    assert!(!outputs.is_empty(), "a build writes something");
    for written in outputs {
        let format = written["format"].as_str().expect("a format");
        let ending = match format {
            "uki" => "efi",
            "raw" => "img",
            other => other,
        };
        let file = output(at, ending);
        let digest = sha256_of(&file);
        assert_eq!(
            written["sha256"], digest,
            "{format}: the file is the one recorded"
        );
        let bytes = std::fs::metadata(&file).expect("there").len();
        assert_eq!(written["bytes"], bytes, "{format}");
        let row = report_line(said, format);
        assert!(
            row.contains(&format!("({bytes} bytes)")) && row.ends_with(&file.display().to_string()),
            "{format}: the report names the file and its size: {row}"
        );
    }
}

/// The SHA-256 of a file, as `sha256sum` says.
fn sha256_of(file: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(file)
        .output()
        .expect("sha256sum runs");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The rescue shell the initramfs carries is a program that runs (Q-094):
/// taken out of the image the way the init finds it, and asked to do sums.
fn the_rescue_shell_runs(image: &[u8], at: &Path) {
    // The archive is uncompressed: a newc header, the name, then the file.
    let named = b"bin/busybox\0";
    let name_at = image
        .windows(named.len())
        .position(|window| window == named)
        .expect("the initramfs carries a shell at /bin/busybox");
    let header = &image[name_at - 110..name_at];
    assert_eq!(
        &header[..6],
        b"070701",
        "a newc header in front of the name"
    );
    let size = usize::from_str_radix(std::str::from_utf8(&header[54..62]).expect("hex"), 16)
        .expect("a size");
    let data_at = (name_at + named.len()).div_ceil(4) * 4;
    let shell = at.join("busybox");
    std::fs::write(&shell, &image[data_at..data_at + size]).expect("written");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755))
            .expect("made runnable");
    }
    let out = Command::new(&shell)
        .args(["sh", "-c", "echo $((6 * 7))"])
        .output()
        .expect("the shell runs");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "42",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The bill of materials says what the record says (Q-084): the image by its
/// digest, and every package, each with the checksum the record has for it.
fn the_sbom_is_the_records(sbom: &str, record: &str) {
    let sbom: serde_json::Value = serde_json::from_str(sbom).expect("the SBOM is JSON");
    let record: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], atomos_engine::sbom::SPEC_VERSION);
    let packages = sbom["components"].as_array().expect("components");
    let recorded: Vec<&serde_json::Value> = record["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .chain(record["initramfs"].as_array().expect("the initramfs's"))
        .collect();
    let disks = record["outputs"]
        .as_array()
        .expect("a list of files")
        .iter()
        .filter(|output| output["format"] != "uki")
        .count();
    assert_eq!(
        packages.len(),
        recorded.len() + disks,
        "every disk the image is written in, and every package"
    );
    assert_eq!(
        sbom["metadata"]["component"]["hashes"][0]["content"],
        record["image"]["sha256"]
    );
    for package in recorded {
        let listed = packages
            .iter()
            .find(|listed| {
                listed["name"] == package["name"] && listed["version"] == package["version"]
            })
            .unwrap_or_else(|| panic!("{} is in the record and not the SBOM", package["name"]));
        assert_eq!(
            listed["hashes"][0]["content"], package["sha256"],
            "{}",
            package["name"]
        );
    }
}

/// The value after a label in the summary a build ends with.
fn report_line<'a>(said: &'a str, label: &str) -> &'a str {
    // `│ Boot image       201.7 MiB (211534336 bytes)      │`
    said.lines()
        .find_map(|line| {
            let row = line
                .strip_prefix("\u{2502} ")?
                .strip_suffix("\u{2502}")?
                .trim_end();
            let rest = row.strip_prefix(label)?;
            rest.starts_with("  ").then(|| rest.trim())
        })
        .unwrap_or_else(|| panic!("the build reports no {label}:\n{said}"))
}

/// The exact size a summary gives in parentheses: `201.7 MiB (211534336 bytes)`.
fn bytes_in(value: &str) -> u64 {
    value
        .rsplit_once('(')
        .and_then(|(_, inside)| inside.strip_suffix(" bytes)"))
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("no size in bytes in {value:?}"))
}

/// What the report says about the file is the file.
fn the_build_said_what_it_built(said: &str, image: &[u8]) {
    assert_eq!(
        bytes_in(report_line(said, "Boot image")),
        image.len() as u64,
        "the size a person is told is the file they get"
    );
    // `18706 paths, 234.4 MiB (245833728 bytes)`
    let root = bytes_in(report_line(said, "Root filesystem"));
    assert!(
        root < image.len() as u64,
        "the root filesystem travels inside it: {root} in {}",
        image.len()
    );
}

/// The record a build writes beside the image (§13) is about that image and
/// what is in it, rather than about some build.
fn the_record_is_of_this_build(record: &str, said: &str) {
    let manifest: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    assert!(
        manifest.get("manifest").is_none(),
        "a record carries no version (§13a)"
    );
    assert_eq!(
        manifest["image"]["bytes"],
        bytes_in(report_line(said, "Boot image")),
        "the UKI, which every file carries"
    );
    assert_eq!(manifest["base"]["digest"], report_line(said, "Base image"));

    let steps = manifest["steps"].as_array().expect("a list of steps");
    assert_eq!(
        report_line(said, "Steps"),
        format!("{} run, 0 from the cache", steps.len()),
        "every step of the plan, once, and each one run"
    );
    assert!(
        steps.iter().all(|step| step["from_cache"] == false),
        "nothing was kept, so nothing came from the cache"
    );
    let packages = manifest["packages"].as_array().expect("a list of packages");
    for package in ["base-files", "systemd", "linux-image-amd64"] {
        assert!(
            packages
                .iter()
                .any(|installed| installed["name"] == package),
            "{package} is installed, so it is recorded"
        );
    }
    // Each with the checksum of its `.deb`, as the archive's signed index
    // names it (Q-084) -- every one, or the build said which not: the base
    // image's, where the archive has moved on since it was made (Q-284).
    let mut unnamed = Vec::new();
    for package in packages {
        let sha256 = package["sha256"].as_str().unwrap_or_default();
        let checksummed = sha256.len() == 64
            && package["url"].as_str().is_some_and(|url| {
                std::path::Path::new(url)
                    .extension()
                    .is_some_and(|ending| ending == "deb")
            });
        if !checksummed {
            assert!(
                package["sha256"].is_null() && package["url"].is_null(),
                "a checksum or an address that is none: {package}"
            );
            unnamed.push(package["name"].as_str().unwrap_or_default().to_owned());
        }
    }
    if !unnamed.is_empty() {
        // As said, a long line wrapped: its words, one space apart.
        let flowed = said.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flowed.contains(&format!(
                "warning[packages-without-checksum]: {} installed package(s) are not in the \
                 archive's current indexes",
                unnamed.len()
            )),
            "{unnamed:?} recorded without a checksum, and the build did not say so:\n{said}"
        );
        if unnamed.len() <= 10 {
            for name in &unnamed {
                assert!(flowed.contains(name.as_str()), "{name} is said");
            }
        }
    }
    // And the rescue shell's package, which no root filesystem installs (Q-094).
    let initramfs = manifest["initramfs"].as_array().expect("the initramfs's");
    assert!(
        initramfs.len() == 1
            && initramfs[0]["name"] == "busybox-static"
            && initramfs[0]["sha256"]
                .as_str()
                .is_some_and(|sha256| sha256.len() == 64),
        "{initramfs:?}"
    );
    // Nothing to warn about but what the configuration declares and nothing
    // builds yet, and what it acknowledges with its reason, which the record
    // keeps as it keeps every warning: by its identifier in the catalogue,
    // and what it said (decision 0042).
    let warnings = manifest["warnings"].as_array().expect("a list of warnings");
    assert!(
        warnings.iter().all(|warning| {
            let unbuilt = warning["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("unbuilt-"))
                && warning["text"]
                    .as_str()
                    .is_some_and(|text| text.contains(" is not built yet: "));
            let acknowledged = warning["acknowledged"]
                .as_str()
                .is_some_and(|because| !because.is_empty());
            // About the build and not the configuration: the base image's
            // packages the archive has moved on from, said above (Q-284).
            let behind = warning["id"] == "packages-without-checksum";
            unbuilt || acknowledged || behind
        }),
        "{warnings:?}"
    );
}

/// The handover, which is `atomos-init`'s whole job.
fn it_handed_over(said: &str) {
    assert!(
        said.contains("Run /init as init process"),
        "the kernel did not reach our init:\n{}",
        tail(said)
    );
    assert!(
        !said.contains("cannot start this system"),
        "atomos-init refused to hand over:\n{}",
        tail(said)
    );
}

/// And then the system the configuration describes.
fn the_system_came_up(said: &str) {
    assert!(
        said.contains("Reached target multi-user.target"),
        "systemd did not finish starting:\n{}",
        tail(said)
    );
    for what in [
        // The build's own description, out of os-release, which is the
        // `identity` module's claim made true.
        "Welcome to Gateway and app host for the Berlin office!",
        // The hostname, from `system.hostname`.
        "gw01",
        // The host key made on the machine rather than in the build
        // sandbox: Debian's unit, which runs only where there is none.
        "Finished sshd-keygen.service",
        "Started ssh.service",
        // The clock, which no configuration asked for.
        "Started chrony.service",
        // And the ruleset loading, which is nftables saying the file this
        // project generated is a ruleset -- the oracle that decides (§7).
        "Finished nftables.service",
    ] {
        assert!(said.contains(what), "{what:?} is missing:\n{}", tail(said));
    }
}

/// The claims this image does not make true yet, and why.
///
/// Every one of them is a thing that is **not built**, not a thing that is
/// broken: a failure outside this list is a regression, and a line in it that
/// matches nothing is work that has landed and a line somebody should delete.
/// Both are failures of this test, which is the point of writing it as a list
/// rather than as a count.
const NOT_BUILT_YET: &[(&str, &str)] = &[
    // One entry per kind rather than a blanket `networks:`, because the backend
    // itself is built now and a claim that passes has no business being
    // excused. Every one of these asks `nmcli` about a profile, or the kernel
    // about what a profile brings up, and there are no profiles: which socket
    // a network is on decides both the connection's type and a VLAN's parent,
    // so it comes from outside the configuration (the network phase, Q-052).
    (
        "networks:configured/",
        "there is no keyfile for the network yet",
    ),
    (
        "networks:address/",
        "an address lives in a keyfile, and there is none",
    ),
    (
        "networks:up/",
        "and with no keyfile no device carries the network's address",
    ),
    ("networks:vlan/", "so does a VLAN id"),
    (
        "networks:public/",
        "and the default route follows from a connection that was brought up",
    ),
    (
        "networks:pppoe_",
        "the PPPoE session is part of the profile as well",
    ),
    // The clock answers on its address on the network it serves, and with no
    // profile that address is on no interface: asked on the router, built with
    // its settings, it answers.
    (
        "time:answers/",
        "the served network's address comes with its keyfile, and there is none",
    ),
    // The dns claims that are about a file pass; the three that are about an
    // answer do not, and each for its own reason.
    (
        "dns:reaches/",
        "asking an upstream resolver needs a network, and the harness boots this machine with \
         no NIC",
    ),
    (
        "dns:answers_for_the_world",
        "and so does forwarding a query to one",
    ),
    (
        "dns:refuses_rebinding",
        "and so does refusing what one answers: the claim asks for an answer from the world, \
         and the machine's resolver reaches none",
    ),
    (
        "dns:validates",
        "and so does checking an answer's signatures, which only the world's signed answers have",
    ),
    (
        "dns:refuses_forgeries",
        "and so does refusing the world's one forged answer",
    ),
    (
        "time:synchronised",
        "and so does following a time server, which only a network reaches",
    ),
    // Of its project, it is booted alone: what it reaches of the others is
    // asked in the project's test, which boots them beside it.
    (
        "sites:reaches/",
        "and so does reaching the file server's wiki, which is not booted beside it",
    ),
];

/// Every claim the configuration produced, answered on the machine itself.
///
/// §7 is explicit that reading back the file a module just wrote proves
/// nothing, so the daemon in the image asks the machine. What it cannot answer
/// from inside it says so about, by name, and that is not a pass either.
///
/// A claim about something not built yet says so itself, and is reported as
/// `unbuilt` rather than failed -- an installation's pool, which the
/// installer makes, and every claim of the journal's and the vault's kept on
/// it: `not_built` is for what a machine in a test cannot make true -- a
/// network with no keyfile, a wire nobody plugged in.
fn every_claim_it_makes_about_itself(said: &str, not_built: &[(&str, &str)], at_least: usize) {
    let reported = reported(said);
    let summary = reported
        .iter()
        .find_map(|line| line.strip_prefix("TESTD summary "))
        .unwrap_or_else(|| panic!("the daemon did not report:\n{}", tail(said)));

    let failures: Vec<&str> = reported
        .iter()
        .filter_map(|line| line.strip_prefix("TESTD failed "))
        .collect();

    let unexpected: Vec<&&str> = failures
        .iter()
        .filter(|failure| {
            !not_built
                .iter()
                .any(|(claim, _)| failure.starts_with(claim))
        })
        // A machine booted from QEMU's emulated FAT directory boots from a
        // disk with no GPT on it, so atomos-init finds no ESP to keep its ID
        // on, and says so; that one answer is the harness's, not the image's
        // (Q-149). Every other answer to the claim still fails -- and the
        // tests that boot a real disk hold it whole.
        .filter(|failure| {
            !(failure.starts_with("boot:machine_id_kept")
                && failure.contains("booted from no disk"))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} claim(s) this image makes about itself are not true, and are not on the list of \
         things that are not built:\n{}",
        unexpected.len(),
        unexpected
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    for (claim, why) in not_built {
        assert!(
            failures.iter().any(|failure| failure.starts_with(claim)),
            "nothing beginning {claim:?} failed any more. It was on the list because {why}, so \
             either that is built now -- in which case delete the line -- or the claim stopped \
             being derived, which is worse"
        );
    }

    let answered: usize = summary
        .split_once(" answered")
        .and_then(|(count, _)| count.parse().ok())
        .unwrap_or_default();
    assert!(
        answered > at_least,
        "only {answered} claim(s) were answered on the machine, which is too few to mean \
         anything: {summary}"
    );
}

/// Nothing the machine starts fails to: dnsmasq included, which serves a
/// network whose socket nothing names here -- the gateway is built without
/// settings, as an installation is, whose wiring is the installer's -- and
/// binds the interface when it appears rather than refusing to start (Q-091).
fn nothing_failed_to_start(said: &str, not_mounted: &[(&str, &str)]) {
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| {
            line.contains("Failed to start")
                // A mount's failure as the journal says it, whole: the
                // console's own line shortens the unit's name in the middle.
                || (line.contains("systemd[1]:") && UNMOUNTED.iter().any(|said| line.contains(said)))
        })
        // The daemon's own unit exits non-zero when a claim failed, which is
        // its report rather than the system failing to come up. What it found
        // is asserted where the claims are.
        .filter(|line| !line.contains("atomos-testd"))
        .filter(|line| !not_mounted.iter().any(|(unit, _)| line.contains(unit)))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    // And what is excused fails, loudly: a mount that waited quietly for a
    // pool that is not there would be the boot Q-061 decided against.
    for (unit, why) in not_mounted {
        assert!(
            said.lines().any(|line| line.contains(unit)
                && UNMOUNTED.iter().any(|said| line.contains(said))),
            "{unit} was excused ({why}) and did not fail: work that has landed, or a mount \
             that waits in silence:\n{}",
            tail(said)
        );
    }
}

/// What systemd says of a mount that did not happen: its own wait ran out, the
/// device's did first, or the filesystem refused.
const UNMOUNTED: &[&str] = &[
    "Timed out mounting",
    "Dependency failed for",
    "Failed to mount",
];

/// What the gateway does not mount yet, and why: the pool is made by the
/// installer, which is not built, and each of its mounts fails at boot --
/// within seconds and visibly, because a machine whose data is not there is
/// broken (Q-061). The list falls away the day the installer makes a pool.
const NOT_MOUNTED_YET: &[(&str, &str)] = &[
    (
        "srv.mount",
        "the pool `system` is made by the installer, which is not built",
    ),
    ("var-lib-postgresql.mount", "the same pool"),
    (
        "var-log-journal.mount",
        "the same pool, which keeps the journal",
    ),
    (
        "systemd-journal-flush.service",
        "it moves the journal onto that mount, and waits for it",
    ),
];

/// What the daemon said, whichever way its lines reached the console.
///
/// systemd gives a service's output to the journal and to the console, and the
/// journal's copy comes back with the time and the program's name in front of
/// it. Which of the two a line arrived as is not something this test has an
/// opinion about.
fn reported(said: &str) -> Vec<&str> {
    said.lines()
        .filter_map(|line| line.find("TESTD ").map(|at| &line[at..]))
        .collect()
}

/// The end of what a machine said, which is where a failure is.
fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

// --- the vm target -------------------------------------------------------

/// The virtual machine example.
const VM_CONFIGURATION: &str = "../../examples/ci/runner.atomos.yaml";

/// The project of the example machine `example`, copied into `at`: a test
/// writes the machine's file there, changed, and builds it as a machine of
/// its project.
fn in_its_project(at: &Path, example: &str) {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(example)
        .with_file_name(atomos_config::project::FILE);
    std::fs::copy(&project, at.join(atomos_config::project::FILE)).expect("the project");
}

/// A configuration written whole -- a fixture, a variant, a test's own --
/// made the project of one machine it is (Q-271), in `at`: the machine's
/// file, which a command reads. A fixture keeps a machine whole, as the
/// tests compose it; booted, it is a machine of a project, as every one is
/// (`atomos_testkit::project`, which a test of `atomos-modules` holds to
/// claiming what the file claims).
fn as_a_project(at: &Path, single: &str) -> PathBuf {
    let (project, machine) = atomos_testkit::project::split(single);
    let name = project
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("name: "))
        .expect("the project's name, its machine's")
        .to_owned();
    std::fs::create_dir_all(at).expect("a directory for the project");
    std::fs::write(at.join(atomos_config::project::FILE), project).expect("the project");
    let file = at.join(format!("{name}.atomos.yaml"));
    std::fs::write(&file, machine).expect("the machine");
    file
}

/// The machine whose file is `machine`, assembled with the project beside
/// it as a build assembles it.
fn assembled(machine: &Path) -> atomos_config::Config {
    use atomos_config::project;
    let at = machine.with_file_name(project::FILE);
    let read = project::read(
        &at.display().to_string(),
        &std::fs::read_to_string(&at).expect("the project"),
    )
    .expect("the project reads");
    let file = machine
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let entry = read
        .machines
        .iter()
        .find(|entry| entry.file() == file)
        .expect("the machine's entry");
    let path = machine.display().to_string();
    let own = project::machine(
        &path,
        &std::fs::read_to_string(machine).expect("the machine"),
        entry,
    )
    .expect("the machine reads");
    project::assemble(&read, &at.display().to_string(), entry, own, &path)
        .expect("the machine assembles")
}

/// The UUID of the filesystem the virtual machine mounts by its UUID.
const CACHE_UUID: &str = "0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b";

/// A file of 128 MiB in `at` made a filesystem by this command, which is
/// given the file last: one somebody else made, for a machine to find.
fn filesystem(at: &Path, name: &str, command: &[&str]) -> PathBuf {
    let file = at.join(name);
    std::fs::File::create(&file)
        .and_then(|made| made.set_len(128 << 20))
        .expect("a file for the filesystem");
    let made = Command::new(command[0])
        .args(&command[1..])
        .arg(&file)
        .output()
        .expect("the filesystem's tool runs");
    assert!(
        made.status.success(),
        "{}: {}",
        command[0],
        String::from_utf8_lossy(&made.stderr)
    );
    file
}

/// An empty raw disk of 64 MiB in `at`: one of the two beside a virtual
/// machine's own that answer for their health as real ones do (V5), a SATA
/// disk and an `NVMe` one, which smartd watches.
fn empty_disk(at: &Path, name: &str) -> PathBuf {
    let disk = at.join(name);
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(64 << 20))
        .expect("an empty disk");
    disk
}

/// smartd found both disks that answer SMART, under its confinement: what its
/// claim asks of each disk smartctl finds -- and here they are, so that the
/// claim did not hold over none.
fn smartd_watches_both(said: &str) {
    for disk in ["/dev/sda", "/dev/nvme0"] {
        assert!(
            said.lines()
                .any(|line| line.contains(&format!("Device: {disk}"))
                    && line.contains("Adding to \"monitor\" list")),
            "smartd does not watch {disk}:\n{}",
            tail(said)
        );
    }
}

/// systemd keeps the bench's watchdog, as its claim asks where there is one --
/// and here there is, so that the claim did not hold over none.
fn the_watchdog_is_kept(said: &str) {
    assert!(
        said.contains("Watchdog running with a hardware timeout of 1min")
            || said.contains("Watchdog running with a timeout of 1min"),
        "systemd does not keep the watchdog:\n{}",
        tail(said)
    );
}

/// What the virtual machine booted from its disk must answer, not only not
/// fail: its two filesystems somebody else made, its pool looked after (V5)
/// -- scrubbed under its confinement, its devices' error counters nought --
/// on a bench, its disks that answer SMART watched and healthy, smartd under
/// its ceiling, its memory's error counters checked, its watchdog kept, its
/// sensors watched -- and its kiosk.
const ANSWERED_ON_ITS_DISK: [&str; 24] = [
    "mounts:filesystem/srv/cache",
    "mounts:filesystem/var/lib/builds",
    "mounts:subvolume/var/lib/builds",
    "mounts:confined/srv/cache",
    "storage:scrubbed_monthly/data",
    "storage:scrubs/data",
    "storage:balanced_monthly/data",
    "storage:balances/data",
    "storage:trimmed/data",
    "storage:room_watched/data",
    "storage:room/data",
    "storage:errors_watched/data",
    "storage:device_errors/data",
    "health:disks_watched",
    "health:disks_healthy",
    "health:memory_errors_watched",
    "health:memory_errors",
    "health:watchdog",
    "health:sensors_watched",
    "health:sensors_within_limits",
    "hardening:confined/smartmontools.service",
    "kiosk:shows",
    "kiosk:display",
    "kiosk:hardened",
];

#[test]
fn a_virtual_machine_boots_from_the_disk_it_was_built_as() {
    // The vm target end to end (Q-070, Q-071): the configuration becomes one
    // qcow2 file, and a hypervisor with nothing but that file on a virtio disk
    // starts it -- firmware, partition table, ESP, UKI, kernel, systemd -- and
    // the machine answers its own claims, including its console and the size
    // of its pool's partition.
    let at = workspace("built-vm");
    // The runner as it ships, and two filesystems somebody else made for it,
    // mounted by what they are (Q-114): one by its UUID, and a subvolume of a
    // btrfs one by its label. And a kiosk on its console, in text, with no
    // display server (Q-113).
    let configuration = at.join("runner.atomos.yaml");
    in_its_project(&at, VM_CONFIGURATION);
    std::fs::write(
        &configuration,
        format!(
            "{}\nmounts:\n  - path: /srv/cache\n    uuid: {CACHE_UUID}\n  \
             - path: /var/lib/builds\n    label: scratch\n    subvolume: builds\n\
             packages: [procps]\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  \
             user: kiosk\n  command: [/usr/bin/top, -b, -d, '5']\n  display: console\n",
            std::fs::read_to_string(VM_CONFIGURATION).expect("the example")
        ),
    )
    .expect("a writable configuration");
    let cache = filesystem(
        &at,
        "cache.img",
        &["/usr/sbin/mkfs.ext4", "-q", "-U", CACHE_UUID],
    );
    let scratch = at.join("scratch.root");
    std::fs::create_dir_all(scratch.join("builds")).expect("a subvolume's directory");
    let scratch = filesystem(
        &at,
        "scratch.img",
        &[
            "/usr/sbin/mkfs.btrfs",
            "-q",
            "-L",
            "scratch",
            "-r",
            &scratch.display().to_string(),
            "-u",
            "rw:builds",
        ],
    );
    let disk = build_from(&at, &configuration.display().to_string());
    assert_eq!(&disk[..4], b"QFI\xfb", "what came out is a qcow2 disk");
    let file = at.join("runner.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    // The same disk in every other format, which the hypervisors that take
    // them read as this one, byte for byte (Q-085).
    for (format, ending) in [("vmdk", "vmdk"), ("vpc", "vhd"), ("raw", "img")] {
        let compared = Command::new("qemu-img")
            .args(["compare", "-f", "qcow2", "-F", format])
            .arg(output(&at, "qcow2"))
            .arg(output(&at, ending))
            .output()
            .expect("qemu-img runs");
        assert!(
            compared.status.success(),
            "the {format} disk is not the qcow2 one: {}{}",
            String::from_utf8_lossy(&compared.stdout),
            String::from_utf8_lossy(&compared.stderr)
        );
    }

    // The pool as the build made it: whole, and the generation it starts at.
    let made = the_pool_on(&file, &at);

    let (sata, nvme) = (empty_disk(&at, "sata.img"), empty_disk(&at, "nvme.img"));
    let beside = [
        Beside::Virtio(&cache),
        Beside::Virtio(&scratch),
        Beside::Sata(&sata),
        Beside::Nvme(&nvme),
    ];
    // On a bench, which systemd takes for hardware: what runs on real
    // hardware alone runs, and is asked (V5).
    let mut machine = Machine::boot_disk_on_a_bench(
        &Firmware::find(),
        tested(&file, &started_from(&at)),
        &beside,
        &at,
        2048,
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(180),
    ));

    it_handed_over(&said);
    smartd_watches_both(&said);
    the_watchdog_is_kept(&said);
    assert!(
        said.contains("vda: vda1 vda2"),
        "the kernel did not find the ESP and the pool's partition:\n{}",
        tail(&said)
    );
    // Asked, and answered: not only claims that did not fail.
    for claim in ANSWERED_ON_ITS_DISK {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    // Nothing failed to start, and every mount was made: the pool's, and
    // both filesystems somebody else made.
    nothing_failed_to_start(&said, &[]);
    every_claim_it_makes_about_itself(&said, &[], 30);

    // And the pool the build made is one the kernel kept using: shut down by
    // its power button, the machine has written to it -- a generation past
    // the one it was made in -- and `btrfs check` finds it whole (Q-118).
    machine
        .power_off(Duration::from_secs(120))
        .unwrap_or_else(|why| panic!("{why}"));
    let left = the_pool_on(&file, &at);
    assert!(
        left > made,
        "the kernel committed to the pool: generation {made} when made, {left} when left"
    );

    // Booted once more, made to break what it claims (Q-230): its pool's
    // mounts, the filesystems somebody else made, the kiosk on its console.
    broken_again(&file, &beside, &at);
}

/// A machine built as a disk, booted once more from a disk around the image
/// made from it to break what it claims (Q-230), with the disks `beside` it:
/// each claim that held broken, asked, mended and asked again, as it should.
fn broken_again(file: &Path, beside: &[Beside<'_>], at: &Path) {
    let breaking = at.join("breaking.qcow2");
    around(
        &breaking,
        &atomos_engine::deliver::tested(
            &atomos_image::read::image(file)
                .unwrap_or_else(|why| panic!("the disk: {why}"))
                .uki,
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            atomos_engine::deliver::TestParts {
                shadow: None,
                breaking: true,
                short: false,
                aired: &[],
            },
        )
        .unwrap_or_else(|why| panic!("the image made from it to break it: {why}")),
    );
    let machine =
        Machine::boot_disk_on_a_bench(&Firmware::find(), tested(file, &breaking), beside, at, 2048);
    broke_as_it_should(&plain(
        &machine.until(&["TESTD broken summary"], Duration::from_mins(15)),
    ));
}

/// The second partition of a qcow2 disk -- a virtual machine's first pool --
/// as a file of its own, which `btrfs check` must find whole: its generation.
fn the_pool_on(disk: &Path, at: &Path) -> u64 {
    let raw = at.join("after.img");
    let pool = at.join("pool.img");
    let converted = Command::new("qemu-img")
        .args(["convert", "-O", "raw", "-S", "4k"])
        .arg(disk)
        .arg(&raw)
        .status()
        .expect("qemu-img runs");
    assert!(converted.success(), "qemu-img convert");
    let listed = Command::new("partx")
        .args(["-g", "-o", "START,SECTORS", "--nr", "2"])
        .arg(&raw)
        .output()
        .expect("partx runs");
    let listed = String::from_utf8_lossy(&listed.stdout);
    let mut words = listed
        .split_whitespace()
        .map(|word| word.parse::<u64>().expect("a number"));
    let (start, sectors) = (
        words.next().expect("a start"),
        words.next().expect("a length"),
    );
    {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut from = std::fs::File::open(&raw).expect("the disk");
        let mut to = std::fs::File::create(&pool).expect("the pool");
        to.set_len(sectors * 512).expect("sized");
        from.seek(SeekFrom::Start(start * 512)).expect("seek");
        // Block by block, leaving what is zero a hole.
        let mut block = vec![0u8; 1 << 20];
        let mut left = sectors * 512;
        let mut written = 0u64;
        while left > 0 {
            let take = usize::try_from(left.min(block.len() as u64)).expect("a size");
            from.read_exact(&mut block[..take]).expect("read");
            if block[..take].iter().any(|byte| *byte != 0) {
                to.seek(SeekFrom::Start(written)).expect("seek");
                to.write_all(&block[..take]).expect("write");
            }
            written += take as u64;
            left -= take as u64;
        }
    }
    let _ = std::fs::remove_file(&raw);
    let check = Command::new("btrfs")
        .args(["check", "--readonly"])
        .arg(&pool)
        .output()
        .expect("btrfs check runs");
    assert!(
        check.status.success(),
        "btrfs check of the pool after the machine ran:\n{}{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    let superblock = Command::new("btrfs")
        .args(["inspect-internal", "dump-super"])
        .arg(&pool)
        .output()
        .expect("btrfs runs");
    let superblock = String::from_utf8_lossy(&superblock.stdout);
    let generation = superblock
        .lines()
        .find_map(|line| line.strip_prefix("generation"))
        .and_then(|rest| rest.trim().parse().ok())
        .expect("a generation");
    let _ = std::fs::remove_file(&pool);
    generation
}

// --- the network_boot target ---------------------------------------------

/// The kiosk example, which keeps nothing and is fetched over the network
/// every time it starts.
const KIOSK_CONFIGURATION: &str = "../../examples/lobby/kiosk.atomos.yaml";

/// The page the example shows, which the test serves in its place.
const KIOSK_PAGE: &str = "https://intranet.example.com/lobby";

/// What the test serves instead: a page whose colour is the answer.
const PAGE: &str = include_str!("fixtures/kiosk.html");

/// Where it goes, on an origin the kiosk is allowed to go to.
const ELSEWHERE: &str = include_str!("fixtures/kiosk-elsewhere.html");

/// The colour of that page.
const GONE_ELSEWHERE: [u8; 3] = [0x7a, 0x3c, 0xc2];

/// And from there, an origin it is allowed to go to whose certificate nobody
/// vouches for.
const SECURE: &str = include_str!("fixtures/kiosk-secure.html");

/// The colour of that page, which the screen must never show.
const PAST_THE_WARNING: [u8; 3] = [0xa0, 0x00, 0x60];

/// The colour of the browser's warning about that certificate: white, with a
/// little on it.
const A_CERTIFICATE_WARNING: [u8; 3] = [0xff, 0xff, 0xff];

/// What Chromium takes, typed at that warning, for going past it anyway.
const PAST_IT_ANYWAY: &[&str] = &["t", "h", "i", "s", "i", "s", "u", "n", "s", "a", "f", "e"];

/// The page's colour for every device it asked for, refused without a
/// chooser in front of anybody.
const REFUSED_A_DEVICE: [u8; 3] = [0x00, 0x80, 0x80];

/// The colour of the page a browser shows for an address its policy refuses:
/// white, with a little grey on it.
const REFUSED_BY_POLICY: [u8; 3] = [0xff, 0xff, 0xff];

/// The page's colours, as `fixtures/kiosk.html` paints them.
const IN_ITS_LANGUAGE: [u8; 3] = [0x00, 0x66, 0xcc];
const ON_ITS_KEYBOARD: [u8; 3] = [0x00, 0xaa, 0x44];

/// The packages that are an X server, none of which a kiosk brings (§12c).
const X_SERVERS: &[&str] = &[
    "xserver-xorg-core",
    "xwayland",
    "xserver-common",
    "xvfb",
    "xnest",
    "xserver-xephyr",
    "tigervnc-standalone-server",
];

#[test]
fn a_kiosk_boots_over_the_network_into_the_page_it_shows() {
    // The network_boot target end to end: the configuration becomes one UKI,
    // the host serves it over HTTP, and a machine with no disk at all fetches
    // it from the address its network handed out and starts it -- firmware,
    // HTTP, kernel, systemd -- answers its own claims, and shows its page on
    // its screen, in its language and typed on its keyboard (Q-109).
    let at = workspace("built-kiosk");
    // Three origins: the page's, one it may go to, and one it may not (Q-113).
    let served_from = at.join("served");
    let allowed_from = at.join("allowed");
    let refused_from = at.join("refused");
    for directory in [&served_from, &allowed_from, &refused_from] {
        std::fs::create_dir_all(directory).expect("a directory to serve");
    }
    let allowed = Served::start(&allowed_from);
    let refused = Served::start(&refused_from);
    let secure_from = at.join("secure");
    std::fs::create_dir_all(&secure_from).expect("a directory to serve");
    std::fs::write(secure_from.join("secure.html"), SECURE).expect("the page past the warning");
    let secure = Secure::start(&secure_from, &at);
    std::fs::write(
        served_from.join("kiosk.html"),
        PAGE.replace("ALLOWED", &allowed.url("elsewhere.html")),
    )
    .expect("the page");
    std::fs::write(
        allowed_from.join("elsewhere.html"),
        ELSEWHERE
            .replace("REFUSED", &refused.url("refused.html"))
            .replace("SECURE", &format!("{}/secure.html", secure.origin())),
    )
    .expect("the page it may go to");
    std::fs::write(refused_from.join("refused.html"), PAGE).expect("the page it may not");
    let served = Served::start(&served_from);

    let configuration = kiosk_configuration(
        &at,
        &served.url("kiosk.html"),
        &allowed.url("elsewhere.html"),
        &secure.origin(),
    );

    // Bound to the card it boots on: a machine booted over the network has no
    // installer, and its wiring is known when it is built (Q-052).
    let image = build_for(
        &at,
        configuration.to_str().expect("a path that is text"),
        &format!(
            "hostname: kiosk01\nnetworks:\n  - name: office\n    port: \
             {NETWORK_CARD}\n    tagged: false\n"
        ),
    );
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    std::fs::write(served_from.join("kiosk.efi"), &image).expect("a file to serve");
    nothing_of_it_is_an_x_server(&at);

    let machine = Machine::boot_network(&Firmware::find(), &served.url("kiosk.efi"), &at, MEMORY);
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(180),
    ));

    assert!(
        said.contains("Start HTTP Boot over IPv4") && served.fetched("kiosk.efi") >= 1,
        "the firmware did not fetch the image over the network:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    for what in [
        "Welcome to Display in the entrance hall, booted over the network!",
        "Hostname set to <kiosk01>",
    ] {
        assert!(said.contains(what), "{what:?} is missing:\n{}", tail(&said));
    }
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    every_claim_it_makes_about_itself(&said, &[], 40);

    // The page on the screen, in the machine's language.
    on_the_screen(&machine, IN_ITS_LANGUAGE, "the page, in German", &said);
    assert!(served.fetched("kiosk.html") >= 1, "the page was fetched");
    // And the machine's keyboard: where a US keyboard has `y`, a German one
    // has `z`, and the page turns green only for that.
    machine.press(&["y"]).expect("a key pressed");
    on_the_screen(
        &machine,
        ON_ITS_KEYBOARD,
        "a `z` typed on a German keyboard",
        &said,
    );
    // A page that asks for a device puts nothing in front of whoever walks
    // past: every kind it can ask for, refused there and then.
    machine.press(&["u"]).expect("a key pressed");
    on_the_screen(
        &machine,
        REFUSED_A_DEVICE,
        "every device the page asked for, refused without a chooser",
        &said,
    );
    it_goes_only_where_it_may(&machine, &allowed, &refused, &said);
}

/// The kiosk example, showing `page` rather than its own and allowed to go to
/// the origin of `allowed` and to `secure`, which is one, written into `at`.
fn kiosk_configuration(at: &Path, page: &str, allowed: &str, secure: &str) -> PathBuf {
    let example =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(KIOSK_CONFIGURATION))
            .expect("the example");
    assert!(
        example.contains(KIOSK_PAGE),
        "the example shows {KIOSK_PAGE}"
    );
    let configuration = at.join("kiosk.atomos.yaml");
    in_its_project(at, KIOSK_CONFIGURATION);
    let origin = |url: &str| {
        url.rsplit_once('/')
            .map_or(url, |(origin, _)| origin)
            .to_owned()
    };
    // The example's page is on HTTPS, which makes it a secure context, and
    // only a secure context may ask for a device at all. The test's is on
    // plain HTTP, so a policy beside atomos's counts its origin as secure, as
    // the real one is -- or the question would never reach the policy that
    // refuses it.
    std::fs::write(
        at.join("secure-origin.json"),
        format!(
            "{{\"OverrideSecurityRestrictionsOnInsecureOrigin\": [\"{}\"]}}\n",
            origin(page)
        ),
    )
    .expect("the policy");
    std::fs::write(
        &configuration,
        example.replace(
            &format!("url: {KIOSK_PAGE}\n"),
            &format!("url: {page}\n  allow: [{}, {secure}]\n", origin(allowed)),
        ) + "\nfiles:\n  - from: secure-origin.json\n    to: \
             /etc/chromium/policies/managed/acceptance.json\n    mode: \"0644\"\n",
    )
    .expect("the configuration");
    configuration
}

/// Where a kiosk's page may go (Q-113): an allowed origin, and from there one
/// that is not -- which the browser does not even ask for.
fn it_goes_only_where_it_may(machine: &Machine, allowed: &Served, refused: &Served, said: &str) {
    machine.press(&["a"]).expect("a key pressed");
    on_the_screen(machine, GONE_ELSEWHERE, "the allowed origin's page", said);
    assert!(allowed.fetched("elsewhere.html") >= 1, "it went there");
    nobody_goes_past_a_certificate_warning(machine, said);
    machine.press(&["b"]).expect("a key pressed");
    on_the_screen(
        machine,
        REFUSED_BY_POLICY,
        "the browser's page for an address its policy refuses",
        said,
    );
    assert_eq!(
        refused.fetched("refused.html"),
        0,
        "an origin not allowed is never asked for"
    );
}

/// An origin the kiosk may go to whose certificate nobody vouches for: the
/// browser's warning, and Chromium's own words for going past it typed at it,
/// which take nobody past it -- and back, the browser's way.
fn nobody_goes_past_a_certificate_warning(machine: &Machine, said: &str) {
    machine.press(&["x"]).expect("a key pressed");
    on_the_screen(
        machine,
        A_CERTIFICATE_WARNING,
        "the browser's warning about the certificate",
        said,
    );
    machine.press(PAST_IT_ANYWAY).expect("keys pressed");
    never_on_the_screen(machine, PAST_THE_WARNING, "the page past the warning", said);
    machine
        .press_together(&["alt", "left"])
        .expect("keys pressed");
    on_the_screen(
        machine,
        GONE_ELSEWHERE,
        "the page before the warning, gone back to",
        said,
    );
}

/// Watch the screen for ten seconds, and fail the moment most of it is this
/// colour.
fn never_on_the_screen(machine: &Machine, colour: [u8; 3], what: &str, said: &str) {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < until {
        if let Ok(picture) = machine.screen()
            && picture.share_of(colour, 2) > 0.5
        {
            panic!(
                "{what} is on the screen\n{}",
                tail(&machine.said().replace(said, ""))
            );
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A directory's files served over TLS, with a certificate made for the
/// occasion that nothing the guest trusts has signed: `openssl s_server`, for
/// as long as this is not dropped.
struct Secure {
    server: std::process::Child,
    port: u16,
}

impl Secure {
    /// Serve `directory`, with the key and the certificate kept in `beside`
    /// rather than among what is served.
    fn start(directory: &Path, beside: &Path) -> Self {
        let key = beside.join("secure-key.pem");
        let certificate = beside.join("secure-certificate.pem");
        let made = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"])
            .args([
                "-subj",
                "/CN=10.0.2.2",
                "-addext",
                "subjectAltName=IP:10.0.2.2",
            ])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("openssl runs; the effect stage checks that it is installed");
        assert!(
            made.status.success(),
            "a certificate: {}",
            String::from_utf8_lossy(&made.stderr)
        );
        // A port the loopback has free, given back for the server to take.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a port on the loopback")
            .port();
        let server = Command::new("openssl")
            .args(["s_server", "-quiet", "-WWW", "-accept"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(&certificate)
            .arg("-key")
            .arg(&key)
            .current_dir(directory)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("openssl runs");
        // Listening before the page that goes there is shown.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "openssl s_server never listened on {port}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        Self { server, port }
    }

    /// Its origin, as the guest reaches it.
    fn origin(&self) -> String {
        format!("https://10.0.2.2:{}", self.port)
    }
}

impl Drop for Secure {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

/// Wait until most of the screen is this colour, and fail naming what it
/// showed instead.
fn on_the_screen(machine: &Machine, colour: [u8; 3], what: &str, said: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let picture = machine.screen();
        if let Ok(picture) = &picture
            && picture.share_of(colour, 2) > 0.9
        {
            return;
        }
        if std::time::Instant::now() > deadline {
            let shown = picture.map_or_else(
                |why| why,
                |picture| {
                    let (commonest, share) = picture.commonest();
                    format!(
                        "{}x{}, mostly {commonest:?} ({:.0}%)",
                        picture.width,
                        picture.height,
                        share * 100.0
                    )
                },
            );
            panic!(
                "{what} is not on the screen: it shows {shown}\n{}",
                tail(&machine.said().replace(said, ""))
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// None of what the kiosk installed is an X server, by the build's own record
/// of every package in the image.
fn nothing_of_it_is_an_x_server(at: &Path) {
    let record: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("the record"),
    )
    .expect("the record is JSON");
    let installed: Vec<&str> = record["packages"]
        .as_array()
        .expect("the packages")
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert!(installed.contains(&"weston"), "the kiosk is in it");
    let servers: Vec<&&str> = installed
        .iter()
        .filter(|name| X_SERVERS.contains(name))
        .collect();
    assert!(servers.is_empty(), "an X server came with it: {servers:?}");
}

// --- a machine that runs a network -------------------------------------------

/// A virtual machine that joins the host's network on one card and runs
/// `private` on another.
const ROUTER_CONFIGURATION: &str = "tests/fixtures/wired/router.atomos.yaml";

/// One that joins its two networks and runs none: the other machine of the
/// router's project (round 15).
const CLIENT_CONFIGURATION: &str = "tests/fixtures/wired/client.atomos.yaml";

/// The router's cards and the client's, by the addresses their settings bind:
/// the router's way out, and two wires between the two machines, which each
/// bundles into one bond (Q-116).
const UPLINK_CARD: &str = "52:54:00:00:01:01";
const PRIVATE_CARDS: [&str; 2] = ["52:54:00:00:01:02", "52:54:00:00:01:03"];
const CLIENT_CARDS: [&str; 2] = ["52:54:00:00:02:01", "52:54:00:00:02:02"];

/// The PCI slots the client's two cards are in, which its configuration names
/// them by -- `pci-0000:00:10.0` and `pci-0000:00:11.0` -- binding its own
/// networks with no settings file (Q-119).
const CLIENT_SLOTS: [u8; 2] = [0x10, 0x11];

/// What the router does not make true when its daemon asks, and why: what is
/// not built yet, by the rule of [`NOT_BUILT_YET`] -- and what needs the
/// machine on the other end of its bond, which boots after it.
const ROUTER_NOT_BUILT_YET: &[(&str, &str)] = &[(
    "networks:aggregated/private",
    "the router's daemon asks before the client on the other end of the bond has booted, so \
         no partner has answered yet; the client, booted after it, claims the same of its bond \
         and proves the two agreed",
)];

/// What the router cannot make true at any time: its way out is QEMU's user
/// network, so its resolver asks the real world rather than the one the
/// prober signs.
const IN_THE_REAL_WORLD: &[(&str, &str)] = &[
    (
        "dns:validates",
        "the real world's a.root-servers.net is in a zone nobody signed, so no answer for it \
         is marked checked",
    ),
    (
        "dns:refuses_forgeries",
        "and the real world has no bogus.example to refuse, only a name that is not there",
    ),
];

/// Settings that bundle these cards into a bond called `trunk`, and bind each
/// named network to the card with this address -- or to the bond -- untagged,
/// and each `tagged` one with its VLAN id.
fn settings_binding(
    hostname: &str,
    trunk: &[&str],
    cards: &[(&str, &str)],
    tagged: &[(&str, &str)],
) -> String {
    use std::fmt::Write as _;
    let mut settings = format!("hostname: {hostname}\n");
    if !trunk.is_empty() {
        let _ = write!(
            settings,
            "bonds:\n  - name: trunk\n    mode: lacp\n    ports: [{}]\n",
            trunk.join(", ")
        );
    }
    settings.push_str("networks:\n");
    let bound = cards
        .iter()
        .map(|binding| (binding, false))
        .chain(tagged.iter().map(|binding| (binding, true)));
    for ((network, port), tagged) in bound {
        let _ = write!(
            settings,
            "  - name: {network}\n    port: {port}\n    tagged: {tagged}\n"
        );
    }
    settings.push_str("");
    settings
}

#[test]
fn a_router_serves_its_network_to_a_machine_on_it() {
    // Q-052, Q-091, Q-116 and Q-119 end to end: a machine that runs two
    // networks, bound to its cards by its settings, and a second one on two
    // wires to it, which binds its own networks in its configuration, to the
    // PCI slots of its cards. Each bundles its two cards into a bond and the
    // two bonds agree on LACP over the wires, which carry both networks --
    // one untagged, one in VLAN 20. The router's dnsmasq starts under the
    // drop-in that confines it and answers on each: the client is handed an
    // address on both by it, and its way out on the one it calls public, and
    // the router resolves through itself.
    let router_at = workspace("built-router");
    let client_at = workspace("built-client");
    // Both built at once: each in a workspace and a cache of its own.
    std::thread::scope(|both| {
        both.spawn(|| {
            build_for(
                &router_at,
                ROUTER_CONFIGURATION,
                &settings_binding(
                    "router",
                    &PRIVATE_CARDS,
                    &[("uplink", UPLINK_CARD), ("private", "trunk")],
                    &[("guests", "trunk")],
                ),
            );
        });
        // The client binds its networks itself, to the slots its cards are in.
        built(&client_at, CLIENT_CONFIGURATION, true, None);
    });

    let firmware = Firmware::find();
    // Its two claims about the real world fail every round: not waited for.
    // The bond's agreement, which fails only before the client is up, is.
    let in_the_real_world = named(IN_THE_REAL_WORLD);
    let listening: Vec<String> = (0..2).map(|index| wire(&router_at, index, true)).collect();
    let mut router = Machine::boot_disk_wired(
        &firmware,
        tested(&output(&router_at, "qcow2"), &started_from(&router_at))
            .asked(&router_at)
            .failing(&in_the_real_world),
        &router_at,
        2048,
        &[
            Card {
                mac: UPLINK_CARD,
                netdev: "user,ipv6=off",
                slot: None,
            },
            Card {
                mac: PRIVATE_CARDS[0],
                netdev: &listening[0],
                slot: None,
            },
            Card {
                mac: PRIVATE_CARDS[1],
                netdev: &listening[1],
                slot: None,
            },
        ],
    );
    let router_said = plain(&router.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(180),
    ));
    // The client once the router answers, so that what it is handed is the
    // router's and not a timeout's.
    let connecting: Vec<String> = (0..2).map(|index| wire(&router_at, index, false)).collect();
    let client = Machine::boot_disk_wired(
        &firmware,
        tested(&output(&client_at, "qcow2"), &started_from(&client_at)),
        &client_at,
        2048,
        &[
            Card {
                mac: CLIENT_CARDS[0],
                netdev: &connecting[0],
                slot: Some(CLIENT_SLOTS[0]),
            },
            Card {
                mac: CLIENT_CARDS[1],
                netdev: &connecting[1],
                slot: Some(CLIENT_SLOTS[1]),
            },
        ],
    );
    let client_said = plain(&client.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(180),
    ));

    for said in [&router_said, &client_said] {
        it_handed_over(said);
        let failures: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
            .collect();
        assert!(
            failures.is_empty(),
            "something failed to start: {failures:?}"
        );
    }
    every_claim_it_makes_about_itself(
        &router_said,
        &[ROUTER_NOT_BUILT_YET, IN_THE_REAL_WORLD].concat(),
        30,
    );
    every_claim_it_makes_about_itself(&client_said, &[], 20);
    cables_pulled_and_reset(&mut router);
}

/// The router asked again (docs/boot/testd.md, "Asked on its line") once the client
/// is up, with its cables to the client pulled and put back, and after its
/// reset button (round 14, W3: the environment as code). Once its partner is
/// up, every claim holds, the bond's agreement with it among them; with the
/// cables out, the network over them is down; put back, and after a reset,
/// every claim holds again.
fn cables_pulled_and_reset(router: &mut Machine) {
    let settled = plain(&router.ask_again(Duration::from_mins(3)));
    every_claim_it_makes_about_itself(&settled, IN_THE_REAL_WORLD, 30);

    for card in [1, 2] {
        router
            .cable(card, false)
            .unwrap_or_else(|why| panic!("pulling the cable of card {card}: {why}"));
    }
    let pulled = plain(&router.ask_again(Duration::from_mins(3)));
    assert!(
        reported(&pulled)
            .iter()
            .any(|line| line.starts_with("TESTD failed networks:up/private ")),
        "with its cables out, the network over them was still up:\n{pulled}"
    );

    for card in [1, 2] {
        router
            .cable(card, true)
            .unwrap_or_else(|why| panic!("plugging the cable of card {card} in: {why}"));
    }
    let back = plain(&router.ask_again(Duration::from_mins(3)));
    every_claim_it_makes_about_itself(&back, IN_THE_REAL_WORLD, 30);

    // Reset: the machine starts again, nothing shut down, and its daemon
    // answers on the way up as at its first boot.
    let from = router.said().len();
    router
        .reset()
        .unwrap_or_else(|why| panic!("pressing the reset button: {why}"));
    let started = std::time::Instant::now();
    let again = loop {
        let said = router.said();
        let since = said.get(from..).unwrap_or_default();
        if let Some(at) = since.find("TESTD summary ")
            && since[at..].contains('\n')
        {
            break plain(since);
        }
        assert!(
            started.elapsed() < Duration::from_mins(4),
            "it did not answer again after its reset:\n{}",
            tail(since)
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    every_claim_it_makes_about_itself(&again, IN_THE_REAL_WORLD, 30);
}

// --- the same bytes twice ---------------------------------------------------

#[test]
fn the_same_configuration_built_twice_is_the_same_image() {
    // §13 as a standing check rather than a measurement: the flagship example,
    // built twice as it ships, each time in a cache of its own so that every
    // step runs again, is one file byte for byte -- and two records that say
    // the same thing but when. Here rather than in a test of its own because it
    // needs what the acceptance tests need: the archive, and a merge run's time.
    let first = workspace("reproducible-first");
    let second = workspace("reproducible-second");
    // One root, which both images trust.
    let root = with_a_root(&first);
    std::fs::create_dir_all(second.join("keys")).expect("a keys directory");
    std::fs::copy(&root, second.join("keys/ca-root.crt")).expect("the same root");
    let mut one = built(&first, CONFIGURATION, false, None);
    let other = built(&second, CONFIGURATION, false, None);
    if archive_state(&record_of(&first)) != archive_state(&record_of(&second)) {
        // Debian published between the two builds (Q-079): two archives, not
        // one configuration built twice. The first is built once more, now in
        // the state the second was built in.
        one = built(&first, CONFIGURATION, false, None);
        let (again, other_state) = (record_of(&first), record_of(&second));
        assert_eq!(
            archive_state(&again),
            archive_state(&other_state),
            "Debian's archive was published to twice while the two builds ran: in the state \
             the first was built again in, and in the second's"
        );
    }

    let record = |at: &Path| {
        let mut record = record_of(at);
        // When it was built is the one thing a record may say differently.
        record["built"] = serde_json::Value::Null;
        record
    };
    assert_eq!(record(&first), record(&second));
    let sbom = |at: &Path| {
        let mut sbom: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(at.join("image.cdx.json")).expect("an SBOM"),
        )
        .expect("the SBOM is JSON");
        // And the same moment, said in the bill of materials.
        sbom["metadata"]["timestamp"] = serde_json::Value::Null;
        sbom
    };
    assert_eq!(sbom(&first), sbom(&second));
    // Compared after the records, which say what went into each -- a package
    // the archive moved past between the two builds is named there, where a
    // byte of the UKI says nothing: its first difference is the checksum in
    // its header, whatever changed below it.
    assert!(
        one == other,
        "two builds of one configuration, recorded alike, differ: {} and {} bytes, first at \
         byte {:?}, last at byte {:?}",
        one.len(),
        other.len(),
        one.iter().zip(&other).position(|(a, b)| a != b),
        one.iter().zip(&other).rposition(|(a, b)| a != b)
    );
    the_same_build_again_is_its_cache_s(&second, &other);
}

/// How long a build may take whose every step is in its cache (round 16): the
/// flagship's took 1.4 s here, and one step run again takes longer than this.
const AGAIN_WITHIN: Duration = Duration::from_mins(1);

/// What the build at `at` recorded, read as JSON.
fn record_of(at: &Path) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("a record"),
    )
    .expect("the record is JSON")
}

/// The state of the archive a record says its build installed from.
fn archive_state(record: &serde_json::Value) -> &serde_json::Value {
    &record["archive"]["state"]
}

/// The flagship built once more where it was just built, as a person builds
/// again (round 16): every step from the cache, within [`AGAIN_WITHIN`], into
/// the image it was the first time -- a cache that serves a wrong layer makes
/// another.
///
/// Every step from the first one that installs is kept under the archive's
/// state as well as its key (Q-079), so a publication of Debian's between the
/// two builds runs those steps again, rightly, into an image that may differ.
/// That build is then the one built again; a second publication within the
/// few minutes this takes is not the archive's ordinary pace but a fault.
fn the_same_build_again_is_its_cache_s(at: &Path, built: &[u8]) {
    let mut before = record_of(at);
    let mut built = built.to_vec();
    for _ in 0..2 {
        let started = Instant::now();
        let out = atomos_build(at, CONFIGURATION, None)
            .output()
            .expect("atomos runs");
        let took = started.elapsed();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the build again failed:\n{said}");
        let record = record_of(at);
        let steps = record["steps"].as_array().expect("a list of steps");
        // The file [`built`] read: a virtual machine's qcow2, where the record
        // names it first, and the UKI otherwise.
        let first = record["outputs"]
            .get(0)
            .and_then(|written| written["format"].as_str())
            .filter(|format| *format == "qcow2")
            .unwrap_or("efi");
        let image =
            std::fs::read(output(at, first)).expect("the image is where it was asked to be");
        if archive_state(&record) != archive_state(&before) {
            // The steps before the first one that installs still came from
            // the cache, and it and every one after it ran.
            let ran = steps
                .iter()
                .skip_while(|step| step["from_cache"] == true)
                .collect::<Vec<_>>();
            assert!(
                !ran.is_empty() && ran.iter().all(|step| step["from_cache"] == false),
                "the archive moved, and the steps past its first install did not all run: \
                 {steps:?}"
            );
            assert_eq!(
                report_line(&said, "Steps"),
                format!(
                    "{} run, {} from the cache",
                    ran.len(),
                    steps.len() - ran.len()
                ),
                "the report says what the record does"
            );
            before = record;
            built = image;
            continue;
        }
        assert_eq!(
            report_line(&said, "Steps"),
            format!("0 run, {} from the cache", steps.len()),
            "every step of the plan, each one from the cache"
        );
        assert!(
            steps.iter().all(|step| step["from_cache"] == true),
            "the record says the same: {steps:?}"
        );
        assert!(
            took < AGAIN_WITHIN,
            "a build from its cache took {took:?}, over {AGAIN_WITHIN:?}:\n{said}"
        );
        assert!(
            image == built,
            "the build from the cache made another image"
        );
        return;
    }
    panic!("Debian's archive moved twice while the flagship was built again");
}

/// A machine on a wire that joins a WLAN too, with a radio and a sound
/// card: the drivers module's scenario.
const RADIO_CONFIGURATION: &str = "tests/fixtures/radio.atomos.yaml";

#[test]
fn a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for() {
    // The radio fixture as `atomos test` tests it: its WLAN's access point
    // stood for on the kernel's simulated radios, bridged to a wire the
    // prober stands on the network at, letting in with the passphrase the
    // vault holds -- which the keyring hands NetworkManager -- and the
    // radio's supplicant confined. Booted twice, the second time to break
    // what it claims, and disturbed: a cable pulled on the WLAN's wire is the
    // access point's uplink gone, and the access point is taken off the air.
    let at = workspace("radio");
    let configuration = as_a_project(
        &at,
        &std::fs::read_to_string(RADIO_CONFIGURATION).expect("the fixture"),
    );
    let named = configuration.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), named],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            named,
            "shop-wifi".as_ref(),
        ],
        &[PASSPHRASE, "the shop floor's passphrase"],
    );
    // The world's resolvers gone are the containers' router's to disturb:
    // the same to every machine. Its cables, its DHCP, a reset and a reboot
    // are the WLAN's own here.
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disk",
            "--leave-out",
            "dns",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    // Its access point off the air a minute -- the drivers module's fault --
    // and the machine joined again.
    assert!(said.contains("its access points off the air"), "{said}");
    assert!(
        said.contains("from inside, by its daemon, and from its 2 networks"),
        "{said}"
    );
    assert!(said.contains("Not asked  0"), "{said}");
    // On its radio, as it ships; joined with the vault's passphrase; its
    // supplicant confined; told its country; and asked from the WLAN as
    // from any network.
    for claim in [
        "networks:on_port/shop",
        "networks:up/shop",
        "networks:secret_from_vault/shop",
        "hardening:confined/wpa_supplicant.service",
        "drivers:wifi/country",
        "ssh:closed/shop",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}

/// A virtual machine that opens its vault from its hypervisor.
const VAULTED_CONFIGURATION: &str = "tests/fixtures/vaulted/vaulted.atomos.yaml";

/// Its one card, in the slot its configuration names: on QEMU's own network
/// where nothing is to answer it, as for a machine that halts before its
/// network comes up.
const VAULTED_CARD: Card<'static> = Card {
    mac: "52:54:00:00:03:01",
    netdev: "user,ipv6=off",
    slot: Some(0x10),
};

/// The vaulted machine's office, which nothing but the machine is on: what
/// its `WireGuard` access beside the wire is asked about is the machine's.
const VAULTED_OFFICE: Card<'static> = Card {
    mac: "52:54:00:00:03:02",
    netdev: "user,ipv6=off",
    slot: Some(0x11),
};

/// The provider its PPPoE session dials: the account the fixture names, and
/// the password the test puts in its vault -- the only ones it lets in, by
/// `proof` first.
fn its_provider(at: &Path, proof: Proof) -> Concentrator {
    Concentrator::start(
        at,
        Terms {
            account: "atomos".to_owned(),
            password: secrecy::SecretBox::new(Box::from(&b"the ISP's password"[..])),
            proof,
            beyond: false,
        },
    )
    .unwrap_or_else(|why| panic!("the provider: {why}"))
}

/// The vault's passphrase in this test.
const PASSPHRASE: &str = "a passphrase for an acceptance test";

/// `atomos <arguments>`, with these lines on standard input.
fn atomos_typed(arguments: &[&std::ffi::OsStr], typed: &[&str]) -> String {
    use std::io::Write as _;
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(arguments)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("atomos runs");
    let mut input = child.stdin.take().expect("a pipe");
    for line in typed {
        writeln!(input, "{line}").expect("it is still listening");
    }
    drop(input);
    let out = child.wait_with_output().expect("it finishes");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "atomos {arguments:?} failed:\n{said}");
    said
}

/// What the vaulted machine cannot make true in its harness: past the PPPoE
/// provider there is no world, so its resolver -- which it runs because it
/// serves its `WireGuard` network -- has no upstream to reach.
const BEHIND_THE_PROVIDER: &[(&str, &str)] = &[
    (
        "dns:reaches/",
        "the harness's provider answers PPP and nothing past it: there is no resolver to reach",
    ),
    (
        "dns:answers_for_the_world",
        "and so nothing to forward a query to",
    ),
    (
        "dns:refuses_rebinding",
        "and nothing to answer with a private address either",
    ),
    ("dns:validates", "nor any signed answer to check"),
    ("dns:refuses_forgeries", "nor a forged one to refuse"),
    ("time:synchronised", "nor a time server to follow"),
];

/// The ids, or beginnings of ids, a list of what is not built names: what a
/// machine's daemon is told fails where it boots ([`Disk::failing`]), so
/// that it does not wait for those to settle -- and the test still checks
/// that each failed.
fn named<'a>(not_built: &'a [(&'a str, &'a str)]) -> Vec<&'a str> {
    not_built.iter().map(|(claim, _)| *claim).collect()
}

/// The vaulted fixture's project in `at`, its machine's file changed as
/// `changed` says, with the project's vault made as an operator makes it:
/// the ISP's password set, the server key of each `WireGuard` access the
/// project declares, the key its domain is kept with, and the internal CA's
/// root. Answers the machine's file.
fn vaulted(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, VAULTED_CONFIGURATION);
    let configuration = at.join("vaulted.atomos.yaml");
    std::fs::write(
        &configuration,
        changed(std::fs::read_to_string(VAULTED_CONFIGURATION).expect("the fixture")),
    )
    .expect("a writable configuration");
    let project = at.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), project],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), project, "isp".as_ref()],
        &[PASSPHRASE, "the ISP's password"],
    );
    // A server key for each network the project reaches by WireGuard.
    let declared = atomos_config::project::read(
        "atomos.project.yaml",
        &std::fs::read_to_string(at.join(atomos_config::project::FILE)).expect("the project"),
    )
    .expect("the project reads");
    for network in declared
        .networks
        .iter()
        .filter(|network| network.wireguard.is_some())
    {
        atomos_typed(
            &[
                "vault".as_ref(),
                "wireguard".as_ref(),
                project,
                network.name.value.as_ref(),
            ],
            &[PASSPHRASE],
        );
    }
    // As `tsig-keygen` prints a key's secret: 32 bytes, base64.
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), project, "tsig".as_ref()],
        &[PASSPHRASE, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="],
    );
    // The internal CA's root, which the site is served from.
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), project], &[PASSPHRASE]);
    configuration
}

/// A build of the vaulted machine's project in `at`: the project's vault's
/// passphrase typed, from which the build makes the machine's own vault --
/// and the machine's own passphrase, which its hypervisor is handed.
fn vaulted_built(at: &Path, configuration: &Path) -> (Vec<u8>, String) {
    let disk = built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = revealed(at, "passphrase_vaulted");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    (disk, own)
}

/// What the vaulted machine answers of what its vault opens, each by its
/// claim.
const VAULTED_CLAIMS: &[&str] = &[
    "vault:held_open/hypervisor",
    "vault:opened_by/hypervisor",
    "vault:not_opened_halts/hypervisor",
    // NetworkManager took the keyring, asked it for the PPPoE password once
    // the provider answered, and was given it (decision 0032) -- and the
    // session is up, which the provider lets happen with that password
    // alone.
    "vault:known_to_networkmanager",
    "networks:secret_from_vault/external",
    "networks:pppoe_session/external",
    // And the WireGuard access's key, which only the keyring can have
    // given NetworkManager: the tunnel is up with its address, answers
    // on its port, holds a key and lets its peer in (Q-132).
    "networks:up/vpn",
    "wireguard:keyed/vpn",
    "wireguard:listens/vpn",
    "wireguard:peer/vpn/sensor-hall",
    "wireguard:routed/vpn/sensor-hall",
    "wireguard:loose/vpn",
    // And beside the office's wire: the tunnel up with the machine's
    // address there alone, the laptop routed through it, and the wire
    // answering for the laptop's address.
    "networks:up/office",
    "wireguard:up/office",
    "wireguard:keyed/office",
    "wireguard:listens/office",
    "wireguard:peer/office/branch-office",
    "wireguard:routed/office/branch-office",
    "wireguard:loose/office",
    "wireguard:proxied/office",
    // And the program that keeps the domain: given its key by the keyring,
    // confined, reading its settings as the build wrote them, and
    // learning the address the PPPoE session brought -- which it then
    // fails to keep here, past a provider that answers nothing else: the
    // record is the prober's to ask, standing for the provider, below.
    "dyndns:given",
    "dyndns:reads/protocol",
    "dyndns:reads/server",
    "dyndns:reads/key_name",
    "dyndns:reads/interface",
    "dyndns:learns/external",
    "hardening:confined/atomos-dyndns.service",
    "hardening:running/atomos-dyndns.service",
    // And the site: Caddy given the internal CA by the keyring, confined,
    // serving the wiki over a chain to the vault's root, TLS 1.3 alone, with
    // its headers and its redirect, and nothing it was not asked to offer --
    // the root lasting longer than sixty days.
    "sites:serves/wiki",
    "sites:headers/wiki",
    "sites:tls13_only/wiki",
    "sites:redirects/wiki",
    "sites:admin_closed",
    "sites:no_http3",
    "sites:root_lasts",
    "hardening:confined/caddy.service",
    "hardening:running/caddy.service",
];

/// The machine that backs its pool up (V6).
const BACKED_UP_CONFIGURATION: &str = "tests/fixtures/backup/keeper.atomos.yaml";

/// Its card, on QEMU's own network, through which it reaches the host.
const BACKED_UP_CARD: Card<'static> = Card {
    mac: "52:54:00:00:06:01",
    netdev: "user,ipv6=off",
    slot: Some(0x10),
};

/// An SFTP server on the host, run by the test as the account it runs as,
/// on a port of the loopback nobody else holds: the backup's target. Stopped
/// when it is dropped.
struct SftpTarget {
    sshd: std::process::Child,
    port: u16,
    /// Its host key, as a `.pub` file has it.
    host_key: String,
    /// The private key it lets the machine in by.
    client: PathBuf,
    /// The directory the repositories are in.
    directory: PathBuf,
}

impl SftpTarget {
    fn serving(at: &Path) -> Self {
        let keys = |name: &str| {
            let key = at.join(name);
            let made = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
                .arg(&key)
                .status()
                .expect("ssh-keygen runs");
            assert!(made.success(), "ssh-keygen made no {name}");
            key
        };
        let (host, client) = (keys("target-host"), keys("target-client"));
        let directory = at.join("repositories");
        std::fs::create_dir_all(&directory).expect("a directory for the repositories");
        let authorized = at.join("authorized_keys");
        std::fs::copy(client.with_extension("pub"), &authorized).expect("the client's key");
        // A port nobody holds, as the kernel gives one: held for a moment,
        // then given up for sshd to take.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        let config = at.join("sshd_config");
        std::fs::write(
            &config,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile {}\n\
                 StrictModes no\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
                host.display(),
                authorized.display(),
                at.join("sshd.pid").display()
            ),
        )
        .expect("sshd's configuration");
        let sshd = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stderr(std::fs::File::create(at.join("sshd.log")).expect("a log"))
            .spawn()
            .expect("sshd starts");
        let host_key = std::fs::read_to_string(host.with_extension("pub"))
            .expect("the host key")
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            sshd,
            port,
            host_key,
            client,
            directory,
        }
    }
}

impl Drop for SftpTarget {
    fn drop(&mut self) {
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
    }
}

/// The keeper's vault, made from the project's: the key the target lets it
/// in by, read from its file whole, and the repository's key, typed.
fn the_keeper_s_vault(at: &Path, target: &SftpTarget) {
    let folder = at.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), folder],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            "--file".as_ref(),
            target.client.as_os_str(),
            folder,
            "backup-ssh".as_ref(),
        ],
        &[PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            folder,
            "backup-repository".as_ref(),
        ],
        &[PASSPHRASE, "the repository's own key"],
    );
}

/// What the keeper's backup said, and what its target holds: the newest
/// backup restored beside the pool and verified, the repository's count said,
/// and on the host the machine's repository restic's, a snapshot in it.
fn the_backup_is_on_its_target_and_restores(said: &str, target: &SftpTarget) {
    assert!(
        said.contains("the subvolume srv of data restores from the newest backup"),
        "the restore did not say it verified the subvolume:\n{}",
        tail(said)
    );
    assert!(
        said.contains("the repository holds") && said.contains("the pool data is backed up"),
        "the backup did not say what the repository holds:\n{}",
        tail(said)
    );
    // And the repository is on the target, restic's: its config, and at
    // least one snapshot of the machine.
    let repository = target.directory.join("keeper");
    assert!(
        repository.join("config").is_file(),
        "no repository at {}",
        repository.display()
    );
    assert!(
        std::fs::read_dir(repository.join("snapshots")).is_ok_and(|entries| entries.count() > 0),
        "no snapshot in {}",
        repository.display()
    );
}

#[test]
fn a_virtual_machine_backs_its_pool_up_to_an_sftp_target() {
    // V6, step 2, on a booted machine: its pool's subvolumes snapshotted
    // read-only, restic run over them into the machine's repository on the
    // project's SFTP target -- checked by its host key, reached by a key
    // from the vault, the repository's key from it too -- and the snapshots
    // gone after, nothing stopped.
    let at = workspace("built-backup");
    let target = SftpTarget::serving(&at);
    in_its_project(&at, BACKED_UP_CONFIGURATION);
    let project = at.join(atomos_config::project::FILE);
    let account = std::env::var("USER").expect("the account the test runs as");
    std::fs::write(
        &project,
        std::fs::read_to_string(&project)
            .expect("the project")
            .replace("sftp://atomos@", &format!("sftp://{account}@"))
            .replace(":2222/", &format!(":{}/", target.port))
            // Where this checkout's test keeps them: its directory is named
            // for the checkout too.
            .replace(
                "/var/tmp/atomos-qemu-built-backup/repositories",
                &target.directory.display().to_string(),
            )
            .replace(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIReplacedByTheTestBeforeItBuilds",
                &target.host_key,
            ),
    )
    .expect("the project, its target written in");
    let configuration = at.join("keeper.atomos.yaml");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(BACKED_UP_CONFIGURATION),
        &configuration,
    )
    .expect("the machine's file");
    the_keeper_s_vault(&at, &target);
    let disk = built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = revealed(&at, "passphrase_keeper");
    let file = at.join("keeper.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let machine = Machine::boot_disk_credited(
        &Firmware::find(),
        tested(&file, &started_from(&at)),
        &at,
        2048,
        &[BACKED_UP_CARD],
        &[("atomos.vault", own.as_str())],
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(300),
    ));
    it_handed_over(&said);
    // Its timer waits for its date: the backup ran when its claim asked for
    // it, and not before the daemon that asks was started -- which answers
    // every claim first and says the answers after, so it is the daemon's
    // start that the backup's is held to, not the lines it prints.
    let started = said
        .lines()
        .position(|line| line.contains("Starting atomos-backup-data.service"));
    let asking = said
        .lines()
        .position(|line| line.contains("Starting atomos-testd.service"));
    assert!(
        started
            .zip(asking)
            .is_some_and(|(started, asking)| started > asking),
        "the backup started before anything asked for it, at boot:\n{}",
        tail(&said)
    );
    for claim in [
        "backup:ran/data",
        "backup:restorable/data",
        "backup:scheduled/data",
        "backup:target",
        "backup:host_key",
        "backup:key/data",
        "backup:repository/data",
        // PostgreSQL's databases, written out before the snapshot and
        // whole in their subvolume (round 15).
        "backup:pools_private",
        "backup:checkpointed",
        "backup:postgres_whole",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    the_backup_is_on_its_target_and_restores(&said, &target);
    nothing_failed_to_start(&said, &[]);
}

#[test]
fn a_virtual_machine_opens_its_vault_from_its_hypervisor() {
    // Q-115, Q-120, Q-123 on a booted machine: the image carries the vault,
    // the hypervisor hands the machine its passphrase as the credential
    // `atomos.vault`, and the keyring opens the vault and holds it before
    // NetworkManager starts. With a credential that does not open it, the
    // machine stops and says why -- never a way around it.
    let at = workspace("built-vaulted");
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's.
    let configuration = vaulted(&at, |fixture| fixture + OPERATORS_TESTS_OF_THE_WIKI);
    let (disk, own) = vaulted_built(&at, &configuration);
    assert_eq!(&disk[..4], b"QFI\xfb", "what came out is a qcow2 disk");
    the_sensor_is_handed_its_file(&at);
    let file = at.join("vaulted.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::boot_disk_credited(
        &Firmware::find(),
        tested(&file, &started_from(&at)).failing(&behind_the_provider),
        &at,
        2048,
        &[
            Card {
                netdev: provider.netdev(),
                ..VAULTED_CARD
            },
            VAULTED_OFFICE,
        ],
        &[("atomos.vault", own.as_str())],
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(240),
    ));
    it_handed_over(&said);
    for claim in VAULTED_CLAIMS {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    every_claim_it_makes_about_itself(&said, BEHIND_THE_PROVIDER, 20);
    assert!(
        !said.contains("the ISP's password"),
        "the secret itself reached the console"
    );
    let seen = provider.seen();
    assert!(
        seen.iter().any(|step| step == "PAP accepted"),
        "the provider let nobody in: {seen:?}"
    );
    machine
        .power_off(Duration::from_secs(120))
        .unwrap_or_else(|why| panic!("{why}"));

    // The same disk, and a credential that is not the passphrase.
    let wrong = at.join("wrong");
    std::fs::create_dir_all(&wrong).expect("a directory for the second machine");
    let machine = Machine::boot_disk_credited(
        &Firmware::find(),
        tested(&file, &started_from(&at)),
        &wrong,
        2048,
        &[VAULTED_CARD],
        &[("atomos.vault", "not the passphrase")],
    );
    let said = plain(&machine.until(
        &[
            "atomos-keyring: the vault does not open",
            "reboot: System halted",
        ],
        Duration::from_secs(240),
    ));
    assert!(
        !said.contains("TESTD summary"),
        "a machine whose vault did not open went on to answer its claims:\n{}",
        tail(&said)
    );
    // The reason, as a person at the console reads it: the line's priority
    // is the journal's to keep, not the screen's to show.
    assert!(
        said.lines()
            .any(|line| line.contains("atomos-keyring: the vault does not open"))
            && !said.contains("<2>atomos-keyring"),
        "{}",
        tail(&said)
    );
    // Halted, it holds its memory until it is gone: gone before the test
    // boots two more.
    drop(machine);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
}

/// The operator's own tests of the vaulted machine's site (Q-186): its
/// certificate, trusted as a device given the instance's root trusts it;
/// its page, over TLS, which answers that nothing is published; its port,
/// which speaks TLS; and what an auditor finds of it, nothing.
const OPERATORS_TESTS_OF_THE_WIKI: &str = "\ntests:\n  - name: the-wiki-is-trusted\n    tls: \
                                           wiki.office.example.com\n    from: office\n  - \
                                           name: the-wiki-answers\n    http: \
                                           https://wiki.office.example.com/\n    status: \
                                           404\n    from: office\n  - name: \
                                           the-wiki-is-encrypted\n    encrypted: tcp/443\n    \
                                           from: office\n  - name: the-wiki-holds-up\n    \
                                           audit: wiki.office.example.com\n    from: office\n";

/// The vaulted configuration built above as `atomos test` tests it -- its
/// build the cache's -- booted twice, the second time to break what it
/// claims (Q-239): the tunnel beside the office's wire,
/// the program that keeps its domain and the record it keeps, the session
/// and the keyring, each mended again -- and the sensor on the network of its
/// own `WireGuard` makes, which the prober joins as, with the file the build
/// made it (Q-159), and the provider of its domain, which the prober stands
/// for (Q-135).
fn the_vaulted_machine_as_atomos_test_tests_it(at: &Path, configuration: &Path) {
    // Its cables and the world's resolvers are the containers' router's to
    // disturb: a session's keepalive outlasts ten seconds of cable, and a
    // resolver gone is the same to both. What only this machine is -- its
    // provider hanging up, after which it dials again at another address
    // its domain and its devices follow -- is disturbed here. A reset and a
    // reboot, each a round more of the prober's audits, are the release tier's
    // here, the vault copy's and the radio's in a merge (Q-189).
    let (said, passed) = atomos_test_told(
        configuration,
        at,
        &[
            "--yes",
            "--leave-out",
            "disk",
            "--unbroken",
            FIREWALL_ANSWERS,
            "--leave-out",
            "cables",
            "--leave-out",
            "dns",
            "--leave-out",
            "reset",
            "--leave-out",
            "reboot",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    // The site of the internal CA's, asked by the instance's root from the
    // keys directory beside the configuration (Q-198): trusted as a device
    // that was given it trusts it, and audited with its chain, by the claim
    // and by the operator's own audit of it (Q-249). The notes, whose clients
    // show a certificate the notes issue (Q-180): asked on the machine with
    // one its claims make from the notes' intermediate, and refused from the
    // office without one. The sensor, joined from the internet with its own
    // file. And the domain, kept at
    // the provider the prober stands for with the key the vault holds: the
    // address the PPPoE session brought (Q-135). And the lab, whose camera's
    // key is its own, asked from as the test's own device there (Q-251).
    for claim in [
        "sites:trusted/wiki/from/office",
        "sites:audited/wiki/from/office",
        "sites:serves/notes",
        "sites:issues/notes",
        "sites:trusted/notes/from/office",
        "sites:clients_refused/notes/from/office",
        "wireguard:joined/vpn/sensor-hall",
        "dyndns:kept",
        "firewall:closed/lab->external",
        "tests:the-wiki-is-trusted",
        "tests:the-wiki-answers",
        "tests:the-wiki-is-encrypted",
        "tests:the-wiki-holds-up",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}

/// The file the build made for the sensor, whose pair is the build's (Q-158):
/// kept for the operator alone, naming the device's key, the machine's --
/// the one `atomos vault wireguard` wrote -- and the domain it is reached at.
/// That the machine lets that key in is `wireguard:peer/vpn/sensor-hall`'s.
fn the_sensor_is_handed_its_file(at: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let handed = at.join("keys/wireguard/sensor-hall/vpn.conf");
    let file = std::fs::read_to_string(&handed).expect("the sensor's file");
    let mode = std::fs::metadata(&handed)
        .expect("there")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the operator's alone");
    // Beside the project, where `atomos vault wireguard` writes it.
    let server = std::fs::read_to_string(at.join("atomos.project.keys/wireguard-vpn.pub"))
        .expect("the server's public half");
    for line in [
        format!("PublicKey = {}\n", server.trim()),
        "Endpoint = office.example.com:51820\n".to_owned(),
        "Address = 10.99.0.2/32\n".to_owned(),
        "AllowedIPs = 10.99.0.0/24\n".to_owned(),
    ] {
        assert!(file.contains(&line), "{line:?} in:\n{file}");
    }
    let private = std::fs::read_to_string(at.join("keys/wireguard-vpn-sensor-hall"))
        .expect("the device's key");
    assert!(file.contains(&format!("PrivateKey = {}\n", private.trim())));
}

/// A virtual machine that keeps its SSH host key in its vault.
const KEPT_CONFIGURATION: &str = "tests/fixtures/kept/kept.atomos.yaml";

/// The kept machine's project, copied into `at` with the machine's file as
/// `changed` makes it of the fixture's; and its vault made under
/// [`PASSPHRASE`]. Answers the machine's file.
fn kept_in_its_project(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, KEPT_CONFIGURATION);
    let configuration = at.join("kept.atomos.yaml");
    std::fs::write(
        &configuration,
        changed(std::fs::read_to_string(KEPT_CONFIGURATION).expect("the fixture")),
    )
    .expect("a writable configuration");
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), at.as_os_str()],
        &[PASSPHRASE, PASSPHRASE],
    );
    configuration
}

/// What the project's vault in `project` holds as `entry`, revealed: a
/// machine's own passphrase, which its hypervisor is handed.
fn revealed(project: &Path, entry: &str) -> String {
    use std::io::Write as _;
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(["--yes", "vault", "show"])
        .arg(project)
        .args([entry, "--reveal"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("atomos runs");
    let mut input = child.stdin.take().expect("a pipe");
    writeln!(input, "{PASSPHRASE}").expect("it is still listening");
    drop(input);
    let out = child.wait_with_output().expect("it finishes");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("text")
}

/// The claims a machine that keeps its host key answers, on every boot.
const KEPT_CLAIMS: &[&str] = &[
    "vault:opened_by/hypervisor",
    "vault:runtime_kept",
    "vault:runtime_on_pool",
    "vault:runtime_subvolume",
    "ssh:host_key_ed25519",
    "ssh:host_key_kept",
];

/// A port on the loopback nothing listens on now: where the hypervisor
/// forwards to the machine's sshd.
fn a_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a port")
        .port()
}

/// The host keys of `kinds` the sshd behind `port` answers with, as a client
/// that has never seen it is told: what `ssh-keyscan` prints, the kind and
/// the key, once it answers at all.
fn host_keys_at(port: u16, kinds: &str, patience: Duration) -> Vec<String> {
    let until = std::time::Instant::now() + patience;
    loop {
        let scanned = Command::new("ssh-keyscan")
            .args(["-T", "5", "-t", kinds, "-p", &port.to_string(), "127.0.0.1"])
            .output()
            .expect("ssh-keyscan runs; the effect stage checks that it is installed");
        let said = String::from_utf8_lossy(&scanned.stdout);
        let keys: Vec<String> = said
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once(' ').map(|(_, key)| key.to_owned()))
            .collect();
        // The server's banner, as a comment: it answered, with or without a
        // key of those kinds.
        let answered = said
            .lines()
            .any(|line| line.starts_with('#') && line.contains(" SSH-2.0-"));
        if answered || !keys.is_empty() || std::time::Instant::now() > until {
            return keys;
        }
        // Thirty new connections a minute is what the firewall lets a client
        // make; a scan every three seconds stays well under it.
        std::thread::sleep(Duration::from_secs(3));
    }
}

#[test]
fn a_machine_keeps_the_host_key_its_first_boot_made() {
    // Q-128 on a booted machine, twice: the first boot makes the host key --
    // Ed25519 alone -- hands it to the keyring, which keeps it in the vault's
    // runtime half on the pool, and sshd is given it as a credential. The
    // second boot makes none, and a client is shown the same key. And Q-130:
    // the first boot makes the machine's ID on the ESP it booted from, the
    // second reads the same one there.
    //
    // A machine of a project (round 15): its build makes the vault it
    // carries from the project's, under a passphrase of its own -- which its
    // hypervisor is handed, and which the project's vault keeps.
    let at = workspace("built-kept");
    let configuration = kept_in_its_project(&at, |fixture| fixture);
    let disk = built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = revealed(&at, "passphrase_kept");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    let file = at.join("kept.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let boot = |name: &str| {
        let workspace = at.join(name);
        std::fs::create_dir_all(&workspace).expect("a directory for the machine");
        let port = a_free_port();
        let netdev = format!("user,ipv6=off,hostfwd=tcp:127.0.0.1:{port}-:22");
        let mut machine = Machine::boot_disk_credited(
            &Firmware::find(),
            tested(&file, &started_from(&at)),
            &workspace,
            2048,
            &[Card {
                mac: "52:54:00:00:04:01",
                netdev: &netdev,
                slot: Some(0x10),
            }],
            &[("atomos.vault", own.as_str())],
        );
        let said = plain(&machine.until(
            &["TESTD summary", "Reached target multi-user.target"],
            Duration::from_secs(240),
        ));
        it_handed_over(&said);
        for claim in KEPT_CLAIMS {
            assert!(
                reported(&said)
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered on the {name} boot:\n{}",
                tail(&said)
            );
        }
        every_claim_it_makes_about_itself(&said, &[], 20);
        let keys = host_keys_at(port, "ed25519", Duration::from_secs(120));
        // And no key of another kind: the machine has the one.
        let others = host_keys_at(port, "rsa,ecdsa", Duration::from_secs(30));
        machine
            .power_off(Duration::from_secs(120))
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(keys.len(), 1, "one Ed25519 host key: {keys:?}");
        assert!(keys[0].starts_with("ssh-ed25519 "), "{keys:?}");
        assert!(others.is_empty(), "keys of other kinds: {others:?}");
        (said, keys[0].clone())
    };

    let (first, key) = boot("first");
    assert!(
        first.contains("Finished sshd-keygen.service"),
        "the first boot made no key:\n{}",
        tail(&first)
    );
    assert!(
        first.contains("ssh_host_ed25519_key was kept for sshd-keygen.service"),
        "the first boot's key was not handed to the keyring:\n{}",
        tail(&first)
    );

    let (again, kept) = boot("again");
    assert_eq!(kept, key, "the second boot answered with another host key");
    let (id, made) = machine_id(&first);
    assert!(
        made,
        "the first boot found an ID it had not made:\n{}",
        tail(&first)
    );
    assert_eq!(
        machine_id(&again),
        (id, false),
        "the second boot did not read the first boot's ID off the ESP"
    );
    assert!(
        !again.contains("Finished sshd-keygen.service"),
        "the second boot made a key again:\n{}",
        tail(&again)
    );
}

/// The machine ID `atomos-init` says it put in place, and whether it made it
/// now rather than reading it off the ESP.
fn machine_id(said: &str) -> (String, bool) {
    let line = said
        .lines()
        .find_map(|line| {
            line.split_once("atomos-init: the machine ID is ")
                .map(|(_, rest)| rest)
        })
        .unwrap_or_else(|| {
            panic!(
                "atomos-init said nothing of the machine ID:\n{}",
                tail(said)
            )
        });
    let (id, how) = line.split_once(", ").expect("the ID, and where it is kept");
    (id.to_owned(), how.starts_with("made now"))
}

/// Waits until `text` has been said `times` times, or `patience` is over,
/// and answers what was said by then.
fn said_times(machine: &Machine, text: &str, times: usize, patience: Duration) -> String {
    let until = std::time::Instant::now() + patience;
    loop {
        let said = plain(&machine.said());
        if said.matches(text).count() >= times || std::time::Instant::now() > until {
            return said;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: nobody hands the machine its passphrase, so it asks
    // on its console -- here the serial line -- through systemd's password
    // agents, and asks again when what was typed does not open the vault.
    let at = workspace("built-asking");
    let configuration = vaulted(&at, |fixture| {
        fixture
            .replace("unlock: hypervisor", "unlock: passphrase")
            // PAP, chosen, where the other machine negotiates: the provider
            // takes either, and each profile says what it was told.
            .replace(
                "      password: vault:isp\n",
                "      password: vault:isp\n      authentication: pap\n",
            )
    });
    let (disk, own) = vaulted_built(&at, &configuration);
    let file = at.join("asking.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let machine = Machine::boot_disk_credited(
        &Firmware::find(),
        tested(&file, &started_from(&at)).failing(&behind_the_provider),
        &at,
        2048,
        &[
            Card {
                netdev: provider.netdev(),
                ..VAULTED_CARD
            },
            VAULTED_OFFICE,
        ],
        &[],
    );
    let question = "the passphrase of this machine's vault";
    // Typed once the console's password agent reads: it lets go of what was
    // typed before it began, as a person would see by waiting for it.
    let asking = "Starting password query on /dev/ttyS0";
    let said = said_times(&machine, asking, 1, Duration::from_secs(180));
    assert!(said.contains(question), "it did not ask:\n{}", tail(&said));
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line("not the passphrase");
    let said = said_times(&machine, asking, 2, Duration::from_secs(60));
    assert!(
        said.contains("that passphrase does not open the vault; asked again")
            && said.matches(question).count() >= 2,
        "a wrong passphrase was not asked again:\n{}",
        tail(&said)
    );
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(&own);
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Duration::from_secs(240),
    ));
    for claim in [
        "vault:held_open/passphrase",
        "vault:opened_by/passphrase",
        "vault:not_opened_halts/passphrase",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, BEHIND_THE_PROVIDER, 20);
}

// --- what a login may hold ------------------------------------------------

/// A virtual machine somebody logs in to: one network, SSH on it, and in
/// place of `{key}` a key the test makes for the occasion.
const BOUNDED_CONFIGURATION: &str = "\
name: bounded
target: vm
outputs: [qcow2]

networks:
  - name: lan
    role: consumer
    address: dhcp
    port: pci-0000:00:10.0
    tagged: false

users:
  - name: ada

ssh:
  reachable_from: [lan]
  users:
    - name: ada
      keys:
        - {key}
    - name: root
      keys: [generate]

acknowledge:
  - warning: root-over-ssh
    because: the test logs in as root with the key its build made
";

/// What `script` says, run by `ada` in a login of her own through `port`
/// with `key`, and whether the login ended as the script did.
fn logged_in(port: u16, key: &Path, script: &str) -> (bool, String) {
    logged_in_as("ada", port, key, script)
}

/// [`logged_in`], as `user`.
fn logged_in_as(user: &str, port: u16, key: &Path, script: &str) -> (bool, String) {
    let at = format!("{user}@127.0.0.1");
    let out = Command::new("ssh")
        .args(["-q", "-n", "-i"])
        .arg(key)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-p",
            &port.to_string(),
            &at,
            script,
        ])
        .output()
        .expect("ssh runs; the effect stage checks that it is installed");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The machine of [`BOUNDED_CONFIGURATION`], built with a key of its own and
/// booted with a gibibyte, once every claim it makes held and `ada` can log
/// in -- and root, by the key its build made it: the machine, the port its
/// SSH is reached at, and `ada`'s key.
fn a_machine_to_log_in_to(at: &Path) -> (Machine, u16, PathBuf) {
    let key = at.join("key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "bounded@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = as_a_project(at, &BOUNDED_CONFIGURATION.replace("{key}", public.trim()));
    let disk = build_from(at, &configuration.display().to_string());
    let file = at.join("bounded.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let port = a_free_port();
    // Not restricted: a restricted user network hands out no name server,
    // and the machine claims it was told one.
    let netdev = format!("user,ipv6=off,hostfwd=tcp:127.0.0.1:{port}-:22");
    let machine = Machine::boot_disk_wired(
        &Firmware::find(),
        tested(&file, &started_from(at)).asked(at),
        at,
        1024,
        &[Card {
            mac: "52:54:00:00:04:02",
            netdev: &netdev,
            slot: Some(0x10),
        }],
    );
    let said = plain(&machine.until(&["TESTD summary"], Duration::from_secs(240)));
    it_handed_over(&said);
    for claim in [
        "memory:logins/session",
        "memory:logins/tmp",
        "memory:logins/var_tmp",
        "memory:logins/dev_shm",
        "memory:logins/each",
        "memory:logins/bounded",
        "memory:logins/no_swap",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, &[], 20);

    let until = std::time::Instant::now() + Duration::from_secs(120);
    while !logged_in(port, &key, "true").0 {
        assert!(
            std::time::Instant::now() < until,
            "nobody could log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    // And root, by the key its build made it (Q-178), kept in the keys
    // directory the build was given.
    let (root, said) = logged_in_as("root", port, &at.join("keys/ssh-root"), "id -u");
    assert!(root && said.trim() == "0", "root did not log in: {said}");
    (machine, port, key)
}

#[test]
fn a_login_that_fills_memory_takes_itself_down_and_nothing_else() {
    // Q-229, measurement 0052: on a machine of 1 GiB, a login that wrote what
    // does not compress to /tmp and /dev/shm -- each within the half of the
    // memory Debian gives it -- took the machine down, and the kernel killed
    // NetworkManager and the clock for it. Now each login's /tmp, /var/tmp
    // and /dev/shm are a tenth of the memory and its own, each login holds a
    // fifth and every login together a quarter: what fills one is told the
    // disk is full; what fills them all is killed, and only it -- not even
    // its account's other processes; and the machine runs on, every claim
    // holding again.
    let at = workspace("bounded-login");
    let (mut machine, port, key) = a_machine_to_log_in_to(&at);

    // What a login legitimately does with its /tmp, it does.
    let (ended, kept) = logged_in(
        port,
        &key,
        "head -c 50M /dev/urandom > /tmp/kept && echo kept",
    );
    assert!(ended && kept.contains("kept"), "{kept}");

    // Past a tenth: the disk is full, for it.
    let (_, full) = logged_in(
        port,
        &key,
        "head -c 200M /dev/urandom > /tmp/fill; echo \"wrote $?\"",
    );
    assert!(
        full.contains("No space left on device") && full.contains("wrote 1"),
        "{full}"
    );

    // Past a fifth, its three together: killed, it alone.
    let (_, filled) = logged_in(
        port,
        &key,
        "for d in /tmp /var/tmp /dev/shm; do head -c 200M /dev/urandom > $d/fill; done; \
         echo survived",
    );
    assert!(!filled.contains("survived"), "{filled}");
    let killed = plain(&machine.said());
    let kills: Vec<&str> = killed
        .lines()
        .filter(|line| line.contains("oom-kill:"))
        .collect();
    assert!(!kills.is_empty(), "nothing was killed:\n{}", tail(&killed));
    // Held to the login's own limit and inside its session, by what a line
    // says whatever byte of it the serial line doubled: `task__memcg=` once
    // made a kill inside the login read as one outside it. A kill outside
    // would be the whole machine's -- CONSTRAINT_NONE -- or name a
    // service's slice.
    assert!(
        kills.iter().all(|kill| {
            kill.contains("constraint=CONSTRAINT_MEMCG")
                && kill.contains("/user.slice/user-")
                && kill.contains(".slice/session-")
                && !kill.contains("/system.slice/")
        }),
        "the kernel killed outside the login that filled what it may hold:\n{}",
        kills.join("\n")
    );

    // And what it wrote went with it: the next login has all of its own,
    // and the machine runs on -- every claim holding again.
    let (ended, after) = logged_in(
        port,
        &key,
        "df --output=used -B1M /tmp /var/tmp /dev/shm | tail -n +2 | tr -s ' \n' ' '",
    );
    assert!(ended, "nobody could log in after it:\n{after}");
    assert!(
        after.split_whitespace().all(|used| used == "0"),
        "what the login that was killed wrote is still there: {after}"
    );
    let again = plain(&machine.ask_again(Duration::from_mins(3)));
    every_claim_it_makes_about_itself(&again, &[], 20);
    drop(machine);
}

// --- the prober ------------------------------------------------------------

/// A gateway with three networks, each on a card of its own, the cards in the
/// PCI slots its configuration names them by.
const GATEWAY_CONFIGURATION: &str = "tests/fixtures/gateway.atomos.yaml";

/// The machine at the other end of every wire (Q-144).
const PROBER_CONFIGURATION: &str = "src/testing/prober.atomos.yaml";

/// The gateway's networks, its cards on them, the slots those are in, and the
/// prober's card at the other end of each wire.
const GATEWAY_WIRES: [(&str, &str, u8, &str); 3] = [
    ("uplink", "52:54:00:00:30:01", 0x10, "52:54:00:00:31:01"),
    ("private", "52:54:00:00:30:02", 0x11, "52:54:00:00:31:02"),
    ("dmz", "52:54:00:00:30:03", 0x12, "52:54:00:00:31:03"),
];

/// The networks that arrive tagged on another one's wire: a trunk, with the
/// network the wire carries untagged.
const GATEWAY_TRUNKED: [(&str, &str); 1] = [("voice", "private")];

/// Four claims that are not true of the gateway, handed to the prober beside
/// its real ones: a checker that answered everything with yes would pass
/// every real claim too, and these are what tells the two apart. SSH answers
/// on the private network alone -- so there is none to audit on the DMZ --
/// nothing routes from the DMZ to the private network, and the private wire
/// answers for its `WireGuard` peer and not for an address nobody holds.
const UNTRUE: [(&str, &str); 4] = [
    (
        "untrue:ssh_from_uplink",
        "port-open\tuplink\ttcp/22\tuplink",
    ),
    ("untrue:ssh_audited_on_dmz", "ssh-audited\tdmz\tdmz"),
    ("untrue:dmz_to_private", "routes\tdmz\tprivate"),
    (
        "untrue:answered_for_nobody",
        "answers-for\tprivate\t192.168.10.99",
    ),
];

/// What makes the gateway the prober asks one with a vault (Q-132, Q-161):
/// a site, `wiki.office.example.com`, served through Caddy with a certificate
/// of Let's Encrypt's -- the prober's ACME server's, kept on the machine's pool
/// -- to the private network
/// and, by the exposure block, to the internet the prober is on the uplink,
/// the internal CA's root in the vault all the same -- appended to the services,
/// which the fixture keeps last -- the vault, opened at boot from the
/// hypervisor's credential, and a `WireGuard` access beside the private
/// network's wire, a camera whose address the wire answers for, which only a
/// host on the wire can ask.
const GATEWAY_WIREGUARD: &str = "  - name: wiki\n    description: The private network's \
     wiki, a site\n    command: [/usr/bin/busybox, httpd, -f, -p, \"8081\", -h, /srv]\n    isolated: \
     false\n    port: 8081\n    certificate: public\n    reachable_from: [private]\n\nexposure:\n  apps: [wiki]\n\n\
     acme:\n  email: ops@office.example.com\n\n\
     domain: office.example.com\n\nvault:\n  unlock: hypervisor\n\nwireguard:\n  - network: private\n    peers:\n      \
     - name: camera-lobby\n        address: 192.168.10.30\n        \
     key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\n\n\
     storage:\n  pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
     subvolumes:\n        - name: srv\n          mount: /srv\n\nacknowledge:\n  - warning: \
     public-site\n    because: the internet it is reached from is the test's prober\n  - \
     warning: pool-without-integrity\n    because: the test's disk is thrown away after it\n";

/// The gateway with its site and its `WireGuard` access, written into `at`
/// as the project of one machine, with its vault made as an operator makes
/// it -- its internal CA too: the machine's file.
fn gateway_with_wireguard(at: &Path) -> PathBuf {
    let source =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(GATEWAY_CONFIGURATION))
            .expect("the fixture")
            + GATEWAY_WIREGUARD;
    let configuration = as_a_project(at, &source);
    let named = configuration.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), named],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "wireguard".as_ref(),
            named,
            "private".as_ref(),
        ],
        &[PASSPHRASE],
    );
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), named], &[PASSPHRASE]);
    configuration
}

/// What the prober is handed, written into `at`: the gateway's claims, its
/// networks and the world it expects, as its test image carries them, and
/// which of the prober's cards is on which wire. Answers the claims, for what was asked to be compared
/// with.
fn handed_to_the_prober(
    at: &Path,
    gateway: &Path,
) -> (Vec<atomos_config::expectations::Expectation>, [PathBuf; 6]) {
    use atomos_config::expectations::{derive, wire};
    let config = assembled(gateway);
    let claims = derive(&config);
    let handed = |name: &str, text: String| {
        let file = at.join(name);
        std::fs::write(&file, text).expect("written");
        file
    };
    let wires: Vec<String> = GATEWAY_WIRES
        .iter()
        .map(|(network, _, _, prober)| format!("{network}\t{prober}\tuntagged\n"))
        .chain(GATEWAY_TRUNKED.iter().filter_map(|(network, carrier)| {
            GATEWAY_WIRES
                .iter()
                .find(|(wire, ..)| wire == carrier)
                .map(|(_, _, _, prober)| format!("{network}\t{prober}\ttagged\n"))
        }))
        .collect();
    let untrue: Vec<String> = UNTRUE
        .iter()
        .map(|(id, check)| format!("{id}\t4\tthe test:-\t{check}\n"))
        .collect();
    // The world's names, signed for the run as `atomos test` signs them, and
    // its clock, certified for the gateway's time servers.
    let clocks = wire::world_read(&wire::world(&config))
        .expect("the gateway's world")
        .clocks;
    let world = atomos_engine::world::signed(std::time::SystemTime::now(), &clocks)
        .expect("the world, signed");
    let files = [
        handed("claims", wire::write(&claims) + &untrue.concat()),
        handed("networks", wire::networks(&config)),
        handed("world", wire::world(&config)),
        handed("wires", wires.concat()),
        handed("zone", world.zone),
        handed("clock", world.clock),
    ];
    (claims, files)
}

/// Every claim of the gateway's that is asked from a network was asked by the
/// prober, and held.
fn the_prober_asked_every_one(
    claims: &[atomos_config::expectations::Expectation],
    prober_said: &str,
) {
    use atomos_config::expectations::Check;
    let probed: Vec<&str> = reported(prober_said)
        .into_iter()
        .filter_map(|line| line.strip_prefix("TESTD probed "))
        .collect();
    for (id, _) in UNTRUE {
        assert!(
            probed
                .iter()
                .any(|line| line.starts_with(&format!("failed {id} ["))),
            "{id} is not true of the gateway, and the prober did not say so:\n{}",
            tail(prober_said)
        );
    }
    let failed: Vec<String> = probed
        .iter()
        .filter(|line| {
            line.starts_with("failed ")
                && !UNTRUE
                    .iter()
                    .any(|(id, _)| line.starts_with(&format!("failed {id} ")))
        })
        .map(|line| format!("  {line}"))
        .collect();
    assert!(
        failed.is_empty(),
        "{} claim(s) asked from the gateway's networks did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
    // The operator's own tests are asked on the prober's line once the
    // machine has answered for itself, which `atomos test` does and this
    // round does not (Q-186).
    let from_a_network: Vec<&str> = claims
        .iter()
        .filter(|claim| !claim.id.starts_with("tests:"))
        .filter(|claim| {
            matches!(
                claim.check,
                Check::PortReachableFrom { .. }
                    | Check::PortNotReachableFrom { .. }
                    | Check::RoutesFrom { .. }
                    | Check::DoesNotRouteFrom { .. }
                    | Check::ForwardsPort { .. }
                    | Check::SshAudited { .. }
                    | Check::Trusted(_)
                    | Check::TlsAudited(_)
                    | Check::AnswersFor { .. }
            )
        })
        .map(|claim| claim.id.as_str())
        .collect();
    for id in &from_a_network {
        assert!(
            probed
                .iter()
                .any(|line| line.starts_with(&format!("ok {id} ["))),
            "{id} was not asked by the prober:\n{}",
            tail(prober_said)
        );
    }
    assert!(
        from_a_network.len() > 20,
        "only {} claim(s) are asked from a network",
        from_a_network.len()
    );
}

#[test]
fn a_prober_asks_a_gateway_what_only_its_networks_can_answer() {
    // Q-144 end to end: every claim about a port answering from a network, and
    // about traffic crossing between two, that the gateway's own daemon can
    // only say is asked elsewhere, asked by a second machine with a card on
    // each of its wires -- a client where the gateway hands out addresses, the
    // world where it takes one, a neighbour where it does neither. The
    // gateway opens its vault from its hypervisor, and a WireGuard access
    // joins its private network beside the wire: whether the wire answers for
    // the peer is asked there too.
    let gateway_at = workspace("built-gateway");
    let configuration = gateway_with_wireguard(&gateway_at);
    built_answering(
        &gateway_at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let prober_at = workspace("built-prober");
    let prober = as_a_project(
        &prober_at,
        &std::fs::read_to_string(PROBER_CONFIGURATION).expect("the prober's configuration"),
    );
    built(&prober_at, &prober.display().to_string(), true, None);
    let (
        claims,
        [
            claims_file,
            networks_file,
            world_file,
            wires_file,
            zone_file,
            clock_file,
        ],
    ) = handed_to_the_prober(&prober_at, &configuration);

    // The prober first, listening on every wire; the gateway connects to it.
    let listening: Vec<String> = (0..GATEWAY_WIRES.len())
        .map(|index| wire(&prober_at, index, true))
        .collect();
    let connecting: Vec<String> = (0..GATEWAY_WIRES.len())
        .map(|index| wire(&prober_at, index, false))
        .collect();
    let firmware = Firmware::find();
    let prober_cards: Vec<Card<'_>> = GATEWAY_WIRES
        .iter()
        .zip(&listening)
        .map(|((_, _, _, mac), netdev)| Card {
            mac,
            netdev,
            slot: None,
        })
        .collect();
    let prober = Machine::boot_disk_handed(
        &firmware,
        tested(&output(&prober_at, "qcow2"), &started_from(&prober_at)),
        &prober_at,
        1536,
        &prober_cards,
        &[
            ("claims", &claims_file),
            ("networks", &networks_file),
            ("world", &world_file),
            ("wires", &wires_file),
            ("zone", &zone_file),
            ("clock", &clock_file),
            // The instance's root, as `atomos test` hands it from the keys
            // directory: what the clock's NTS is served by (Q-263).
            (
                "authority",
                &gateway_at.join("atomos.project.keys").join("ca-root.crt"),
            ),
        ],
    );
    let standing = prober.until(&["TESTD probing"], Duration::from_mins(5));
    assert!(
        standing.contains("TESTD probing"),
        "the prober did not stand on its wires:\n{}",
        tail(&standing)
    );

    let gateway_cards: Vec<Card<'_>> = GATEWAY_WIRES
        .iter()
        .zip(&connecting)
        .map(|((_, mac, slot, _), netdev)| Card {
            mac,
            netdev,
            slot: Some(*slot),
        })
        .collect();
    let own = revealed(&gateway_at, "passphrase_gateway");
    let gateway = Machine::boot_disk_credited(
        &firmware,
        tested(&output(&gateway_at, "qcow2"), &started_from(&gateway_at)),
        &gateway_at,
        2048,
        &gateway_cards,
        &[("atomos.vault", own.as_str())],
    );
    let gateway_said = gateway.until(&["TESTD summary"], Duration::from_mins(5));
    let prober_said = prober.until(&["TESTD probed summary"], Duration::from_mins(15));

    every_claim_it_makes_about_itself(&gateway_said, &[], 40);
    every_claim_it_makes_about_itself(&prober_said, &[], 10);
    the_prober_asked_every_one(&claims, &prober_said);
}

// --- Secure Boot -------------------------------------------------------------

/// A virtual machine with nothing else to it, written as a disk and as its
/// UKI on its own.
const SIGNED_CONFIGURATION: &str = "name: signed\ntarget: vm\noutputs: [qcow2, uki]\n";

#[test]
fn a_signed_image_boots_under_secure_boot_and_one_changed_byte_does_not() {
    // Q-137 end to end: the build signs the UKI with the db key it finds
    // beside the configuration's other keys -- here the snakeoil key, the one
    // Debian's OVMF trusts -- and firmware that enforces Secure Boot starts
    // it. The same UKI with one byte of its root filesystem changed is refused
    // before a byte of it runs: which is why there is no dm-verity.
    let at = workspace("built-signed");
    let keys = at.join("keys");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    let key = keys.join("secure-boot-db.key");
    let unwrapped = Command::new("openssl")
        .args(["pkey", "-in", SNAKEOIL_KEY, "-passin"])
        .arg(format!("pass:{SNAKEOIL_PASSPHRASE}"))
        .arg("-out")
        .arg(&key)
        .output()
        .expect("openssl runs");
    assert!(
        unwrapped.status.success(),
        "{}",
        String::from_utf8_lossy(&unwrapped.stderr)
    );
    {
        use std::os::unix::fs::PermissionsExt as _;
        for (path, mode) in [(&keys, 0o700), (&key, 0o600)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("its own");
        }
    }
    std::fs::copy(SNAKEOIL_CERTIFICATE, keys.join("secure-boot-db.crt")).expect("the certificate");
    let configuration = as_a_project(&at, SIGNED_CONFIGURATION);
    built(&at, &configuration.display().to_string(), false, None);

    // The disk as the build wrote it, signed: it starts, and comes up.
    let shipped_at = at.join("shipped-machine");
    std::fs::create_dir_all(&shipped_at).expect("a directory for the machine");
    let machine = Machine::boot_disk(
        &Firmware::snakeoil(),
        Disk::of(&output(&at, "qcow2")),
        &shipped_at,
        2048,
    );
    let said = plain(&machine.until(
        &["Reached target multi-user.target"],
        Duration::from_secs(240),
    ));
    assert!(
        said.contains("Secure boot enabled") && said.contains("Reached target multi-user.target"),
        "the signed image did not come up with Secure Boot on:\n{}",
        tail(&said)
    );
    // Stopped rather than powered off: a machine with nothing on it has no
    // D-Bus, so nothing answers its power button (Q-165).
    drop(machine);

    // And what it claims about itself, asked under the lockdown Secure Boot
    // puts it in: from the image made from it for a test, signed here with
    // the same key. A build never signs a test image -- one with a rescue
    // shell on its command line and a daemon that runs what it is asked
    // would start on every machine that trusts the key -- and the snakeoil
    // key is trusted by nothing but this firmware.
    let fitted = atomos_engine::deliver::tested(
        &std::fs::read(output(&at, "efi")).expect("the UKI"),
        &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        atomos_engine::deliver::TestParts::default(),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    let signer = atomos_engine::secure_boot::Signer::new(
        &std::fs::read_to_string(&key).expect("the key"),
        &std::fs::read_to_string(SNAKEOIL_CERTIFICATE).expect("the certificate"),
    )
    .unwrap_or_else(|why| panic!("the snakeoil key: {why}"));
    around(
        &started_from(&at),
        &signer.sign(fitted).expect("the test image, signed"),
    );
    let tested_at = at.join("tested-machine");
    std::fs::create_dir_all(&tested_at).expect("a directory for the machine");
    let machine = Machine::boot_disk(
        &Firmware::snakeoil(),
        tested(&output(&at, "qcow2"), &started_from(&at)),
        &tested_at,
        2048,
    );
    let said = plain(&machine.until(&["TESTD summary"], Duration::from_secs(240)));
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 10);
    drop(machine);

    // The UKI on its own, one byte of the root filesystem at its end changed:
    // the certificate table follows the root filesystem, and the byte is a
    // page before it.
    let mut uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    let pe = u32::from_le_bytes(uki[0x3C..0x40].try_into().expect("four bytes")) as usize;
    let entry = pe + 24 + 112 + 4 * 8;
    let table = u32::from_le_bytes(uki[entry..entry + 4].try_into().expect("four bytes")) as usize;
    assert!(table > 0, "the UKI carries a signature");
    uki[table - 4096] ^= 0x01;
    let esp = at.join("changed");
    std::fs::create_dir_all(esp.join("EFI/BOOT")).expect("an ESP");
    std::fs::write(esp.join("EFI/BOOT/BOOTX64.EFI"), &uki).expect("the changed UKI");
    let changed_at = at.join("changed-machine");
    std::fs::create_dir_all(&changed_at).expect("a directory for the second machine");
    let machine = Machine::with_memory(&Firmware::snakeoil(), &esp, &changed_at, 2048);
    let said = plain(&machine.until_any(
        &["Linux version", "Access Denied"],
        Duration::from_secs(120),
    ));
    assert!(
        said.contains("Access Denied") && !said.contains("Linux version"),
        "a changed UKI was not refused:\n{}",
        tail(&said)
    );
}

// --- atomos test ------------------------------------------------------------

/// `atomos test` on an image, as an operator runs it: with the init and the
/// daemon a release puts beside the program, and a cache of its own, where
/// the prober is built. What it printed, and whether it passed.
fn atomos_test(image: &Path, at: &Path) -> (String, bool) {
    atomos_test_told(
        image,
        at,
        &["--leave-out", "breaking", "--leave-out", "disk"],
        &[],
    )
}

/// Whether this run is the release tier's (Q-189, F11), which leaves out
/// nothing a test leaves out in a merge: every disturbance, every claim, every
/// variant.
fn release_tier() -> bool {
    std::env::var_os("ATOMOS_TIER").is_some_and(|tier| tier == "release")
}

/// Whether this run is the nightly tier's (P3), which boots the tests of
/// ageing: a machine left to itself on the virtual clock.
fn nightly_tier() -> bool {
    std::env::var_os("ATOMOS_TIER").is_some_and(|tier| tier == "nightly")
}

/// What every breaking test but the gateway's answers and does not break in
/// a merge (measurement 0073): a scan of every port of a network, twice for
/// each, which the gateway's test breaks on every network it has and the
/// release tier on every machine.
const FIREWALL_ANSWERS: &str = "firewall:answers/";

/// How many machines told `claim` as held when it was first answered --
/// the line that says how many of all it was, after the note that says
/// they are said as they are answered -- and not as it was asked again
/// after a disturbance, nor as it was broken, which the release tier adds and
/// counts as well.
fn held_when_first_told(said: &str, claim: &str) -> usize {
    let marked = format!("\u{2713} {claim} [");
    let mut answering = false;
    let mut held = 0;
    for line in said.lines() {
        if line.contains("claims, each said as it is ") {
            answering = line.contains("as it is answered");
            continue;
        }
        let mut words = line.trim_end().rsplit(' ');
        let (total, of, told) = (words.next(), words.next(), words.next());
        let counted = of == Some("of")
            && [total, told]
                .iter()
                .all(|word| word.is_some_and(|word| word.parse::<usize>().is_ok()));
        if answering && counted && line.contains(&marked) {
            held += 1;
        }
    }
    held
}

/// `arguments` without what they leave out, or leave unbroken.
fn leaving_nothing_out<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::new();
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        if *argument == "--leave-out" || *argument == "--unbroken" {
            arguments.next();
        } else {
            kept.push(*argument);
        }
    }
    kept
}

/// A test's `cache`, with the downloads every run and test shares, and the
/// prober every acceptance test stands up: one directory all of a run's
/// tests share, under `target/`, which the prober builds in with a cache of
/// its own (measurement 0069). It is the test's, not what is
/// tested: the machine is still built from nothing but its downloads, and
/// the prober's build is a lock's turn each, warm after the first.
fn shared_with_every_test(cache: &Path) {
    let shared = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-prober");
    std::fs::create_dir_all(&shared).expect("a place for the prober");
    std::fs::create_dir_all(cache).expect("a cache");
    // The downloads, shared across runs and tests (Q-081) -- and so the
    // prober's, which it links to where they really are.
    let downloads = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-downloads");
    for kept in ["blobs", "packages"] {
        std::fs::create_dir_all(downloads.join(kept)).expect("a place for the downloads");
        if std::fs::symlink_metadata(cache.join(kept)).is_err() {
            std::os::unix::fs::symlink(downloads.join(kept), cache.join(kept))
                .expect("the downloads, linked in");
        }
    }
    let prober = cache.join("prober");
    if std::fs::symlink_metadata(&prober).is_err() {
        std::os::unix::fs::symlink(&shared, &prober).expect("the prober, linked in");
    }
}

/// The same, with more said on its command line and `typed` on its standard
/// input, a line each.
fn atomos_test_told(image: &Path, at: &Path, arguments: &[&str], typed: &[&str]) -> (String, bool) {
    let arguments = if release_tier() {
        leaving_nothing_out(arguments)
    } else {
        arguments.to_vec()
    };
    atomos_test_run(image, at, (&arguments, typed), "real")
}

/// `atomos test` of `image`, its machine keeping the clock `clock` names
/// (`ATOMOS_TEST_CLOCK`), with `arguments` said as they are -- what the long
/// tier leaves out of others is the test's to leave out here -- and `typed`
/// on its standard input: what it said, and whether it passed.
fn atomos_test_run(
    image: &Path,
    at: &Path,
    (arguments, typed): (&[&str], &[&str]),
    clock: &str,
) -> (String, bool) {
    use std::io::Write as _;
    shared_with_every_test(&at.join("cache"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .env("ATOMOS_TEST_CLOCK", clock)
        .arg("test")
        .arg(image)
        .arg("--cache")
        .arg(at.join("cache"))
        .arg("--init")
        .arg(shipped("atomos-init"))
        .arg("--testd")
        .arg(shipped("atomos-testd"))
        .args(arguments)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("atomos runs");
    let mut input = child.stdin.take().expect("a pipe");
    for line in typed {
        // A command that needed nothing has stopped listening, which is no
        // failure of its.
        let _ = writeln!(input, "{line}");
    }
    drop(input);
    let out = child.wait_with_output().expect("it finishes");
    (
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        out.status.success(),
    )
}

#[test]
fn atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one() {
    // Q-144 from the command line: the gateway's image as it ships, handed to
    // `atomos test` as a file, is booted -- as the image made from it for a
    // test, its own disk beside it (Q-184) -- beside the prober the command
    // builds for itself, a card on each wire, in the slots the image's
    // bindings name, and every claim it carries is answered, by the daemon
    // laid over it or from its networks.
    let at = workspace("atomos-test");
    let gateway = as_a_project(
        &at,
        &std::fs::read_to_string(GATEWAY_CONFIGURATION).expect("the fixture"),
    );
    built(&at, &gateway.display().to_string(), false, None);
    let image = output(&at, "qcow2");
    let before = std::fs::read(&image).expect("the image");
    // Not disturbed: a machine that dials its provider is, with its domain
    // kept and devices joining, in the vaulted machine's test, and this one
    // is about every claim answered and broken.
    let (said, passed) = atomos_test_told(&image, &at, &["--leave-out", "disturbing"], &[]);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    assert!(said.contains("Test passed"), "{said}");
    // And booted again to break each, with the prober as its world (Q-239):
    // every claim that held fails while broken and holds once mended.
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(
        said.contains("from inside, by its daemon, and from its 4 networks"),
        "{said}"
    );
    assert!(
        said.contains("Not asked  0"),
        "every claim was asked by one of the two:\n{said}"
    );
    // And the operator's own tests from outside, asked on the prober's line
    // once the gateway had answered (Q-186).
    for test in [
        "ssh-from-private",
        "no-telnet-from-private",
        "no-ssh-at-private-from-dmz",
        "private-goes-out",
        "private-reaches-dmz-on-https",
        "dmz-stays-out-of-private",
        "private-pings-out",
        "voice-pings-nothing-out",
        "the-world-is-found",
        "a-shop-at-its-address",
        "no-rebinding",
        "the-web-answers",
        "the-web-has-no-page-yet",
        "the-time-is-told",
        "the-dmz-is-not-told-the-time",
        "private-clients-get-addresses",
        "the-dmz-hands-out-none",
        "the-internet-reaches-nothing",
        "no-remote-desktop",
        "the-web-is-in-the-clear",
        "ssh-holds-up",
    ] {
        assert!(
            said.contains(&format!("\u{2713} tests:{test} [")),
            "tests:{test} did not hold:\n{said}"
        );
    }
    assert!(
        said.contains("Ask the prober the operator's tests it asks, once each"),
        "{said}"
    );
    assert_eq!(
        std::fs::read(&image).expect("the image"),
        before,
        "the image under test is never written to"
    );

    // The same image with one claim made untrue on the way: SSH said to
    // answer on a port it does not. Only the claims the UKI carries change --
    // the machine is the same machine -- so the prober asks the untrue one,
    // and the command fails naming it.
    // The claims as the build wrote them: of the machine of the project it
    // was built from, each said of its file's line.
    let config = assembled(&gateway);
    let claims =
        atomos_config::expectations::wire::write(&atomos_config::expectations::derive(&config));
    // The SSH module's own claim, not the operator's test of the same port,
    // which a merge leaves out below.
    let line = claims
        .lines()
        .find(|line| line.starts_with("ssh:") && line.contains("\tport-open\tprivate\ttcp/22\t"))
        .expect("a claim that SSH answers on the private network");
    let id = line.split('\t').next().expect("an id");
    let untrue = line.replace("\ttcp/22\t", "\ttcp/23\t");
    let at_byte = before
        .windows(line.len())
        .position(|window| window == line.as_bytes())
        .expect("the claim is in the image, as the UKI carries it");
    let mut tampered = before;
    tampered[at_byte..at_byte + untrue.len()].copy_from_slice(untrue.as_bytes());
    let tampered_at = at.join("tampered.qcow2");
    std::fs::write(&tampered_at, tampered).expect("written");
    // The operator's tests and the scans of every port, which the same
    // machine answered above, are not asked of it again in a merge: what
    // is asked is that the untrue claim fails, and only it.
    let mut leaving = vec!["--leave-out", "breaking", "--leave-out", "disk"];
    if !release_tier() {
        leaving.extend(["--leave-out", "tests:", "--leave-out", FIREWALL_ANSWERS]);
    }
    assert!(
        !leaving.iter().any(|selector| id.starts_with(selector)),
        "the untrue claim, {id}, is one the run asks"
    );
    let (said, passed) = atomos_test_told(&tampered_at, &at, &leaving, &[]);
    assert!(!passed, "a claim that does not hold passed:\n{said}");
    assert!(said.contains("Test FAILED"), "{said}");
    assert!(
        said.lines()
            .any(|line| line.contains(id) && line.contains("tcp/23")),
        "the untrue claim, {id}, is named with what was found:\n{said}"
    );
    assert!(
        said.contains("1 of "),
        "one claim failed, and only one:\n{said}"
    );
}

/// A virtual machine with nothing else to it, built and tested by one
/// command.
const TESTED_CONFIGURATION: &str = "name: tested\ntarget: vm\noutputs: [qcow2, uki]\n";

#[test]
fn a_build_with_test_places_what_ships_and_then_tests_it() {
    // Q-185: `atomos build --test` is a build, then `atomos test` of the
    // first file it placed. What it places is the image that ships -- no
    // daemon in it, no test's command line -- every file the one its record
    // names; the image the test boots is made from it and kept in the cache.
    // And `atomos test` of the configuration builds the same image and tests
    // it, placing nothing beside the configuration.
    let at = workspace("build-and-test");
    let configuration = as_a_project(&at, TESTED_CONFIGURATION);
    let report = at.join("report.xml");
    let out = atomos_build(&at, &configuration.display().to_string(), None)
        .arg("--test")
        // Its claims broken by the tests that boot it as it ships.
        .args(["--leave-out", "breaking"])
        .arg("--testd")
        .arg(shipped("atomos-testd"))
        .arg("--report")
        .arg(format!("junit={}", report.display()))
        .output()
        .expect("atomos runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "the build or its test failed:\n{said}"
    );
    assert!(
        said.contains("Build complete") && said.contains("Test passed"),
        "{said}"
    );
    assert!(said.contains("from inside, by its daemon"), "{said}");
    assert!(
        said.contains("Not asked  0"),
        "every file the build placed is there, the UKI beside the disk tested:\n{said}"
    );
    assert!(!said.contains("warning[not-tested]"), "{said}");
    // Each claim as its answer arrived, counted against how many the run
    // said there are (round 15's 3.2) -- the last told the last of them --
    // and the report a CI reads.
    assert!(
        said.contains("     \u{2713} hardening:ptrace [hardening:-] "),
        "{said}"
    );
    let total = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("note: ")?
                .strip_suffix(" claims, each said as it is answered")
        })
        .expect("how many claims there are, said first");
    assert!(
        said.lines()
            .any(|line| line.ends_with(&format!(" {total} of {total}"))),
        "{said}"
    );
    let report = std::fs::read_to_string(&report).expect("the JUnit report");
    assert!(
        report.contains("<testsuites name=\"atomos test\"") && report.contains(" failures=\"0\" "),
        "{report}"
    );

    let uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    let cmdline =
        atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline).expect("its cmdline");
    assert!(
        !atomos_engine::deliver::fitted_for_a_test(std::str::from_utf8(cmdline).expect("text")),
        "the UKI placed is the one that ships"
    );
    let layer = format!(
        "{}/usr/lib/atomos/atomos-testd",
        atomos_engine::deliver::TEST_LAYER
    );
    assert!(
        !uki.windows(layer.len())
            .any(|window| window == layer.as_bytes()),
        "no test's parts in what ships"
    );
    // Neither written to by the test, nor anything else beside them.
    let record = std::fs::read_to_string(at.join("image.manifest.json")).expect("the record");
    every_file_is_the_one_the_record_names(&record, &at, &said);
    assert_eq!(
        names_in(&at)
            .into_iter()
            .filter(|name| name.starts_with("image."))
            .collect::<Vec<_>>(),
        [
            "image.cdx.json",
            "image.efi",
            "image.manifest.json",
            "image.qcow2"
        ]
    );
    let kept = std::fs::read_dir(at.join("cache/tests"))
        .expect("the test images in the cache")
        .filter(|entry| {
            entry.as_ref().is_ok_and(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|ending| ending == "efi")
            })
        })
        .count();
    assert_eq!(kept, 1, "the image made for the test, in the cache");

    tested_elsewhere_it_places_nothing(&at, &configuration);
}

/// `atomos test` of `configuration`, copied to a directory of its own: the
/// image it describes built into the cache under `at`, tested, and nothing
/// placed beside it or left in the cache once it passed.
fn tested_elsewhere_it_places_nothing(at: &Path, configuration: &Path) {
    let elsewhere = at.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("a directory of its own");
    let moved = elsewhere.join("tested.atomos.yaml");
    std::fs::copy(configuration, &moved).expect("the machine");
    std::fs::copy(
        configuration.with_file_name(atomos_config::project::FILE),
        elsewhere.join(atomos_config::project::FILE),
    )
    .expect("its project");
    let (said, passed) = atomos_test(&moved, at);
    assert!(passed, "the configuration's image did not pass:\n{said}");
    assert!(
        said.contains("Build complete") && said.contains("Test passed"),
        "{said}"
    );
    assert_eq!(
        names_in(&elsewhere),
        [atomos_config::project::FILE, "tested.atomos.yaml"],
        "nothing placed beside the project and its machine"
    );
    // And nothing kept of the run once it passed: the image built for it
    // was in the run's own directory.
    assert_eq!(
        names_in(&at.join("cache/test")),
        Vec::<String>::new(),
        "a run that passed leaves nothing behind"
    );
}

/// What a directory holds, by name, in order.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|why| panic!("{}: {why}", directory.display()))
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// What leaves a machine that neither dials nor joins a WLAN one
/// disturbance, its power lost: the reset button. And not its disk filled
/// (Q-265), in a merge, until Q-287 says how its journal outlives that: a
/// pool filled by another writer leaves the journal file it rotates corrupt,
/// and what the boot said before with it.
const LOSES_ITS_POWER: &[&str] = &[
    "--leave-out",
    "cables",
    "--leave-out",
    "dhcp",
    "--leave-out",
    "dns",
    "--leave-out",
    "disk",
    "--leave-out",
    "reboot",
];

/// The operator's own tests the kept machine asks (Q-186, Q-254, Q-256),
/// each once: one of each kind it answers of itself.
const KEPT_TESTS: &[&str] = &[
    "hostname-written",
    "no-telnet",
    "ssh-configured",
    "home-mounted",
    "sshd-active",
    "sshd-running",
    "not-forwarding",
    "loop-loaded",
    "ada-known",
    "systemd-ran",
    "one-superuser",
    "notes-answer",
    "sudo-known",
    "systemd-installed",
    "os-release-linked",
    "sshd-listening",
    "memory-to-spare",
    "room-at-home",
];

#[test]
fn atomos_test_plays_a_backup_and_its_restore_through_the_world_s_target() {
    // V6, step 7: `atomos test` stands for the target a machine backs up to
    // -- the prober serving SFTP for its address, letting in the machine's
    // key from the test's copy of the vault, answering with the world's host
    // key, which the test image is told beside the one the configuration
    // pins -- and the machine backs its pool up there and restores it beside
    // itself, every file verified; then breaks each claim and mends it.
    let at = workspace("atomos-test-backup");
    in_its_project(&at, BACKED_UP_CONFIGURATION);
    let configuration = at.join("keeper.atomos.yaml");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(BACKED_UP_CONFIGURATION),
        &configuration,
    )
    .expect("the machine's file");
    let key = at.join("machine-key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "keeper", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs");
    assert!(made.success(), "ssh-keygen made no key");
    let folder = at.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), folder],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            "--file".as_ref(),
            key.as_os_str(),
            folder,
            "backup-ssh".as_ref(),
        ],
        &[PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            folder,
            "backup-repository".as_ref(),
        ],
        &[PASSPHRASE, "the repository's own key"],
    );
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--unbroken",
            FIREWALL_ANSWERS,
            "--leave-out",
            "disturbing",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    for claim in [
        "backup:ran/data",
        "backup:restorable/data",
        "backup:scheduled/data",
        "backup:target",
        "backup:host_key",
        "backup:pools_private",
        "backup:checkpointed",
        "backup:postgres_whole",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}

#[test]
fn atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s() {
    // Q-170 from the command line: a machine whose vault opens at boot,
    // tested as `atomos test` tests a configuration -- the vault's passphrase
    // asked for once, given on standard input here, and the machine handed a
    // copy of the vault under a passphrase of the run's own: as its
    // hypervisor's credential, or typed at its console when it asks. The
    // operator's vault is the same file afterwards, and its passphrase is in
    // nothing that was said.
    //
    // A machine of a project (round 15): the project's vault's passphrase is
    // asked once, by the build, which makes the machine's own vault from it;
    // the test opens a copy of that one by the passphrase the build had.
    let at = workspace("atomos-test-vault");
    for unlock in ["hypervisor", "passphrase"] {
        let project = at.join(unlock);
        let configuration = kept_in_its_project(&project, |fixture| {
            fixture.replace("unlock: hypervisor", &format!("unlock: {unlock}"))
        });
        let vault = project.join("atomos.project.vault");
        let before = std::fs::read(&vault).expect("the vault");
        // Booted twice, the second time to break what it claims: handed the
        // copy again, its pools and the keyring's claims broken and mended.
        // Its power lost once, with the pool mounted, its journal and its
        // database on it -- the fault the pool, the journal and PostgreSQL
        // are to come back from -- where its hypervisor hands it the copy
        // again; the rest of the world is the vaulted machine's to disturb.
        let disturbed: &[&str] = if unlock == "hypervisor" {
            LOSES_ITS_POWER
        } else {
            &["--leave-out", "disturbing"]
        };
        let (said, passed) = atomos_test_told(
            &configuration,
            &at,
            &[&["--yes", "--unbroken", FIREWALL_ANSWERS], disturbed].concat(),
            &[PASSPHRASE],
        );
        assert!(passed, "{unlock}: the claims did not all hold:\n{said}");
        assert!(said.contains("Breaking passed"), "{unlock}: {said}");
        if unlock == "hypervisor" {
            assert!(said.contains("Disturbing passed"), "{said}");
            assert!(said.contains("its reset button pressed"), "{said}");
        }
        for claim in ["vault:held_open", "vault:opened_by"] {
            assert!(
                said.contains(&format!("\u{2713} {claim}/{unlock} [")),
                "{unlock}: {claim} was not answered:\n{said}"
            );
        }
        // And root, from the network SSH answers on, with the key the build
        // made it and kept beside the configuration (Q-159).
        assert!(
            said.contains("\u{2713} ssh:logs_in/root ["),
            "{unlock}: root did not log in:\n{said}"
        );
        // And its database, on the pool: the server answers over its socket,
        // the database is its owner's and nobody else's, and no port of
        // PostgreSQL's answers from the network (Q-141, Q-257).
        for claim in [
            "postgres:installed",
            "postgres:socket_only",
            "postgres:peer_only",
            "postgres:answers",
            "postgres:database/notes",
            "postgres:closed/notes",
            "postgres:no_port/lan",
            "postgres:kept",
            "hardening:confined/atomos-postgresql.service",
            "hardening:running/atomos-postgresql.service",
            // And the two apps of the database, each as its own account:
            // the writer's declared, the reader's the one systemd makes up
            // under its name, found by it while it runs (Q-232).
            "postgres:connects/notekeeper/notes",
            "postgres:writes/notekeeper/notes",
            "postgres:connects/noteseer/notes",
            "postgres:reads/noteseer/notes",
            "apps:given/notekeeper",
            "apps:given/noteseer",
            "apps:runs_as/noteseer",
            "apps:named/noteseer",
            "nss:installed",
            "nss:asked",
        ] {
            assert!(
                said.contains(&format!("\u{2713} {claim} [")),
                "{unlock}: {claim} did not hold:\n{said}"
            );
        }
        // And the operator's own tests, each asked once (Q-186).
        for test in KEPT_TESTS {
            assert!(
                said.contains(&format!("\u{2713} tests:{test} [")),
                "{unlock}: tests:{test} did not hold:\n{said}"
            );
        }
        // The operator's vault gained the machine's passphrase, the first
        // time it was built, and nothing else; the machine's own is beside
        // its keys.
        assert_ne!(std::fs::read(&vault).expect("the vault"), before);
        let listed = atomos_typed(
            &["vault".as_ref(), "list".as_ref(), project.as_os_str()],
            &[],
        );
        assert!(
            listed.contains("passphrase_kept") && listed.contains("Entries  1"),
            "{unlock}: {listed}"
        );
        assert!(
            !said.contains(PASSPHRASE),
            "{unlock}: the passphrase was said"
        );
    }
}

/// A machine that dials its provider (Q-157).
const DIALING_CONFIGURATION: &str = "tests/fixtures/dialing.atomos.yaml";

#[test]
fn a_machine_dials_again_when_its_provider_hangs_up_or_its_line_dies() {
    // Q-157's ugly cases on a booted machine: a provider that asks for CHAP,
    // hangs up, and whose line goes dead and comes back. Each time the
    // machine dials again, and each session after the first has the next
    // address, as a provider's do.
    let at = workspace("dials-again");
    let configuration = as_a_project(
        &at,
        &std::fs::read_to_string(DIALING_CONFIGURATION).expect("the fixture"),
    );
    let named = configuration.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), named],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), named, "isp".as_ref()],
        &[PASSPHRASE, "the ISP's password"],
    );
    // A machine of a project whose vault its hypervisor opens: built with
    // the project's passphrase, its own vault opened by its own.
    let disk = built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = revealed(&at, "passphrase_dialing");
    let file = at.join("dialing.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let provider = its_provider(&at, Proof::Chap);
    let _machine = Machine::boot_disk_credited(
        &Firmware::find(),
        tested(&file, &started_from(&at)),
        &at,
        2048,
        &[Card {
            netdev: provider.netdev(),
            ..VAULTED_CARD
        }],
        &[("atomos.vault", own.as_str())],
    );
    let session = |address: &str| format!("IPCP up, the machine at {address}");
    provider_saw(&provider, &session("203.0.113.2"), Duration::from_mins(4));
    assert!(
        provider.seen().contains(&"CHAP accepted".to_owned()),
        "it proved who it is by CHAP: {:?}",
        provider.seen()
    );

    // Hung up: dialed again at once, and handed the next address.
    provider.hang_up();
    provider_saw(&provider, &session("203.0.113.3"), Duration::from_mins(2));

    // A dead line: noticed by the machine within its keepalive's half a
    // minute -- without one it never was -- which goes looking for a
    // provider again, and once the line is back, dials it.
    provider.go_silent();
    provider_saw(&provider, "unanswered: PADI", Duration::from_mins(2));
    provider.speak_again();
    provider_saw(&provider, &session("203.0.113.4"), Duration::from_mins(2));
}

/// Wait until the provider saw `step`, or fail with what it saw.
fn provider_saw(provider: &Concentrator, step: &str, patience: Duration) {
    let started = std::time::Instant::now();
    while !provider.seen().iter().any(|seen| seen == step) {
        assert!(
            started.elapsed() < patience,
            "the provider did not see {step:?} within {patience:?}: {:?}",
            provider.seen()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
fn atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials() {
    // Q-157 from the command line: the provider in front of the uplink is
    // the test's, letting in the account the image's world names with the
    // password its vault holds -- read from the test's copy of it -- and the
    // prober is the world beyond it. Every claim the machine makes holds,
    // from inside and from beyond its provider.
    let at = workspace("atomos-test-provider");
    let configuration = as_a_project(
        &at,
        &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(DIALING_CONFIGURATION))
            .expect("the fixture"),
    );
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), configuration.as_os_str()],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            configuration.as_os_str(),
            "isp".as_ref(),
        ],
        &[PASSPHRASE, "the ISP's password"],
    );
    // Not disturbed: the provider hanging up on a dead line is the vaulted
    // machine's disturbance, and this test is about the provider standing.
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(
        said.contains("from inside, by its daemon, and from its 1 networks"),
        "{said}"
    );
    // And booted again to break each, the provider in front of it again:
    // the session taken down fails its claims, and is dialed again.
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Not asked  0"), "{said}");
    // The session up with what the vault holds; asked from beyond the
    // provider once it is; and the machine told to ask names of the name
    // server the provider handed out.
    for claim in [
        "networks:pppoe_session/uplink",
        "ssh:closed/uplink",
        "dns:the_machine_is_told_where_to_ask",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    assert!(
        !said.contains("the ISP's password") && !said.contains(PASSPHRASE),
        "a secret was said"
    );
}

/// A machine that runs a container and a pod, each a site.
const BOXES_CONFIGURATION: &str = "tests/fixtures/boxes.atomos.yaml";

/// What the containers' router is claimed to do and was answered as doing.
const BOXES_HELD: &[&str] = &[
    "containers:runs/whoami",
    "containers:baked/whoami",
    // Each root read-only (Q-261).
    "containers:read_only/whoami",
    "containers:read_only/wikiweb",
    "containers:read_only/echo",
    "containers:address/whoami",
    "containers:resolver/whoami",
    "containers:ids/whoami",
    "containers:runs/wikiweb",
    "containers:in_pod/wikiweb",
    "containers:ids/wikiweb",
    "pods:runs/wiki",
    "containers:address/wiki",
    "containers:bridge/pods",
    "containers:fetched_nothing",
    "containers:no_dhcp_proxy",
    "containers:known_as/whoami",
    "containers:given/whoami",
    "postgres:connects/whoami/notes",
    "postgres:writes/whoami/notes",
    "containers:known_as/wikiweb",
    "containers:given/wikiweb",
    "postgres:connects/wikiweb/notes",
    "postgres:reads/wikiweb/notes",
    // And the office's client of the database (Q-264): TLS 1.3 alone, by a
    // certificate alone, the server audited from the office over its direct
    // TLS, a stranger refused there, and the client's role given what it
    // reads.
    "postgres:tls_only",
    "postgres:certificate_only",
    "postgres:audited/office",
    "postgres:strangers_refused/office",
    "postgres:reached/reporting/office",
    "postgres:reads/reporting/notes",
    "postgres:no_port/wan",
    "containers:reachable/whoami/from/office",
    "containers:runs/echo",
    "containers:reachable/echo/from/wan",
    "containers:closed/whoami/from/wan",
    "containers:reachable/wiki/from/office",
    "sites:serves/whoami",
    "sites:serves/wiki",
    "hardening:confined/whoami.service",
    "hardening:confined/wikiweb.service",
    "hardening:confined/wiki-pod.service",
    "tests:the-page",
    "tests:the-site-quick",
    "tests:the-pod-s-page",
    // From the containers' network to the internet and to nothing else of
    // the machine's, asked by the machine's daemon from the test's device
    // there -- and nothing into it, asked by the prober of that device.
    "firewall:routes/pods->wan",
    "firewall:closed/pods->office",
    "firewall:closed/wan->pods",
    "firewall:closed/office->pods",
];

/// That `atomos test` said each of `claims` was left out by `selector`, and
/// asked none of them -- or, in the release tier, which leaves nothing out,
/// that it asked each and each held.
fn left_out(said: &str, selector: &str, claims: &[&str]) {
    if release_tier() {
        for claim in claims {
            assert!(
                said.contains(&format!("\u{2713} {claim} [")),
                "{claim} was not answered:\n{said}"
            );
        }
        return;
    }
    for claim in claims {
        assert!(
            said.contains(claim) && said.contains(&format!("left out: --leave-out {selector}")),
            "{claim} was not left out:\n{said}"
        );
        assert!(
            !said.contains(&format!("\u{2713} {claim} [")),
            "{claim} was asked:\n{said}"
        );
    }
}

#[test]
fn a_machine_runs_its_containers_from_the_images_its_build_baked() {
    // Q-142, Q-218, Q-259: the image fetched by the build and baked in, root's
    // Podman running it in each container's own range of ids, under the
    // drop-in the build lays over each unit Podman's generator makes; each a
    // site the office reaches through Caddy. Every claim asked, then broken
    // and mended.
    let at = workspace("atomos-test-boxes");
    let configuration = as_a_project(
        &at,
        &std::fs::read_to_string(BOXES_CONFIGURATION).expect("the fixture"),
    );
    let named = configuration.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), named],
        &[PASSPHRASE, PASSPHRASE],
    );
    // The internal CA's root, which each site is served from.
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), named], &[PASSPHRASE]);
    // The microcode's claims, which the machine answers itself and every
    // other test asks: left out of what its own daemon asks.
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disk",
            "--leave-out",
            "base:microcode/",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    for claim in [
        "sites:audited/whoami/from/office",
        "sites:audited/wiki/from/office",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    left_out(
        &said,
        "base:microcode/",
        &["base:microcode/intel", "base:microcode/amd"],
    );
    for claim in BOXES_HELD {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} was not answered:\n{said}"
        );
    }
    // And the build says what the images cost the machine: their share of
    // the root, which it holds in memory -- in the summary of the build the
    // test made, which `atomos test` says as `atomos build` does.
    let containers = report_line(&said, "Containers");
    assert!(
        containers.starts_with("1 image, ") && containers.ends_with(" held in memory"),
        "{containers}"
    );
    let share = containers
        .split_once('(')
        .and_then(|(_, inside)| inside.split_once(" bytes)"))
        .and_then(|(bytes, _)| bytes.parse::<u64>().ok())
        .expect("a size in bytes");
    let root = bytes_in(report_line(&said, "Root filesystem"));
    assert!(share > 0 && share < root, "{share} of {root}");
}

#[test]
fn every_claim_the_flagship_makes_fails_when_broken() {
    // Q-230: the flagship example booted once with `atomos.break`. Every
    // claim that held is broken, asked again -- it must fail -- mended, and
    // asked a third time -- it must hold again. None may hold while broken,
    // none be left unmended, and none be without a breaker: a claim its
    // module says is unbreakable says why.
    let at = workspace("breaking");
    build_the_image(&at);
    let fitted = atomos_engine::deliver::tested(
        &std::fs::read(output(&at, "efi")).expect("the UKI"),
        &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        atomos_engine::deliver::TestParts {
            shadow: None,
            breaking: true,
            short: false,
            aired: &[],
        },
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), &fitted).expect("a writable ESP");
    let machine = Machine::boot(&Firmware::find(), &at.join("esp"), &at);
    let said = plain(&machine.until(&["TESTD broken summary"], Duration::from_mins(15)));
    broke_as_it_should(&said);
}

/// That a machine booted to break what it claims (Q-230) said so of each, and
/// as it should: none held while broken, none was left unmended, and none
/// was without a breaker -- a claim its module says is unbreakable says why.
fn broke_as_it_should(said: &str) {
    // Once each: the journal says on the console again what the daemon said.
    let lines: Vec<&str> = reported(said)
        .into_iter()
        .filter(|line| line.starts_with("TESTD broken "))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("TESTD broken summary ")),
        "the breaking run did not end:\n{}",
        tail(said)
    );
    // For whoever runs it by hand, with --nocapture: what was broken how.
    println!("{}", lines.join("\n"));
    let wrong: Vec<&&str> = lines
        .iter()
        .filter(|line| {
            line.starts_with("TESTD broken held ") || line.starts_with("TESTD broken unmended ")
        })
        .collect();
    let unbroken: Vec<&&str> = lines
        .iter()
        .filter(|line| {
            line.starts_with("TESTD broken none ") && line.contains("\tno breaker for a ")
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} claim(s) held while broken, or were not mended:\n{}\nall of it:\n{}",
        wrong.len(),
        wrong
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n"),
        lines.join("\n")
    );
    assert!(
        unbroken.is_empty(),
        "claims without a breaker, or a reason why none:\n{}",
        unbroken
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

// --- the pairwise variants ---------------------------------------------------

/// The image the variants' containers run, pinned as the containers'
/// acceptance test pins it.
const WHOAMI: &str = "docker.io/traefik/whoami@sha256:\
                      1699d99cb4b9acc17f74ca670b3d8d0b7ba27c948b3445f0593b58ebece92f04";

/// How many variants the release tier boots at once, each a machine and its
/// prober, beside the acceptance tests the stage runs at once.
const VARIANTS_AT_ONCE: usize = 2;

/// What a variant's vault holds for each secret it references: base64, as
/// a TSIG key is written, and long enough for a WLAN's passphrase.
const A_SECRET: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// Why `atomos test` cannot boot a configuration, where it cannot: a vault
/// a TPM opens is not opened at boot until the installer that seals it is
/// built, so the machine has none of its networks' secrets -- a provider's
/// password, an access point's passphrase, a `WireGuard` network's key -- and
/// the test stands for nothing it could reach without them anyway.
fn unbootable(config: &atomos_config::Config) -> Option<&'static str> {
    let sealed = config
        .vault
        .as_ref()
        .is_some_and(|vault| !vault.value.unlock.value.opens_at_boot());
    let secret = !config.wireguard.is_empty()
        || config
            .networks
            .iter()
            .any(|network| network.pppoe.is_some() || network.wlan.is_some());
    (sealed && secret).then_some(
        "its networks' secrets are in a vault a TPM opens, which the installer seals and is \
         not built",
    )
}

/// The variants this run boots (round 14, A1), of those `atomos test` can:
/// every one in the release tier (Q-189); otherwise the one `ATOMOS_VARIANT`
/// names, to boot again one that failed, or one a day -- the day since the
/// epoch, of the variants there are -- so that a week of merges boots a
/// week's worth and a night boots them all.
fn to_boot(
    variants: Vec<(atomos_testkit::variants::Variant, String)>,
) -> Vec<(atomos_testkit::variants::Variant, String)> {
    use std::io::Write as _;
    let bootable: Vec<_> = variants
        .into_iter()
        .filter(|(variant, name)| {
            let config = atomos_config::parse("variant.yaml", &variant.source)
                .unwrap_or_else(|error| panic!("{}: {error}", variant.levels));
            let Some(why) = unbootable(&config) else {
                return true;
            };
            // The line the effect stage reports as a skip -- written past the
            // test harness, which keeps what a test prints to itself unless
            // the test fails, and on a line of its own, as the harness may
            // have begun one with the test's name.
            let _ = writeln!(std::io::stdout(), "\nskipped: {name}: {why}");
            false
        })
        .collect();
    if release_tier() {
        return bootable;
    }
    if let Some(named) = std::env::var_os("ATOMOS_VARIANT") {
        let named = named.to_string_lossy().into_owned();
        let found: Vec<_> = bootable
            .into_iter()
            .filter(|(_, name)| *name == named)
            .collect();
        assert!(
            !found.is_empty(),
            "ATOMOS_VARIANT={named}: no such variant to boot"
        );
        return found;
    }
    let day = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 86_400);
    let index = usize::try_from(day).unwrap_or(0) % bootable.len();
    bootable.into_iter().skip(index).take(1).collect()
}

#[test]
fn a_pairwise_variant_holds_every_claim_it_makes() {
    // Round 14's A1: the schema's blocks a factor each, in rows that hold
    // every pair of levels of every two -- each a configuration a build
    // takes, which the modules' tests build in process. Booted here as
    // `atomos test` boots a configuration, its claims asked from inside and
    // from every network: one a merge, a different one each day, and every
    // one in the release tier, disturbed besides. What `atomos test` cannot
    // boot yet says why.
    let at = workspace("variants");
    let named: Vec<_> = atomos_testkit::variants::rows()
        .into_iter()
        .map(|variant| {
            let name = variant
                .source
                .lines()
                .next()
                .and_then(|line| line.strip_prefix("name: "))
                .expect("a variant names itself first")
                .to_owned();
            (variant, name)
        })
        .collect();
    let chosen = to_boot(named);
    assert!(!chosen.is_empty(), "no variant to boot");
    let queue = std::sync::Mutex::new(chosen.into_iter());
    let failed = std::sync::Mutex::new(Vec::new());
    let at_once = if release_tier() { VARIANTS_AT_ONCE } else { 1 };
    std::thread::scope(|scope| {
        for _ in 0..at_once {
            scope.spawn(|| {
                loop {
                    let next = queue.lock().expect("nothing else holds it").next();
                    let Some((variant, name)) = next else {
                        break;
                    };
                    if let Err(why) = booted(&at, &variant, &name) {
                        failed.lock().expect("nothing else holds it").push(why);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().expect("nothing else holds it");
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

/// `variant` written beside a vault holding what it references, and tested:
/// what was wrong, where something was.
fn booted(
    at: &Path,
    variant: &atomos_testkit::variants::Variant,
    name: &str,
) -> Result<(), String> {
    let source = variant
        .source
        .replace(atomos_testkit::variants::CONTAINER_IMAGE, WHOAMI);
    let directory = at.join(name);
    std::fs::create_dir_all(&directory).expect("a directory for the variant");
    let configuration = as_a_project(&directory, &source);
    let config = atomos_config::parse(&configuration.to_string_lossy(), &source)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    if config.vault.is_some() {
        let named = configuration.as_os_str();
        atomos_typed(
            &["vault".as_ref(), "init".as_ref(), named],
            &[PASSPHRASE, PASSPHRASE],
        );
        let entries: std::collections::BTreeSet<String> = config
            .references()
            .iter()
            .map(|reference| reference.entry.to_string())
            .collect();
        for entry in &entries {
            if entry == atomos_config::schema::vault::CA_ROOT {
                atomos_typed(&["vault".as_ref(), "ca".as_ref(), named], &[PASSPHRASE]);
            } else if let Some(network) = entry.strip_prefix("wireguard_") {
                atomos_typed(
                    &[
                        "vault".as_ref(),
                        "wireguard".as_ref(),
                        named,
                        network.as_ref(),
                    ],
                    &[PASSPHRASE],
                );
            } else {
                atomos_typed(
                    &["vault".as_ref(), "set".as_ref(), named, entry.as_ref()],
                    &[PASSPHRASE, A_SECRET],
                );
            }
        }
    }
    let (said, passed) = atomos_test_told(
        &configuration,
        at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    if passed {
        let _ = std::fs::remove_dir_all(&directory);
        return Ok(());
    }
    // Every claim that failed, which the end of what it said may not hold.
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.trim_start().starts_with('\u{2717}'))
        .collect();
    Err(format!(
        "{name} ({}) did not hold every claim -- ATOMOS_VARIANT={name} boots it again:\n{}\n\
         ...\n{}",
        variant.levels,
        failed.join("\n"),
        tail(&said)
    ))
}

/// A project of two machines on one network, a router and a desk (round 15,
/// docs/planning/the-project-test-world.md).
const NEIGHBOURS: &str = "tests/fixtures/neighbours";

#[test]
fn atomos_test_boots_a_project_s_machines_beside_each_other() {
    // Each machine of the project built once, and each tested with the other
    // booted beside it, a switch on the network they share: the router serves
    // the desk and the prober, and the desk -- tested with the router beside
    // it -- takes its address from the router, where the prober takes its
    // own, and is found by the prober by its name, which the router's
    // resolver answers. Every claim holds on both, the prober's from the
    // network among them, and every disturbance passes.
    let at = workspace("atomos-test-project");
    let project = at.join("neighbours");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        std::fs::copy(Path::new(NEIGHBOURS).join(file), project.join(file)).expect("the fixture");
    }
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &["--leave-out", "breaking", "--leave-out", "disk"],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(said.matches("Disturbing passed").count(), 2, "{said}");
    for (claim, times) in [
        // Asked of each from the network, by the prober across the switch.
        ("ssh:closed/lan", 2),
        ("firewall:answers/lan", 2),
        // The router's DHCP, which served the desk.
        ("networks:served/lan", 1),
        // The desk's address, which the router handed it.
        ("networks:serves_nothing/lan", 1),
        // And its name, which the router answers with that address, asked
        // on the desk of the router alone.
        ("networks:named/lan", 1),
        // The project's own test of the router, asked from the network.
        ("tests:no-telnet-on-lan", 1),
    ] {
        assert_eq!(
            held_when_first_told(&said, claim),
            times,
            "{claim}:\n{said}"
        );
    }
}

/// A desk behind a router that goes out by an uplink (round 15,
/// docs/planning/the-project-test-world.md).
const BEHIND: &str = "tests/fixtures/behind";

#[test]
fn a_desk_keeps_its_clock_through_the_router_it_goes_out_by() {
    // The world behind a router: in the desk's test, the router booted
    // beside it goes out by its uplink, on which the prober stands as the
    // world -- the router's resolvers and the clocks the desk keeps time
    // from among it -- so that the desk's names and its clock are asked
    // through the router, as a desk's are. Every claim holds on both: the
    // desk's clock synchronised over NTS, which it reached only through the
    // router, and the router's own, through the prober as its world. A merge
    // leaves out what is done to the machines once their claims held, which
    // the other tests of a router and a desk do (Q-189); the release tier does
    // it here as well.
    let at = workspace("atomos-test-behind");
    let project = at.join("behind");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        std::fs::copy(Path::new(BEHIND).join(file), project.join(file)).expect("the fixture");
    }
    // The router's clock is served over NTS from the instance's CA (Q-263).
    let vault = project.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), vault],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), vault], &[PASSPHRASE]);
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(
        held_when_first_told(&said, "time:synchronised"),
        2,
        "both clocks, the desk's through the router:\n{said}"
    );
    // And the desk asks the router's own clock first, over NTS, by its name
    // on the network -- a source chrony can use (Q-243).
    for claim in ["time:router/lan", "time:router_reached/lan", "time:nts/lan"] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    assert_eq!(
        held_when_first_told(&said, "networks:public/lan"),
        1,
        "the desk's way out, the router's network:\n{said}"
    );
}

/// A desk that reaches a site the router serves with a certificate of the
/// instance's own CA (round 15, docs/planning/the-project-test-world.md).
const REACHED: &str = "tests/fixtures/reached";

#[test]
fn a_desk_reaches_the_router_s_site_by_its_name_trusting_the_instance_s_root() {
    // The claims between machines: one machine of a project tested -- the
    // desk, named by its file -- and the other booted beside it, as the
    // project's test boots it. The router opens its vault, the keyring
    // issues Caddy the wiki's certificate from the instance's CA, and the
    // router's resolver answers the wiki's name on the network it runs; the
    // desk, which trusts the root its build was given, connects to the wiki
    // by that name and verifies the certificate it is shown.
    let at = workspace("atomos-test-reached");
    let project = at.join("reached");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        std::fs::copy(Path::new(REACHED).join(file), project.join(file)).expect("the fixture");
    }
    let vault = project.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), vault],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), vault], &[PASSPHRASE]);
    // The project's passphrase asked once, for both builds.
    let (said, passed) = atomos_test_told(
        &project.join("desk.atomos.yaml"),
        &at,
        &["--yes", "--leave-out", "breaking", "--leave-out", "disk"],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(
        said.matches("Test passed").count(),
        1,
        "the desk's alone:\n{said}"
    );
    assert_eq!(
        held_when_first_told(&said, "sites:reaches/wiki.lab.example.com"),
        1,
        "the desk reached the router's wiki:\n{said}"
    );
    // And the desk's name, which the router answers with its lease; and the
    // project's tests the desk asks of the router.
    for claim in [
        "trust:root_installed",
        "trust:root_trusted",
        "networks:named/lan",
        "tests:router-serves-https",
        "tests:wiki-is-trusted",
        "tests:wiki-answers",
        "tests:router-is-named",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

/// Two sites' routers joined by a link between them (round 15, Q-274).
const LINKED: &str = "tests/fixtures/linked";

/// The machine `atomos install` writes onto its disk (V4).
const INSTALLED: &str = "tests/fixtures/installed";

#[test]
fn atomos_install_writes_a_machine_onto_its_disk_and_the_disk_boots() {
    // V4, the installer's command-line path (docs/planning/the-installer.md's
    // 5a): the machine built bound to its settings, its pool's disk -- a file
    // of eight gibibytes standing for it, named by its serial -- written as
    // a disk of its own, and booted as `atomos test` boots a disk image:
    // every claim holds on what was installed.
    let at = workspace("atomos-install");
    let project = at.join("box");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in ["atomos.project.yaml", "box.atomos.yaml", "settings.yaml"] {
        std::fs::copy(Path::new(INSTALLED).join(file), project.join(file)).expect("the fixture");
    }
    shared_with_every_test(&at.join("cache"));
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(8 << 30))
        .expect("a disk of eight gibibytes");
    let named = format!("TEST-DISK-1={}", disk.display());
    let said = atomos_typed(
        &[
            "install".as_ref(),
            project.join("box.atomos.yaml").as_os_str(),
            "--settings".as_ref(),
            project.join("settings.yaml").as_os_str(),
            "--disk".as_ref(),
            named.as_ref(),
            "--cache".as_ref(),
            at.join("cache").as_os_str(),
            "--init".as_ref(),
            shipped("atomos-init").as_os_str(),
            "--keyring".as_ref(),
            shipped("atomos-keyring").as_os_str(),
            "--dyndns".as_ref(),
            shipped("atomos-dyndns").as_os_str(),
        ],
        &[],
    );
    assert!(said.contains("Installed"), "{said}");
    assert!(said.contains("Read every disk back"), "{said}");
    // What was installed is what the firmware starts: the UKI on the disk's
    // ESP, the machine's ID beside it.
    let read = atomos_image::read::image(&disk).expect("a disk image with a UKI");
    assert_eq!(read.format, atomos_image::read::Format::Raw);
    let (said, passed) = atomos_test_told(
        &disk,
        &at,
        &[
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
}

#[test]
fn a_router_lives_a_day_and_a_half_on_the_virtual_clock_and_every_claim_holds() {
    // The long run (Q-266, docs/planning/the-long-run.md), a test of ageing
    // in the nightly tier alone (P3): the router of the reached fixture, which issues its site's
    // certificate from the instance's CA, on the virtual clock with its
    // periods short -- its intermediate an hour long -- left to itself for
    // three quarters of an hour of the host's, a day and a half and more of
    // its own, and asked every claim again: each intermediate renewed and
    // handed to Caddy, which serves it, and nothing else moved.
    if !nightly_tier() {
        println!(
            "\nskipped: the long run is the nightly tier's: an hour of the night, the machine's \
             processor emulated"
        );
        return;
    }
    let at = workspace("atomos-test-long-run");
    let project = at.join("reached");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        std::fs::copy(Path::new(REACHED).join(file), project.join(file)).expect("the fixture");
    }
    let vault = project.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), vault],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), vault], &[PASSPHRASE]);
    // Time alone: every other disturbance and the breaking run are the
    // other tests', on the real clock.
    let mut arguments = vec!["--yes", "--leave-out", "breaking"];
    for left in ["cables", "dhcp", "dns", "disk", "reset", "reboot"] {
        arguments.extend(["--leave-out", left]);
    }
    let (said, passed) = atomos_test_run(
        &project.join("router.atomos.yaml"),
        &at,
        (&arguments, &[PASSPHRASE]),
        "virtual",
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    assert!(
        said.contains("a day and a half of its own passed"),
        "{said}"
    );
}
#[test]
fn two_sites_are_linked_and_the_link_carries_each_to_the_other() {
    // A link between sites, its two ends booted: Berlin's router tested,
    // Hamburg's beside it, the prober each one's provider and the internet
    // between them. Both ends' keys are made into the project's vault at
    // once; Berlin dials Hamburg at its fixed address, beside the router its
    // provider named, keeps the way open, and the link carries both ways --
    // Hamburg answers Berlin's echo through it, from Berlin's address there.
    // A merge leaves out what is done to the machine once its claims held,
    // which the router's and the desk's own tests do (Q-189); the release tier
    // does it beside the link.
    let at = workspace("atomos-test-linked");
    let project = at.join("linked");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "gw-berlin.atomos.yaml",
        "gw-hamburg.atomos.yaml",
    ] {
        std::fs::copy(Path::new(LINKED).join(file), project.join(file)).expect("the fixture");
    }
    let vault = project.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), vault],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "wireguard".as_ref(),
            vault,
            "ber-ham".as_ref(),
        ],
        &[PASSPHRASE],
    );
    let (said, passed) = atomos_test_told(
        &project.join("gw-berlin.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in [
        "links:listens/ber-ham",
        "links:keyed/ber-ham",
        "links:peer/ber-ham",
        "links:routed/ber-ham",
        "links:loose/ber-ham",
        "links:carries/ber-ham",
        "vault:holds/wireguard_ber-ham_gw-berlin",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

/// A class of desks on a router's network (round 15,
/// docs/planning/the-project-test-world.md)./// A class of desks on a router's network (round 15,
/// docs/planning/the-project-test-world.md).
const SAMPLED: &str = "tests/fixtures/sampled";

#[test]
fn a_class_is_tested_as_two_devices_that_keep_out_of_each_other_s_way() {
    // A class as a sample of two: a desk of the class tested by its file,
    // the router booted beside it, and another desk of the same image booted
    // before it. Each names itself at boot from its machine ID (Q-273), and
    // the router hands each an address and answers each by the name its
    // lease carries. The prober finds both by their cards and asks the
    // router the name of each address: two names, and neither missing --
    // a name both had would be the last lease's, and the other desk's
    // address would be answered by none, whichever asked first.
    let at = workspace("atomos-test-sampled");
    let project = at.join("sampled");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
    ] {
        std::fs::copy(Path::new(SAMPLED).join(file), project.join(file)).expect("the fixture");
    }
    let (said, passed) = atomos_test_told(
        &project.join("desk.atomos.yaml"),
        &at,
        &["--leave-out", "breaking"],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(
        said.matches("Test passed").count(),
        1,
        "the desk's alone:\n{said}"
    );
    assert!(
        !said.contains("one device of the class is booted, not two"),
        "both desks were booted:\n{said}"
    );
    for claim in [
        // Its name, of its class's and its machine ID.
        "system:hostname/live",
        // That name answered with its own address by the router, the other
        // desk beside it.
        "networks:named/lan",
        // And the two desks told apart by the router, asked from the
        // network.
        "networks:apart/lan",
        // And from the network, by the prober, which found it by its card.
        "ssh:closed/lan",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}
