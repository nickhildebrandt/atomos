// SPDX-License-Identifier: Apache-2.0

//! The image built as the operator builds it: `atomos build` run on a
//! configuration, the image and its disk, and the programs that ship.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::Network;
use atomos_test_image::fitting::{ExclusiveModule, Laid, Observer};
use atomos_testkit::evidence::{Phase, phase};
use atomos_testkit::qemu::Firmware;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::atomos_test::{its_steps_are_shared, shared_with_every_test, steps_of_the_run};
use super::record::{
    every_file_is_the_one_the_record_names, the_build_said_what_it_built,
    the_findings_report_holds_what_the_record_keeps, the_record_is_of_this_build,
    the_sbom_is_the_records,
};
use crate::common::released;

/// The boot image's initramfs holds no shell: no program but atomos-init
/// and the loader and libraries it names, and those they name in turn (class
/// S, STD-SEC-47 as worded since D-20261224-1352, CONTRIBUTING §15.3; reason:
/// a shell in the initramfs is root at the console without a credential, on
/// every machine whatever its configuration). Read of `uki`, the image a
/// build wrote, where Debian's loader and C library are programs by their
/// entry, as no stand-in of the engine's tests is. Technique: every member
/// of the archive partitioned into the init, what it names, and the rest;
/// oracle: the owner's words, "the old shell goes and nothing is added".
pub(crate) fn the_boot_image_holds_no_shell(uki: &[u8]) {
    let archive = atomos_image::uki::carried(uki, atomos_image::uki::Section::Initrd)
        .expect("an initramfs in the image");
    let members = newc_members(archive);
    let file_name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_owned();
    // What the init names, and what that names, by the file's name as the
    // loader finds it -- the archive's links to the same file are text.
    let mut named = std::collections::BTreeSet::new();
    let mut reading = vec!["init".to_owned()];
    while let Some(path) = reading.pop() {
        let Some((_, bytes)) = members.iter().find(|(name, _)| *name == path) else {
            continue;
        };
        let Ok(program) = atomos_elf::read(bytes) else {
            continue;
        };
        for name in program
            .interpreter
            .iter()
            .map(|loader| file_name(loader))
            .chain(program.needed)
        {
            if named.insert(name.clone()) {
                reading.extend(
                    members
                        .iter()
                        .filter(|(member, _)| file_name(member) == name)
                        .map(|(member, _)| member.clone()),
                );
            }
        }
    }
    // The init is linked against Debian's C library (decision 0039).
    assert!(
        named.contains("libc.so.6"),
        "the init names no C library: {named:?}"
    );
    let programs: Vec<&str> = members
        .iter()
        .filter(|(name, bytes)| {
            starts_as_a_program(bytes) && name != "init" && !named.contains(&file_name(name))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        programs.is_empty(),
        "the boot image carries programs beside atomos-init and what it names: {programs:?}"
    );
}

/// Every member of the uncompressed newc archives laid end to end in
/// `archive` (`cpio(5)`, "New ASCII Format"), as the kernel unpacks them:
/// its name and its bytes.
pub(crate) fn newc_members(archive: &[u8]) -> Vec<(String, &[u8])> {
    let mut members = Vec::new();
    let mut at = 0;
    while archive.get(at..at + 6) == Some(&b"070701"[..]) {
        let field = |index: usize| {
            let start = at + 6 + index * 8;
            usize::from_str_radix(
                std::str::from_utf8(&archive[start..start + 8]).expect("hex"),
                16,
            )
            .expect("a number")
        };
        let (size, name_size) = (field(6), field(11));
        let name_at = at + 110;
        let name = String::from_utf8_lossy(&archive[name_at..name_at + name_size - 1]).into_owned();
        let data_at = (name_at + name_size).div_ceil(4) * 4;
        at = (data_at + size).div_ceil(4) * 4;
        if name == "TRAILER!!!" {
            // The next archive of the ones laid end to end -- the early
            // one of the processor's microcode first -- past its padding.
            while archive.get(at) == Some(&0) {
                at += 1;
            }
        } else {
            members.push((name, &archive[data_at..data_at + size]));
        }
    }
    members
}

/// Whether `bytes` are a program a person could start, as the engine's
/// tests tell one (`deliver.rs`, `starts_as_a_program`): a script, or an ELF
/// executable -- of a fixed address, naming a loader, or a shared object
/// with an entry, as a static PIE shell is and the C library's loader is.
fn starts_as_a_program(bytes: &[u8]) -> bool {
    let kind = bytes.get(16..18);
    let entered = kind == Some(&3u16.to_le_bytes()[..])
        && bytes
            .get(24..32)
            .is_some_and(|entry| entry.iter().any(|&byte| byte != 0));
    bytes.starts_with(b"#!")
        || (bytes.starts_with(b"\x7fELF")
            && (kind == Some(&2u16.to_le_bytes()[..])
                || entered
                || atomos_elf::read(bytes).is_ok_and(|program| program.interpreter.is_some())))
}

/// The flagship example: two networks, a firewall with a route, an account,
/// SSH, and a clock. If anything in this project does not survive
/// contact with a real kernel, it is in here.
pub(crate) const CONFIGURATION: &str = "../../examples/office/gw01.atomos.yaml";

/// The flagship example's project, [`CONFIGURATION`]'s directory: what a
/// test copies before it builds, and never writes into.
const FLAGSHIP: &str = "../../examples/office";

/// One of the programs that run on the target, built the way it ships: a
/// release build, linked dynamically against Debian's libraries (decision
/// 0039) -- in a measured run, built so for measuring
/// ([`atomos_testkit::measured::program`], which names one the effect stage
/// builds for no test).
///
/// Built by the `effect` stage before the tests run, not from inside one: a
/// `cargo build` nested in a `cargo test` waits on the outer run's lock on the
/// target directory.
pub(crate) fn shipped(program: &str) -> PathBuf {
    atomos_testkit::measured::program(program)
}

/// The flagship's project in `at` ([`flagship_in`]), its machines' files as
/// they ship, and each machine's settings file beside it as its operator
/// writes it, `atomos_example_operation::OFFICE_SETTINGS` -- the gateway's
/// `private`, `external` and `admin` and the file server's `private`, each
/// on a card of its own, by the PCI slot QEMU puts it in -- as an operator
/// binds a machine whose wiring is known when it is built (Q-052, Q-119):
/// `atomos test` of the gateway is given both, and each machine of the
/// project is bound by the one that names it (roadmap M3.198). Answers the
/// gateway's file and the `--settings` that give both files.
pub(crate) fn flagship_bound(at: &Path) -> (PathBuf, Vec<String>) {
    let gateway = flagship_in(at);
    let mut given = Vec::new();
    for settings in atomos_example_operation::OFFICE_SETTINGS {
        let file = at.join(settings.file);
        std::fs::write(&file, settings.text).expect("the machine's settings");
        given.extend(["--settings".to_owned(), file.display().to_string()]);
    }
    (gateway, given)
}

/// Build the flagship example as it ships, and the image made from it for a
/// test: its UKI. Built from a copy of its project in `at`
/// ([`flagship_in`]), and the checkout left as it was.
pub(crate) fn build_the_image(at: &Path) -> Vec<u8> {
    let image = build_from(at, &flagship_in(at).display().to_string());
    the_flagship_is_as_checked_out();
    image
}

/// What the flagship's file server raises once an administrator is
/// admitted, and why its tests build it anyway ([`flagship_in`]).
const FILES_BY_STICK: &[crate::common::administrator::Acknowledged] =
    &[crate::common::administrator::Acknowledged {
        warning: "updates-by-stick-alone",
        because: "the file server is on a network with a pool alone and keeps no vault, so \
                  versions reach it by its installer stick alone",
    }];

/// The flagship example's project copied into `at/office`, every file of
/// it, with its vault made as its operator makes it: an administrator
/// admitted, with the choices written that apply from the admission on
/// ([`super::vaulted::admitted`]), and the PPPoE password its gateway dials
/// with put in. Its
/// machine's vault opens by its TPM at boot, so that a build makes the
/// image's own vault from the project's, and asks the project's passphrase
/// for it. Answers its machine's file, which a build is given. A build
/// writes beside the project it reads -- its lock list, its keys, its
/// machine's vault -- and a test never writes into the source tree (stage 3
/// at 28ae9d3e found `examples/office/atomos.project.lock` left behind by a
/// test that built the example where it is).
pub(crate) fn flagship_in(at: &Path) -> PathBuf {
    the_flagship_is_as_checked_out();
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(FLAGSHIP);
    let files: Vec<String> = std::fs::read_dir(&project)
        .expect("the example's project")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            assert!(
                path.is_file(),
                "{} is no file, and a project of the examples is files alone",
                path.display()
            );
            path.file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    let copy = super::projects::with_its_vault(FLAGSHIP, &files, &at.join("office"));
    let gateway = copy.join(
        Path::new(CONFIGURATION)
            .file_name()
            .expect("the machine's file's name"),
    );
    // Its file server, which `atomos test` checks and starts beside it, takes
    // no pushed version once an administrator is there: it is on `private`
    // alone, whose pool hands an address to any device, and so on no network
    // an administrator pushes from -- and it keeps no vault, which its
    // receiver's key would come from at boot (decision 0098). The admission
    // writes `updates.reachable_from: []` for it, acknowledged as `atomos
    // validate` asks. The gateway needs no such answer: it is pushed to from
    // `admin`, the administrators' own network, which its file names.
    crate::common::administrator::acknowledging(&copy, "files.atomos.yaml", FILES_BY_STICK);
    super::vaulted::atomos_stored((copy.as_os_str(), "pppoe-isp"), "the ISP's password");
    gateway
}

/// How the machine of the file `source` opens its vault at boot, as its file
/// writes it: `None` where it writes no vault.
pub(crate) fn its_vault_opens(source: &Path) -> Option<atomos_config::schema::vault::Unlock> {
    let text =
        std::fs::read_to_string(source).unwrap_or_else(|why| panic!("{}: {why}", source.display()));
    atomos_config::project::image(&source.display().to_string(), &text)
        .unwrap_or_else(|why| panic!("{}: {why}", source.display()))
        .vault
        .map(|vault| vault.value.unlock.value)
}

/// What the flagship's machine, built in `at`, is handed for the test's
/// stand-in for atomos Setup, its TPM opening its vault (decision 0258):
/// the unlock key of the machine's own vault its build made, derived under
/// that vault's passphrase as Setup derives it ([`staged_unlock_key`]), kept
/// in a file of the test's own -- its path alone on QEMU's command line.
pub(crate) fn flagship_sealed(at: &Path) -> atomos_qemu::machine::Credential {
    let office = at.join("office");
    staged_unlock_key(
        &at.join("setup.credential"),
        &super::kept::machine_vault(&office, "gw01"),
        &super::kept::vault_secret(&office, "machines/gw01/passphrase"),
    )
}

/// What a machine's console said from its start after the test's stand-in
/// for atomos Setup sealed its vault once and started it again: the start
/// that is held to its claims. Its daemon's lines of that start are its
/// transcript's from a length taken before it began
/// ([`atomos_testkit::qemu::Transcript::since`]).
pub(crate) fn after_sealing(said: &str) -> &str {
    let installed = atomos_test_image::fitting::setup_installed();
    assert!(
        said.contains(&installed),
        "the stand-in for atomos Setup sealed nothing:\n{}",
        super::booted::tail(said)
    );
    super::slots::after_the_last(said, &installed)
}

/// That the checkout's flagship example holds nothing a build writes beside
/// a project: no `atomos.project.*` but the project's own file.
pub(crate) fn the_flagship_is_as_checked_out() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(FLAGSHIP);
    let written: Vec<String> = std::fs::read_dir(&project)
        .expect("the example's project")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("atomos.project.") && name != atomos_config::project::FILE)
        .collect();
    assert!(
        written.is_empty(),
        "{} holds what a build writes, which a test never leaves in the source tree: {}",
        project.display(),
        written.join(", ")
    );
}

/// `atomos build`: the program itself, from its arguments to the file and its
/// record, with the init a release puts beside it -- and the image made from
/// what it built for a test, by the engine's own function (Q-184).
pub(crate) fn build_from(at: &Path, configuration: &str) -> Vec<u8> {
    built(at, configuration, true, None)
}

/// [`build_from`] into a cache of its own alone, where the run shares its
/// steps all the same: every step runs ([`built_alone`]).
pub(crate) fn build_alone(at: &Path, configuration: &str) -> Vec<u8> {
    built_alone(at, configuration, true)
}

/// A wire between two machines, as QEMU is told of one end: a Unix socket in
/// `at`, which the machine that starts first listens on and the other
/// connects to. A file in the test's own directory, where a port on the
/// loopback is one a test running beside this one could take first.
pub(crate) fn wire(at: &Path, index: usize, listens: bool) -> Network {
    Network::Stream {
        socket: at.join(format!("wire{index}.sock")),
        listens,
    }
}

/// The file of one format, as the build named it after `--output`.
pub(crate) fn output(at: &Path, ending: &str) -> PathBuf {
    at.join(format!("image.{ending}"))
}

/// `path` as the system the build in `at` wrote holds it -- the squashfs
/// beside the UKI, for its slot (decision 0061), the one the machine
/// mounts -- read out of it by squashfs-tools.
pub(crate) fn read_out_of_the_system(at: &Path, path: &str) -> Vec<u8> {
    let out = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-cat"])
        .arg(output(at, "root.raw"))
        .arg(path.trim_start_matches('/'))
        .output()
        .expect("unsquashfs runs");
    assert!(
        out.status.success(),
        "{path}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// `atomos build`, as the image ships; and, for a test, the image made from it
/// for one -- what `atomos test` makes, made by the function it makes it with,
/// [`atomos_test_image::tested`] (Q-184): the UKI, or the test image.
/// What a machine here is started from: for a UKI, the test image's; for a
/// virtual machine, [`started_from`], an overlay of the disk as the
/// installer wrote it ([`its_raw_disk`]) that holds its ESP again around the
/// test image's UKI.
///
/// The harness boots what it builds itself, rather than through `atomos
/// test`: what it asks of a machine -- a passphrase on the serial line, a
/// credential from the hypervisor, a provider on a wire -- is more than a
/// test of an image asks.
///
/// A machine of a project that admits an administrator is built with the
/// administrator's passphrase typed ([`passphrase_typed`]): its manifest is
/// signed as it is built.
pub(crate) fn built(
    at: &Path,
    configuration: &str,
    test: bool,
    settings: Option<&Path>,
) -> Vec<u8> {
    built_answering(at, configuration, (test, settings), &[])
}

/// [`built`] into a cache of its own alone, and `test` as [`built`] says:
/// never the run's share of steps, tables and blocks, which the tests of
/// the run share otherwise ([`steps_of_the_run`]) -- every step of it runs
/// and every table and block is made, as a build that is to be compared
/// with another, or that holds its first build to have run its steps,
/// needs (D-20261229-1656, D-20261230-1927-17).
pub(crate) fn built_alone(at: &Path, configuration: &str, test: bool) -> Vec<u8> {
    built_by(
        atomos_build(at, configuration, None),
        (at, configuration),
        test,
        passphrase_typed(configuration, &[]),
    )
}

/// [`built`], from the record `record` of an earlier build
/// (`--from-record`, Q-328): its inputs and no others -- the archive's
/// answer that build was given among them, whatever Debian published since
/// -- and `test` as [`built`] says.
pub(crate) fn built_from_record(
    at: &Path,
    configuration: &str,
    test: bool,
    record: &Path,
) -> Vec<u8> {
    built_by(
        atomos_build(at, configuration, None).args(["--from-record".as_ref(), record.as_os_str()]),
        (at, configuration),
        test,
        passphrase_typed(configuration, &[]),
    )
}

/// [`built`], with `typed` on standard input, a line each, under `--yes`:
/// the project's vault's passphrase, for a machine of a project whose vault
/// opens at boot.
pub(crate) fn built_answering(
    at: &Path,
    configuration: &str,
    (test, settings): (bool, Option<&Path>),
    typed: &[&str],
) -> Vec<u8> {
    steps_of_the_run(&at.join("cache"));
    built_by(
        atomos_build(at, configuration, settings),
        (at, configuration),
        test,
        passphrase_typed(configuration, typed),
    )
}

/// [`build_from`], for the one machine these settings describe (Q-052):
/// a kiosk on a graphical display among them, whose compositor is the
/// atomos Desktop's and the one part of it the image carries (M22.15),
/// which the build reads where the effect stage lays it beside the
/// programs ([`released::programs`]).
pub(crate) fn built_for(at: &Path, configuration: &str, settings: &str) -> Vec<u8> {
    let file = at.join("machine.settings.yaml");
    std::fs::write(&file, settings).expect("a writable settings file");
    built(at, configuration, true, Some(&file))
}

/// [`built`] as the version `version` (`ATOMOS_BUILD_VERSION`), never the
/// moment of its inputs, and `test` as [`built`] says: two builds a test
/// needs as two versions -- an update and the version it updates -- are,
/// however close both are and whether or not the archive moved between
/// them (Q-325 as amended 2026-12-23: equal inputs are one version).
pub(crate) fn built_as(at: &Path, configuration: &str, test: bool, version: &str) -> Vec<u8> {
    steps_of_the_run(&at.join("cache"));
    let build = atomos_build(at, configuration, None).env("ATOMOS_BUILD_VERSION", version);
    built_by(
        build,
        (at, configuration),
        test,
        passphrase_typed(configuration, &[]),
    )
}

/// [`atomos_build`] of `configuration` into `at`, typed what [`built`]
/// types: the build a person runs, answered as they answer it.
pub(crate) fn atomos_build_answered(at: &Path, configuration: &str) -> Run {
    answering(
        atomos_build(at, configuration, None),
        passphrase_typed(configuration, &[]),
    )
}

/// `build` handed `typed`'s one line, the passphrase, on its standard input
/// under `--yes`, as a script hands it (`--passphrase-file -`, CLI-026); as
/// it is where nothing is typed.
fn answering(build: Run, typed: &[&str]) -> Run {
    match typed {
        [] => build,
        [passphrase] => build
            .args(["--yes", "--passphrase-file", "-"])
            .stdin(format!("{passphrase}\n")),
        more => panic!("a script hands one passphrase on standard input, not {more:?}"),
    }
}

/// What a build of `configuration` is typed: `typed`, or -- where nothing
/// is and its project admits an administrator -- the administrator key's
/// passphrase, which opens the project's vault for what the build derives
/// from it: the key the machine's receiver of pushed versions answers with
/// (decision 0098), its SSH host certificate (decision 0268). Read from the
/// project as it is built, which a test may have admitted somebody to.
fn passphrase_typed<'a>(configuration: &str, typed: &'a [&'a str]) -> &'a [&'a str] {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(configuration);
    if typed.is_empty() && admits_an_administrator(&source) {
        &[super::vaulted::PASSPHRASE]
    } else {
        typed
    }
}

/// Whether the machine of the configuration at `source` is of a project
/// that admits an administrator, who pushes its versions (decision 0098).
fn admits_an_administrator(source: &Path) -> bool {
    std::fs::read_to_string(source.with_file_name(atomos_config::project::FILE))
        .is_ok_and(|text| text.contains("\nadministrators:"))
}

/// What `build`, an `atomos build` of `configuration` into `at`, made:
/// with `typed` on its standard input, held to its record -- and to every
/// other image its run built, one build of each thing they share
/// ([`super::concordance::joined_to_its_run`]) -- and `test` as [`built`]
/// says. A virtual machine's disk written from it by the
/// installer, as its operator writes it ([`installer_written`], decision
/// 0141): the one raw image every hypervisor imports, `image.img`
/// ([`its_raw_disk`]), which a test of it starts from beneath an overlay of
/// its own ([`started_from`]) -- never read into memory, a disk of
/// gibibytes. Says, for the record, how long the build took to build the
/// image's caches (measurement 0082), a stage that follows the package
/// tooling's going, and to pin its downloads -- no time at all where the
/// lock list pins them and the store has them.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn built_by(
    build: Run,
    (at, configuration): (&Path, &str),
    test: bool,
    typed: &[&str],
) -> Vec<u8> {
    // Every finding it says written for code scanning as well (roadmap
    // M4.106), as a CI asks: the report of a build that went through.
    let report = at.join("findings.sarif");
    let mut asked = std::ffi::OsString::from("sarif=");
    asked.push(&report);
    let out = answering(build.args(["--report".as_ref(), asked.as_os_str()]), typed)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the build failed:\n{said}");
    for stage in said
        .lines()
        .filter(|line| line.contains("Build the image's caches") || line.contains("Pin downloads"))
    {
        println!("{}", stage.trim());
    }
    the_caches_follow_the_tooling(&said);

    // The UKI, which a build writes of every target.
    let bytes = std::fs::read(output(at, "efi")).expect("the image is where it was asked to be");
    let record = std::fs::read_to_string(at.join("image.manifest.json"))
        .expect("the record is beside the image");
    every_file_is_the_one_the_record_names(&record, at, &said);
    the_record_is_of_this_build(&record, &said, its_steps_are_shared(&at.join("cache")));
    super::concordance::joined_to_its_run(at, &at.join("keys"), &record);
    let sbom = std::fs::read_to_string(at.join("image.cdx.json"))
        .expect("the bill of materials is beside the image");
    the_sbom_is_the_records(&sbom, &record, at);
    let source = keyed_in_its_project(at, configuration);
    let findings = the_findings_report_holds_what_the_record_keeps(&report, &record, &source);
    the_build_said_what_it_built(&said, &bytes, (&record, a_member_of_a_cluster(&source)));
    the_boot_image_holds_no_shell(&bytes);
    let machine = a_virtual_machine(&source);
    // A virtual machine whose vault opens at boot has its disk laid around
    // its test image, which the installer refuses (`unbuilt-tpm-staging`):
    // its test image is made before its disk.
    let opens = machine.is_some() && its_vault_opens(&source).is_some();
    // Where a passphrase or the hypervisor opens it, the build went on and
    // said so by that name, holding nothing, and its record keeps it as said
    // alone (the coordinator's ruling of 2026-12-28).
    if its_vault_opens(&source).is_some_and(|way| way != atomos_config::schema::vault::Unlock::Tpm)
    {
        assert!(said.contains("warning[unbuilt-tpm-staging]:"), "{said}");
        // Said of the machine and at no line of it: at its file's first,
        // a warning, as the command labels it.
        let staging = findings
            .iter()
            .find(|result| result["ruleId"] == "unbuilt-tpm-staging")
            .unwrap_or_else(|| panic!("unbuilt-tpm-staging in the report: {findings:?}"));
        let location = &staging["locations"][0]["physicalLocation"];
        let machine_file = source
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the machine's file's name");
        assert!(
            location["artifactLocation"]["uri"]
                .as_str()
                .is_some_and(|uri| uri.ends_with(&format!("/{machine_file}"))),
            "{staging}"
        );
        assert_eq!(location["region"]["startLine"], 1, "{staging}");
        assert_eq!(staging["level"], "warning", "{staging}");
        let kept: atomos_json::Value = atomos_json::from_str(&record).expect("the record reads");
        assert!(
            kept["warnings"].as_array().is_some_and(|warnings| warnings
                .iter()
                .any(|warning| warning["id"] == "unbuilt-tpm-staging"
                    && warning["said_alone"] == true)),
            "{record}"
        );
    }
    let fitted = (test || opens).then(|| fitted_for_a_test(at, &source, &bytes, &[]));
    let disk = machine.map(|machine| {
        let disk = output(at, "img");
        let sector = atomos_image::sector::Size::Bytes512;
        match fitted.as_deref().filter(|_| opens) {
            Some(fitted) => {
                laid_as_atomos_test_lays_it(at, (&source, &machine), (&disk, sector), fitted);
            }
            None => {
                installer_written(at, (&source, &machine), (&disk, sector));
            }
        }
        disk
    });
    let Some(fitted) = fitted.filter(|_| test) else {
        return bytes;
    };
    if let Some(disk) = disk {
        around(
            &started_from(at),
            &fitted,
            &listed_on(&disk),
            Starting::Disk(&disk),
        );
    }
    fitted
}

/// The test image made from the UKI `bytes` the build in `at` wrote of the
/// configuration at `source`, signed as the build was: the daemon, and --
/// wherever its vault opens at boot, or where the machine takes updates --
/// the stand-in for atomos Setup, as `atomos test` makes it (decisions 0258
/// and 0094, D-20261224-0120), installing the version built; and `laid`
/// laid over its root at boot
/// ([`atomos_test_image::fitting::Fitting::Laid`]).
pub(crate) fn fitted_for_a_test(
    at: &Path,
    source: &Path,
    bytes: &[u8],
    laid: &[atomos_test_image::fitting::Laid],
) -> Vec<u8> {
    fitted_as_installed(at, source, bytes, FittedWith::laying(laid))
}

/// What a test image is made again with ([`fitted_as_installed`]).
#[derive(Debug, Clone, Copy)]
struct FittedWith<'a> {
    /// What it asks beyond what every test image has: the files laid over
    /// its root at boot, the journal's sizes, a compositor taken over and
    /// a person's loads ([`Fittings`]).
    fittings: Fittings<'a>,
    /// The version atomos Setup stands in as having installed, where it is
    /// not the version built.
    installed: Option<&'a str>,
    /// Whom the compositor tells what the session shows
    /// ([`atomos_test_image::fitting::Fitting::Road`]).
    road: Observer,
    /// The exclusive security module its kernel starts.
    module: ExclusiveModule,
}

impl<'a> FittedWith<'a> {
    /// `laid` laid over the image as a release ships it: the version built
    /// installed, nobody told what the session shows, and `AppArmor`, its
    /// kernel's order's first.
    const fn laying(laid: &'a [Laid]) -> Self {
        Self {
            fittings: Fittings {
                laid,
                ..Fittings::NOTHING
            },
            installed: None,
            road: Observer::Nobody,
            module: ExclusiveModule::AsShipped,
        }
    }
}

/// What a test asks of its image beyond what every test image of its
/// machine has, each a declared fitting of the test variant (decision 0414,
/// point 2): the files laid over its root at boot
/// ([`atomos_test_image::fitting::Fitting::Laid`]), the journal at the
/// file sizes it measures a reader by
/// ([`atomos_test_image::fitting::Fitting::JournalSizes`]), a compositor
/// taken over ([`atomos_test_image::fitting::Fitting::CompositorTakenOver`]),
/// and the loads it lays in a person's slice
/// ([`atomos_test_image::fitting::Fitting::SessionLoads`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fittings<'a> {
    /// The files laid over its root.
    pub(crate) laid: &'a [atomos_test_image::fitting::Laid],
    /// The journal's file sizes.
    pub(crate) journal_sizes: Option<atomos_test_image::fitting::JournalSizes<'a>>,
    /// The way a compositor taken over lets the console go.
    pub(crate) taken_over: Option<atomos_test_world::fitted::TakenOver>,
    /// The loads it lays in a person's slice.
    pub(crate) session_loads: &'a [atomos_test_image::fitting::SessionLoad],
}

impl Fittings<'_> {
    /// Nothing beyond what every test image has.
    pub(crate) const NOTHING: Fittings<'static> = Fittings {
        laid: &[],
        journal_sizes: None,
        taken_over: None,
        session_loads: &[],
    };

    /// Whether it asks anything beyond what every test image has.
    pub(crate) const fn any(&self) -> bool {
        !self.laid.is_empty()
            || self.journal_sizes.is_some()
            || self.taken_over.is_some()
            || !self.session_loads.is_empty()
    }
}

/// [`fitted_for_a_test`], the stand-in for atomos Setup installing the
/// version `installed` where one is given -- a version the machine was
/// installed with before the one built came as its update -- and the
/// version built otherwise; whom the compositor tells what the session
/// shows; and the exclusive security module its kernel starts ([`FittedWith`]).
fn fitted_as_installed(
    at: &Path,
    source: &Path,
    bytes: &[u8],
    FittedWith {
        fittings,
        installed,
        road,
        module,
    }: FittedWith<'_>,
) -> Vec<u8> {
    // Wherever its vault opens at boot, the test stands in for atomos
    // Setup, as `atomos test` does, with the program a release lays beside
    // atomos (decision 0258 as amended 2026-12-23): every device's vault
    // opens with its own key, which the installation makes
    // (D-20261224-0120) -- sealed to the TPM, or wrapped under the image's
    // key a passphrase gives. Where it takes updates, for Setup's definition
    // of atomos's NV indices as well, the minimum counted to the day of the
    // version installed (decision 0094 as amended 2026-12-26).
    let way = its_vault_opens(source)
        .filter(|way| atomos_test_image::fitting::stands_in_for_setup(Some(*way)));
    let updated = takes_updates(bytes);
    let stand_in = (way.is_some() || updated)
        .then(|| std::fs::read(shipped("atomos-test-setup")).expect("the stand-in"));
    let installed = || {
        installed.map_or_else(
            || {
                let record = std::fs::read_to_string(at.join("image.manifest.json"))
                    .expect("the record is beside the image");
                installed_count(
                    &atomos_engine::manifest::version(&record)
                        .unwrap_or_else(|| panic!("a record that names its version: {record}")),
                )
            },
            installed_count,
        )
    };
    signed_as_built(
        at,
        &atomos_test_image::tested(
            bytes,
            &atomos_test_image::fitting::TestFitting {
                setup: stand_in.as_deref().zip(way),
                provisioning: stand_in
                    .as_deref()
                    .filter(|_| updated)
                    .map(|program| (program, installed())),
                laid: fittings.laid,
                journal_sizes: fittings.journal_sizes,
                taken_over: fittings.taken_over,
                session_loads: fittings.session_loads,
                road,
                exclusive_module: module,
                ..atomos_test_image::fitting::TestFitting::alone(
                    &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
                )
            },
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    )
}

/// The virtual machine built in `at` for a test ([`built`]) of the
/// configuration at `configuration`, its test image made again with `laid`
/// laid over its root at boot ([`fitted_for_a_test`]), and the disk it
/// starts from ([`started_from`]) laid out around that image afresh: what a
/// test that sets a part of the image aside for itself starts from.
pub(crate) fn laying(at: &Path, configuration: &Path, laid: &[atomos_test_image::fitting::Laid]) {
    laid_afresh(at, configuration, FittedWith::laying(laid));
}

/// [`laying`], its test image made again with every fitting `asked`
/// names: what a test that needs more of its image than files over its
/// root starts from.
pub(crate) fn fitted_with(at: &Path, configuration: &Path, asked: &Fittings<'_>) {
    let fitted = FittedWith {
        fittings: *asked,
        ..FittedWith::laying(&[])
    };
    laid_afresh(at, configuration, fitted);
}

/// [`laying`], the test image's kernel starting `SELinux` in `AppArmor`'s
/// place ([`atomos_test_image::fitting::Fitting::SelinuxFirst`]): what a
/// test of the policy `SELinux` loads from `laid` starts from (roadmap
/// M24.103, M4.327).
pub(crate) fn laying_selinux_first(at: &Path, configuration: &Path, laid: &[Laid]) {
    let fitted = FittedWith {
        module: ExclusiveModule::Selinux,
        ..FittedWith::laying(laid)
    };
    laid_afresh(at, configuration, fitted);
}

/// [`laying`] nothing, the test image's daemon declared the session's test
/// agent ([`atomos_test_image::fitting::Fitting::Road`]): what a test that
/// drives the person's session as a person does starts from
/// (D-20261227-1526-4).
pub(crate) fn on_the_road(at: &Path, configuration: &Path) {
    let fitted = FittedWith {
        road: Observer::Agent,
        ..FittedWith::laying(&[])
    };
    laid_afresh(at, configuration, fitted);
}

/// The virtual machine built in `at` for a test ([`built`]) of the
/// configuration at `configuration`, its disk laid out afresh around its
/// test image made again as the machine atomos Setup installed with the
/// version `installed` ([`fitted_as_installed`]): the minimum counted to
/// that version's day, as on a machine that took the version built as an
/// update since (decision 0094 as amended 2026-12-26).
pub(crate) fn installed_with(at: &Path, configuration: &Path, installed: &str) {
    let fitted = FittedWith {
        installed: Some(installed),
        ..FittedWith::laying(&[])
    };
    laid_afresh(at, configuration, fitted);
}

/// The virtual machine built in `at` installed with the version
/// `installed` as [`installed_with`] installs it, and `laid` laid over its
/// root at boot as [`laying`] lays it: a machine that took the version
/// built as an update, whose unit a test changes.
pub(crate) fn installed_laying(
    at: &Path,
    configuration: &Path,
    installed: &str,
    laid: &[atomos_test_image::fitting::Laid],
) {
    let fitted = FittedWith {
        installed: Some(installed),
        ..FittedWith::laying(laid)
    };
    laid_afresh(at, configuration, fitted);
}

/// The disk the machine built in `at` starts from ([`started_from`]) laid
/// out afresh around its test image made again
/// ([`fitted_as_installed`]).
fn laid_afresh(at: &Path, configuration: &Path, fitting: FittedWith<'_>) {
    let bytes = std::fs::read(output(at, "efi")).expect("the UKI the build wrote");
    let fitted = fitted_as_installed(at, configuration, &bytes, fitting);
    let disk = its_raw_disk(at);
    std::fs::remove_file(started_from(at)).expect("the build's own overlay removed");
    around(
        &started_from(at),
        &fitted,
        &listed_on(&disk),
        Starting::Disk(&disk),
    );
}

/// The test image of the virtual machine built in `at` ([`built`]) of the
/// configuration at `configuration` made again with `laid` laid over its
/// root at boot ([`fitted_for_a_test`]), and put in the place of the one on
/// the ESP of the disk it starts from ([`started_from`]), the disk
/// otherwise as its starts left it, its pools on it: a second image of the
/// machine, started from the same disk at its next start.
pub(crate) fn refitted(at: &Path, configuration: &Path, laid: &[atomos_test_image::fitting::Laid]) {
    let built = output(at, "efi");
    let bytes = std::fs::read(&built).expect("the UKI the build wrote");
    let record =
        std::fs::read_to_string(built.with_extension("manifest.json")).expect("the build's record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let file = at.join("refitted.efi");
    std::fs::write(&file, fitted_for_a_test(at, configuration, &bytes, laid))
        .expect("the image made again");
    super::slots::on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![
                "-o".to_owned(),
                file.display().to_string(),
                format!("::/{}", atomos_image::disk::boot_image(&version)),
            ],
        )],
    );
    std::fs::remove_file(&file).expect("the image made again removed");
}

/// The disk the installer wrote of the virtual machine built in `at`, as
/// [`built`] has it written: the one raw image every hypervisor imports
/// (Q-427), read as one.
pub(crate) fn its_raw_disk(at: &Path) -> PathBuf {
    let disk = output(at, "img");
    assert_eq!(
        atomos_image::read::image(&disk)
            .unwrap_or_else(|why| panic!("the disk the installer wrote: {why}"))
            .format,
        atomos_image::read::Format::Raw,
        "what came out is a raw disk"
    );
    disk
}

/// The raw disk or UKI at `image` copied to `copy` as sparse as it is -- its
/// data stretches copied where they lie, its holes left holes -- with the
/// first `from` in its data made `to`, of the same length: a disk of
/// gibibytes read and written for the few hundred megabytes it holds. The
/// build's record beside it copied too, as `atomos test` holds a disk image
/// to what its record says it keeps: a claim's line changed changes no
/// package. Of a UKI, the system its build wrote beside it is linked beside
/// the copy, by the copy's name, as `atomos test` reads a UKI's system
/// (`<name>.root.raw`, `<name>.root-verity.raw`, `<name>.loader.efi`).
pub(crate) fn tampered_copy(image: &Path, copy: &Path, (from, to): (&[u8], &[u8])) {
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall::fs::{SeekFrom, seek};
    // Read in pieces of 16 MiB, each overlapping the one before by what
    // `from` could span across their edge.
    const PIECE: u64 = 16 << 20;
    assert_eq!(from.len(), to.len(), "the same length");
    let source = std::fs::File::open(image).expect("the image");
    let length = source.metadata().expect("the image").len();
    let target = std::fs::File::create(copy).expect("a writable copy");
    target.set_len(length).expect("as long as the image");
    let mut found = None;
    let mut at = 0;
    while let Ok(data) = seek(&source, SeekFrom::Data(at)) {
        let hole = seek(&source, SeekFrom::Hole(data)).expect("a hole at the end");
        let mut from_here = data;
        while from_here < hole {
            let take = (hole - from_here).min(PIECE + from.len() as u64);
            let mut piece = vec![0; usize::try_from(take).expect("in memory")];
            source.read_exact_at(&mut piece, from_here).expect("read");
            if found.is_none() {
                found = piece
                    .windows(from.len())
                    .position(|window| window == from)
                    .map(|offset| from_here + offset as u64);
            }
            target.write_all_at(&piece, from_here).expect("written");
            from_here += take.min(PIECE);
        }
        at = hole;
    }
    let found = found.expect("the claim is in the image, as the UKI carries it");
    target.write_all_at(to, found).expect("written");
    target.sync_all().expect("synced");
    std::fs::copy(
        image.with_extension("manifest.json"),
        copy.with_extension("manifest.json"),
    )
    .expect("the record beside the copy");
    let read =
        atomos_image::read::image(image).unwrap_or_else(|why| panic!("{}: {why}", image.display()));
    if read.format == atomos_image::read::Format::Uki {
        for ending in ["root.raw", "root-verity.raw", "loader.efi"] {
            atomos_testkit::links::hard(image.with_extension(ending), copy.with_extension(ending))
                .unwrap_or_else(|why| panic!("the {ending} beside the copy: {why}"));
        }
    }
}

/// Whether the machine of the configuration at `source` is a member of its
/// site's cluster (decision 0148), as the project's file beside it names
/// it in a site's `cluster.machines`: none where no project is beside it.
fn a_member_of_a_cluster(source: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(source.with_file_name(atomos_config::project::FILE))
    else {
        return false;
    };
    let shown = source.with_file_name(atomos_config::project::FILE);
    let project = atomos_config::project::read(&shown.display().to_string(), &text)
        .unwrap_or_else(|why| panic!("{}: {}", shown.display(), atomos_error::said(&why)));
    let machine = source
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".atomos.yaml"))
        .unwrap_or_else(|| panic!("{} is no machine's file", source.display()));
    project
        .sites
        .iter()
        .filter_map(|site| site.cluster.as_ref())
        .any(|cluster| {
            cluster
                .value
                .machines
                .iter()
                .any(|named| named.value == machine)
        })
}

/// The name of the machine of the configuration at `source`, where it is a
/// virtual machine, as its project names it: by its file's name.
pub(crate) fn a_virtual_machine(source: &Path) -> Option<String> {
    let text =
        std::fs::read_to_string(source).unwrap_or_else(|why| panic!("{}: {why}", source.display()));
    let file = atomos_config::project::image(&source.display().to_string(), &text)
        .unwrap_or_else(|why| panic!("{}: {why}", source.display()));
    let vm = file
        .target
        .is_some_and(|target| target.value == atomos_config::schema::Target::Vm);
    vm.then(|| {
        source
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".atomos.yaml"))
            .unwrap_or_else(|| panic!("{} is no machine's file", source.display()))
            .to_owned()
    })
}

/// `atomos installer write` of the virtual machine `machine`, of the file
/// `source`, from its build in `at` -- signed with the db key in `at/keys`
/// -- into `disk`, a raw disk's file, the descriptor VMware reads it
/// through written beside it, laid out in `sector` sectors, `--sector-size`
/// given only where they are not 512 (decision 0141 as amended, Q-427): what
/// it said, once it wrote the disk. The build is handed over
/// under the machine's name, as `atomos build` names its files where no
/// `--output` is given: each file of it linked as `<machine>.<ending>` in
/// `at/built`.
pub(crate) fn installer_written(
    at: &Path,
    (source, machine): (&Path, &str),
    (disk, sector): (&Path, atomos_image::sector::Size),
) -> String {
    let (written, said) = installer_writing(at, (source, machine), (disk, sector));
    assert!(
        written,
        "the installer did not write {}:\n{said}",
        disk.display()
    );
    said
}

/// The virtual machine `machine` of the file `source`, whose vault opens at
/// boot, built in `at`, laid out in `sector` sectors: `atomos installer
/// write` refuses its disk, as every installer refuses such a machine
/// until atomos Setup makes the device's own key (`unbuilt-tpm-staging`,
/// REQ-VAULT-347) -- held to that first, nothing written -- and the test
/// lays the disk at `disk` out itself around its test image `fitted`, whose
/// layer stands in for Setup at the first start, as `atomos test` lays a
/// virtual machine's disk: by the one layout `atomos test` and the
/// installer lay every disk out by (`atomos_installer::layout::around_the_uki`,
/// decision 0141) -- the build's system in slot A, a partition for each of
/// its pools, drawn as the installer draws them, and their list on the ESP
/// (Q-370) -- written as the installer writes it, the one sparse raw image
/// every hypervisor imports (Q-427; the coordinator's ruling of 2026-12-28
/// on archreview-r91).
fn laid_as_atomos_test_lays_it(
    at: &Path,
    (source, machine): (&Path, &str),
    (disk, sector): (&Path, atomos_image::sector::Size),
    fitted: &[u8],
) {
    let (written, said) = installer_writing(at, (source, machine), (disk, sector));
    assert!(
        !written
            && said.contains(&format!(
                "{machine}'s vault opens at boot with the device's own key"
            ))
            && said.contains("05-setupbundle")
            && said.contains("06-setupseals")
            && said.contains("nothing has been written")
            && said.contains("`unbuilt-tpm-staging`"),
        "the installer did not refuse {}:\n{said}",
        source.display()
    );
    assert!(!disk.exists(), "{} written", disk.display());
    let config = super::vm::assembled(source);
    let sizes: Vec<(String, u64)> = config
        .virtual_partitions()
        .into_iter()
        .map(|partition| (partition.pool, partition.bytes))
        .collect();
    let sizes: Vec<(&str, u64)> = sizes
        .iter()
        .map(|(pool, bytes)| (pool.as_str(), *bytes))
        .collect();
    let data = atomos_installer::layout::virtual_data(&sizes).expect("the members' GUIDs");
    let listed = atomos_installer::layout::listed(&data, atomos_image::disk::Transport::Internal);
    let beside: Vec<atomos_fat::write::File<'_>> = (!data.is_empty())
        .then_some(atomos_fat::write::File {
            path: atomos_image::disk::MEMBERS_FILE,
            contents: listed.as_bytes(),
        })
        .into_iter()
        .collect();
    let read = |ending: &str| {
        std::fs::read(output(at, ending))
            .unwrap_or_else(|why| panic!("the build's {ending}: {why}"))
    };
    let record = String::from_utf8(read("manifest.json")).expect("a record in UTF-8");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let (image, verity, loader) = (
        read("root.raw"),
        read("root-verity.raw"),
        read("loader.efi"),
    );
    let cmdline = String::from_utf8_lossy(
        atomos_image::uki::carried(fitted, atomos_image::uki::Section::Cmdline)
            .expect("a command line"),
    )
    .into_owned();
    let system = atomos_image::disk::System {
        image: &image,
        verity: &verity,
        held: atomos_image::verity::named(&cmdline, &verity)
            .unwrap_or_else(|| panic!("a command line that names its system: {cmdline}")),
        version: &version,
        loader: &loader,
    };
    let _installing = phase(Phase::Install, "the disk laid out around the test image");
    let laid = atomos_image::disk::lay_out(&atomos_installer::layout::around_the_uki(
        &config.name.value,
        (fitted, &beside),
        system,
        data,
        (sector, atomos_config::requirements::BOOT_DISK),
    ))
    .unwrap_or_else(|why| panic!("the disk {} laid out: {why}", disk.display()));
    let extents = laid.extents();
    atomos_image::raw::write(
        &atomos_image::sparse::Disk {
            sectors: laid.bytes() / atomos_image::sparse::SECTOR,
            extents: &extents,
        },
        &mut std::fs::File::create(disk).expect("a writable disk file"),
    )
    .unwrap_or_else(|why| panic!("the disk {} written: {why}", disk.display()));
}

/// The disk at `disk` of the virtual machine `machine` of the file
/// `source`, built in `at`, laid out in `sector` sectors, as a test starts
/// it: written by `atomos installer write` -- what it said
/// ([`installer_written`]) -- or, where its vault opens at boot, which
/// every installer refuses, laid out by the test around its test image
/// `fitted`, nothing said ([`laid_as_atomos_test_lays_it`]).
pub(crate) fn its_disk(
    at: &Path,
    (source, machine): (&Path, &str),
    (disk, sector): (&Path, atomos_image::sector::Size),
    fitted: &[u8],
) -> Option<String> {
    if its_vault_opens(source).is_some() {
        laid_as_atomos_test_lays_it(at, (source, machine), (disk, sector), fitted);
        None
    } else {
        Some(installer_written(at, (source, machine), (disk, sector)))
    }
}

/// `atomos installer write` as [`installer_written`] asks it: whether it
/// wrote the disk, and what it said.
fn installer_writing(
    at: &Path,
    (source, machine): (&Path, &str),
    (disk, sector): (&Path, atomos_image::sector::Size),
) -> (bool, String) {
    let built = at.join("built");
    std::fs::create_dir_all(&built).expect("a directory for the build");
    for ending in [
        "efi",
        "root.raw",
        "root-verity.raw",
        "loader.efi",
        "manifest.json",
        "cdx.json",
    ] {
        let (file, linked) = (
            output(at, ending),
            built.join(format!("{machine}.{ending}")),
        );
        if linked.exists() {
            std::fs::remove_file(&linked).expect("the link of an earlier build removed");
        }
        if file.exists() {
            atomos_testkit::links::hard(&file, &linked)
                .unwrap_or_else(|why| panic!("{} linked: {why}", file.display()));
        }
    }
    // Under a second a disk, in either sector size (measurement
    // 0130): a minute is the bound.
    let write = crate::common::atomos()
        .args([
            "installer".as_ref(),
            "write".as_ref(),
            disk.as_os_str(),
            source.as_os_str(),
            "--images".as_ref(),
            built.as_os_str(),
        ])
        .timeout(Timeout::Start);
    let write = if sector == atomos_image::sector::Size::Bytes512 {
        write
    } else {
        write.args(["--sector-size".to_owned(), sector.bytes().to_string()])
    };
    let out = write
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let written = out.status.success();
    assert!(
        !written || said.contains("Virtual machine's disk written"),
        "{said}"
    );
    (written, said)
}

/// The test image `fitted`, given the signed PCR policy of the PCR policy
/// keys the build in `at` was given -- [`signing_keys`]'s, the test's own --
/// and signed with the db key the build signed with, which
/// [`enrolled_firmware`] trusts: the image made for a test is another UKI
/// than the one the build signed, and Secure Boot starts neither unsigned.
/// With the policy, the machine seals to its TPM and opens again what a
/// machine does (decision 0065): the same key at every start from the
/// workspace, as a machine's own is at every update.
pub(crate) fn signed_as_built(at: &Path, fitted: &[u8]) -> Vec<u8> {
    let keys = at.join("keys");
    signed_with((&keys, &keys), fitted)
}

/// [`signed_as_built`], under the db key in `project` -- a project's keys
/// ([`project_keys`]) -- and the two PCR policy keys in `keys`, a machine's
/// of it ([`machine_keys`]), as `atomos install` signed its disk with them.
pub(crate) fn signed_with((project, keys): (&Path, &Path), fitted: &[u8]) -> Vec<u8> {
    signed_by_db(project, given_its_policy(keys, fitted))
}

/// `fitted`, a test image, given the signed PCR policy of the two PCR
/// policy keys in `keys`, a machine's: asked of a signer of the test's own
/// on a thread, which holds those keys alone, as a build asks its signer.
pub(crate) fn given_its_policy(keys: &Path, fitted: &[u8]) -> Vec<u8> {
    let [moment, ready] = ["pcr-policy.key", "pcr-policy-ready.key"].map(|file| {
        atomos_build_signer::pcr_policy::PolicyKey::new(
            &std::fs::read_to_string(keys.join(file)).expect("a PCR policy key"),
        )
        .unwrap_or_else(|why| panic!("the test's PCR policy key {file}: {why}"))
    });
    let policy = atomos_build_signer::pcr_policy::PolicyKeys::new(moment, ready)
        .unwrap_or_else(|why| panic!("the test's PCR policy keys: {why}"));
    let session = atomos_build_signer::Keys::new(
        Err("the test's signer of a PCR policy holds no db key".to_owned()),
        Ok(policy),
    )
    .on_a_thread()
    .unwrap_or_else(|why| panic!("the test's signer: {why}"));
    let signing = atomos_engine::signing::Signing::new(session);
    atomos_engine::deliver::with_policy(fitted, &signing)
        .unwrap_or_else(|why| panic!("the test image, given its policy: {why}"))
}

/// `image` signed as it is with the db key in `keys` -- the one way the
/// tests sign a UKI -- which [`enrolled_firmware`] trusts.
pub(crate) fn signed_by_db(keys: &Path, image: Vec<u8>) -> Vec<u8> {
    let signer = atomos_build_signer::secure_boot::DbKey::new(
        &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the db key"),
        &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
    )
    .unwrap_or_else(|why| panic!("the db key: {why}"));
    signer
        .sign(image)
        .unwrap_or_else(|why| panic!("the test image, signed: {why}"))
}

/// What the test's stand-in for atomos Setup is handed for the machine
/// built in `at` whose vault its own passphrase `own` opens at boot -- typed
/// at its console, or handed over by its hypervisor: every device's vault
/// opens with its own key, which the installation makes and wraps under the
/// image's key that passphrase gives (D-20261224-0120), and the test stands
/// in for that installation at the machine's first start. The image's key
/// as [`staged_unlock_key`] stages it, in `setup.credential` in `at`, from
/// the machine's own vault its build carried, `vault`, which the
/// project's vault keeps in the machine's compartment
/// ([`super::kept::machine_vault`]): handed at every start, as a machine is
/// handed what it is, and used at the first alone.
pub(crate) fn setup_credential(
    at: &Path,
    vault: &str,
    own: &str,
) -> atomos_qemu::machine::Credential {
    staged_unlock_key(&at.join("setup.credential"), vault, own)
}

/// What the test's stand-in for atomos Setup is handed for a machine whose
/// vault opens at boot (decision 0258, as amended 2026-12-23): the unlock
/// key its own vault, `vault` as its build carried it, gives under
/// `passphrase`, derived here as Setup derives it, written into `file` anew,
/// a file of the test's own read by this user alone, as a binary credential
/// -- its bytes in base64, as systemd reads them -- and only its path on
/// QEMU's command line. The installation derives nothing from a passphrase.
pub(crate) fn staged_unlock_key(
    file: &Path,
    vault: &str,
    passphrase: &str,
) -> atomos_qemu::machine::Credential {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let unlock = atomos_vault::UnlockKey::derived(
        vault,
        &atomos_secret::SecretBox::from(passphrase.to_owned()),
    )
    .unwrap_or_else(|why| panic!("the unlock key of the machine's own vault: {why}"));
    if let Err(why) = std::fs::remove_file(file)
        && why.kind() != std::io::ErrorKind::NotFound
    {
        panic!("{}: {why}", file.display());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .and_then(|mut opened| {
            opened.write_all(
                format!(
                    "io.systemd.credential.binary:{}={}",
                    atomos_test_image::fitting::SETUP_CREDENTIAL,
                    atomos_cryptography::base64::encode(unlock.expose_secret())
                )
                .as_bytes(),
            )
        })
        .unwrap_or_else(|why| panic!("the stand-in's credential at {}: {why}", file.display()));
    atomos_qemu::machine::Credential::File(file.to_path_buf())
}

/// The disk a machine [`built`] as a disk for a test starts from: an overlay
/// of its own, written to as a machine's disk is -- the image beneath it
/// never -- so that the ID it keeps on its ESP and its pools are there when
/// it starts again from the same overlay (Q-130).
pub(crate) fn started_from(at: &Path) -> PathBuf {
    at.join("started-from.qcow2")
}

/// `described`, the machine built in `at`, held to what its build recorded
/// it needs at the least and to the floor its image carries in its world
/// (Q-513, decision 0099), as `atomos test` holds a machine to them: its
/// memory and processors raised to the record's least -- a member of a
/// cluster's k3s beside the system's (decision 0148) -- its memory to the
/// floor's, and a blank `NVMe` disk of the floor's bytes after its other
/// disks -- a sparse file in `at`, `floor.nvme.raw` -- so that it boots on
/// what its hardware reader holds it to (`updates:hardware`). Its memory
/// and processors as described where they are more, and no disk added
/// where its image carries no floor, as every machine's but the Management
/// Plane's does.
pub(crate) fn on_what_it_needs(
    at: &Path,
    described: atomos_qemu::machine::Machine,
) -> atomos_qemu::machine::Machine {
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the build's record");
    let needs = atomos_engine::manifest::requirements(&record)
        .unwrap_or_else(|| panic!("a record that says what the image needs: {record}"));
    let mut held = described;
    held.memory = held.memory.max(atomos_qemu::machine::mebibytes(
        needs.minimum.memory.div_ceil(1 << 20),
    ));
    held.processors = held
        .processors
        .max(std::num::NonZeroU32::new(needs.minimum.cores).unwrap_or(std::num::NonZeroU32::MIN));
    let uki = std::fs::read(output(at, "efi")).expect("the image the build wrote");
    let world =
        atomos_image::uki::carried(&uki, atomos_image::uki::Section::World).expect("its world");
    let floor = atomos_config::expectations::wire::world_read(
        std::str::from_utf8(world).expect("its world is text"),
    )
    .expect("its world reads")
    .floor;
    let Some(floor) = floor else {
        return held;
    };
    held.memory = held.memory.max(atomos_qemu::machine::mebibytes(
        floor.memory.div_ceil(1 << 20),
    ));
    if floor.nvme > 0 {
        let disk = at.join("floor.nvme.raw");
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(floor.nvme))
            .expect("a sparse disk for its floor");
        let n = held.disks.len();
        held.disks.push(atomos_testkit::qemu::beside(
            &disk,
            atomos_qemu::machine::Bus::Nvme,
            n,
        ));
    }
    held
}

/// The list of the partitions the machine of the disk `image` may create its
/// pools on, as its ESP holds it (Q-370): nothing where it holds none.
pub(crate) fn listed_on(image: &Path) -> Vec<u8> {
    atomos_image::read::image(image)
        .unwrap_or_else(|why| panic!("the image the build wrote: {why}"))
        .members
        .unwrap_or_default()
}

/// What the build in a test wrote, which the disk a machine starts from in a
/// test starts as a machine does (decision 0061).
#[derive(Clone, Copy)]
pub(crate) enum Starting<'a> {
    /// A UKI at this path, and beside it the system, which goes into slot A
    /// of the disk around the test image, under the version its record
    /// names, started by the boot loader beside it.
    Built(&'a Path),
    /// A disk at this path, which holds its own slots and which the machine
    /// reads its system from: the machine starts from the disk itself,
    /// beneath an overlay that holds its ESP again with the test image under
    /// the name the version has there, its boot counter with it -- counted
    /// and marked good, or clean, as on the machine -- as `atomos test`
    /// starts one ([`atomos_image::overlay`]).
    Disk(&'a Path),
}

/// That `said` tells of the pool `pool` created at the first start on the
/// partition of `disk` -- in any format QEMU reads -- that the build marked
/// as its member (Q-370), named as the machine names it: `device` and the
/// number of its entry in the table, which Linux numbers partitions by.
/// Found by its type, never by a number of the layout, which grows with
/// what a disk carries; in the sectors the disk is laid out in, 512 bytes or
/// 4096, whichever its table's header is found in (decision 0133).
pub(crate) fn created_on_its_member(said: &str, pool: &str, disk: &Path, device: &str) {
    use atomos_image::sector::Size;
    // The table alone, as far as a table of 4096-byte sectors reaches -- 48
    // sectors of 512 bytes -- read through QEMU's own reader.
    let table = disk.with_extension("table");
    let read = atomos_testkit::run::command("qemu-img")
        .args(["dd", "-O", "raw", "bs=512", "count=48"])
        .arg(format!("if={}", disk.display()))
        .arg(format!("of={}", table.display()))
        .output()
        .expect("qemu-img runs");
    assert!(
        read.status.success(),
        "the table of {}: {}",
        disk.display(),
        String::from_utf8_lossy(&read.stderr)
    );
    let front = std::fs::read(&table).expect("the table read");
    std::fs::remove_file(&table).expect("the table's copy removed");
    let sector = [Size::Bytes512, Size::Bytes4096]
        .into_iter()
        .find(|&sector| atomos_image::gpt::read(&front, sector).is_ok())
        .unwrap_or_else(|| panic!("{} holds no table in either sectors", disk.display()));
    let member = atomos_image::gpt::Kind::PoolMember.guid().bytes();
    let entries = 2 * usize::try_from(sector.bytes()).expect("a sector's bytes");
    let members: Vec<usize> = front[entries..atomos_image::gpt::front_bytes(sector)]
        .as_chunks::<128>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry[..16] == member)
        .map(|(index, _)| index + 1)
        .collect();
    let [number] = members[..] else {
        panic!("{} marks {members:?} as members, not one", disk.display());
    };
    let told = format!("creating the pool {pool} on {device}{number}");
    assert!(
        said.match_indices(&told).any(|(at, _)| {
            !said[at + told.len()..].starts_with(|next: char| next.is_ascii_digit())
        }),
        "the pool {pool} was not created on its member, {device}{number}:\n{}",
        super::booted::tail(said)
    );
}

/// The disk a machine starts from in a test, at `disk`, as `atomos test`
/// writes one, with `listed` -- the partitions the machine may create its
/// pools on (Q-370) -- as the list on its ESP: around the UKI `uki`, as
/// `starting` says, by the build's own disk writer -- or, for a disk, an
/// overlay of it that holds its ESP again around `uki`. Its one disk either
/// way, as on a machine: the ESP the firmware names is the one its slot is
/// on.
pub(crate) fn around(disk: &Path, uki: &[u8], listed: &[u8], starting: Starting<'_>) {
    around_in(
        (disk, atomos_image::sector::Size::Bytes512),
        uki,
        listed,
        starting,
    );
}

/// [`around`], a disk of the build laid out in `sector` sectors -- as the
/// installer lays out a disk of that logical sector (decision 0133); an
/// overlay of a disk keeps the disk's own.
pub(crate) fn around_in(
    (disk, sector): (&Path, atomos_image::sector::Size),
    uki: &[u8],
    listed: &[u8],
    starting: Starting<'_>,
) {
    // The test's own installation, a phase of its record as `atomos
    // install` is (atomos_testkit::evidence).
    let _installing = phase(Phase::Install, "the disk laid out around the image");
    match starting {
        Starting::Disk(image) => {
            let mut file = std::fs::File::create(disk).expect("a writable disk file");
            atomos_image::overlay::write(
                image,
                atomos_image::overlay::Started {
                    uki,
                    members: listed,
                },
                &mut file,
            )
            .unwrap_or_else(|why| panic!("the disk {} again: {why}", image.display()));
        }
        Starting::Built(built) => laid_around((disk, sector), uki, (listed, built), &[]),
    }
}

/// [`around`] the UKI `uki` of the build at `built`, `also` on its ESP
/// beside what the disk writer lays there: a file a machine's ESP may hold
/// that no build writes -- a boot entry of the Boot Loader Specification's
/// own type, which something beside atomos wrote.
pub(crate) fn around_with(
    disk: &Path,
    uki: &[u8],
    built: &Path,
    also: &[atomos_fat::write::File<'_>],
) {
    let _installing = phase(Phase::Install, "the disk laid out around the image");
    laid_around(
        (disk, atomos_image::sector::Size::Bytes512),
        uki,
        (&[], built),
        also,
    );
}

/// The disk [`around_in`] lays out around the build at `built`, `listed` on
/// its ESP where it lists anything, and `also`.
fn laid_around(
    (disk, sector): (&Path, atomos_image::sector::Size),
    uki: &[u8],
    (listed, built): (&[u8], &Path),
    also: &[atomos_fat::write::File<'_>],
) {
    use atomos_image::disk::{Layout, MEMBERS_FILE, System, write};
    use atomos_image::gpt::Guid;
    let mut file = std::fs::File::create(disk).expect("a writable disk file");
    let beside: Vec<atomos_fat::write::File<'_>> = (!listed.is_empty())
        .then_some(atomos_fat::write::File {
            path: MEMBERS_FILE,
            contents: listed,
        })
        .into_iter()
        .chain(also.iter().copied())
        .collect();
    let read = |ending: &str| {
        std::fs::read(built.with_extension(ending))
            .unwrap_or_else(|why| panic!("the {ending} beside {}: {why}", built.display()))
    };
    let record = String::from_utf8(read("manifest.json")).expect("a record in UTF-8");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let (image, verity, loader) = (
        read("root.raw"),
        read("root-verity.raw"),
        read("loader.efi"),
    );
    let cmdline = String::from_utf8_lossy(
        atomos_image::uki::carried(uki, atomos_image::uki::Section::Cmdline)
            .expect("a command line"),
    )
    .into_owned();
    write(
        &Layout {
            sector,
            guid: Guid::from_bytes(*b"atomos test disk"),
            esp: Guid::from_bytes(*b"atomos test esp "),
            uki,
            beside: &beside,
            system: Some(System {
                image: &image,
                verity: &verity,
                held: atomos_image::verity::named(&cmdline, &verity)
                    .unwrap_or_else(|| panic!("a command line that names its system: {cmdline}")),
                version: &version,
                loader: &loader,
            }),
            data: Vec::new(),
            // As large as a disk of atomos's is held to be (decision 0099).
            whole: Some(atomos_installer::layout::held_whole(
                &[],
                sector,
                atomos_config::requirements::BOOT_DISK,
            )),
        },
        &mut file,
    )
    .expect("a disk around the test image");
}

/// `atomos build` of `configuration` into `at`, as the image ships, with
/// everything a release puts beside it ([`released::programs`]), done within
/// [`Timeout::Build`].
///
/// Into a cache of its own, so every step runs and the root is laid again:
/// a build from nothing but its downloads, rather than from whatever the
/// last one left behind -- but for the steps another test of the same run
/// ran, where the builder that calls this shares the run's steps
/// ([`steps_of_the_run`], D-20261229-1656): each still runs once a run,
/// and none is ever served from an earlier run. The downloads are shared across runs and tests,
/// under `target/` -- Debian's packages (Q-081), linked into that cache.
/// Nothing in it can be stale -- a package is checked against the signed
/// index -- and fetching them is proved by the network tests of the package
/// module, not here.
pub(crate) fn atomos_build(at: &Path, configuration: &str, settings: Option<&Path>) -> Run {
    let cache = at.join("cache");
    shared_with_every_test(&cache);

    let image = at.join("image");
    // Every build signs with its project's db key (Q-405): the test's own,
    // in the keys of the copy of the project built.
    signing_keys(&at.join("keys"));
    let source = keyed_in_its_project(at, configuration);
    let build = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", super::vaulted::administrator_key_file())
        .args(["build".as_ref(), source.as_os_str()])
        .args(released::programs());
    let build = match settings {
        Some(settings) => build.args(["--settings".as_ref(), settings.as_os_str()]),
        None => build,
    };
    build
        .args(["--cache".as_ref(), cache.as_os_str()])
        // The examples ask for no generated key; were one to, the private
        // halves would go here rather than beside the example.
        .args(["--keys".as_ref(), at.join("keys").as_os_str()])
        .args(["--output".as_ref(), image.as_os_str()])
        .timeout(Timeout::Build)
}

/// A file a test's build downloads from a publisher that signs nothing
/// ([`atomos_modulekit::download`]), pinned for it as `atomos lock update`
/// pins one: its name and its pin -- and, where the harness keeps its
/// bytes itself, those bytes.
pub(crate) struct PinnedDownload<'a> {
    /// Its name in the lock list.
    pub(crate) name: &'a str,
    /// Its address, SHA-256 and size.
    pub(crate) pin: atomos_modulekit::download::Pin,
    /// Its bytes, where the harness keeps them: none for a file its
    /// publisher keeps at its address for good, which the first build that
    /// wants it fetches into the store every test shares
    /// ([`shared_with_every_test`]) and every later one takes from there.
    pub(crate) bytes: Option<&'a [u8]>,
}

/// The project in `project` with a lock list that pins `downloads` for the
/// images `images`, the build's cache in `cache` holding those whose bytes
/// the harness keeps: so that its build takes each as the lock list pins
/// it, from the store, and asks no publisher for a file it has -- no
/// acceptance test hangs on a third party's server. The lock list is
/// written as atomos writes one ([`atomos_engine::lock::Lock::text`]), of
/// nothing else: the build adds the archive's state and its packages, as a
/// project's first build does.
pub(crate) fn pinned_in_its_project(
    (project, cache): (&Path, &Path),
    images: &[&str],
    downloads: &[PinnedDownload<'_>],
) {
    let path = project.join("atomos.project.lock");
    assert!(
        !path.exists(),
        "{} has a lock list already, which this would write over",
        project.display()
    );
    let lock = atomos_engine::lock::Lock::default().downloading(
        downloads
            .iter()
            .map(|pinned| atomos_engine::lock::Download {
                name: pinned.name.to_owned(),
                pin: pinned.pin.clone(),
                images: images.iter().map(|&image| image.to_owned()).collect(),
            })
            .collect(),
    );
    std::fs::write(&path, lock.text()).expect("the project's lock list");
    shared_with_every_test(cache);
    let store = atomos_engine::store::Cache::at(cache).expect("the test's cache");
    for pinned in downloads {
        if let Some(bytes) = pinned.bytes {
            let digest = atomos_oci::digest::Digest::read(&format!("sha256:{}", pinned.pin.sha256))
                .expect("a SHA-256");
            store.keep_blob(&digest, bytes).expect("kept in the store");
        }
    }
}

/// The lock list of the project in `project`, as its build left it.
pub(crate) fn its_lock_list(project: &Path) -> atomos_engine::lock::Lock {
    atomos_engine::lock::read(
        &std::fs::read_to_string(project.join("atomos.project.lock"))
            .expect("the project's lock list"),
    )
    .expect("a lock list atomos wrote")
}

/// The keys a build signs with, of the test's own, in `keys` -- the
/// test's one directory of them: a db key (Q-405), RSA-2048, its
/// certificate self-signed beside it, the key PKCS #8 and the builder's
/// alone -- which nothing trusts but the firmware [`enrolled_firmware`]
/// enrols it in -- and the two PCR policy keys (decision 0065); each unless
/// one is there already. A build reads the db key in its project's keys
/// alone, and [`keyed_in_its_project`] lays it there.
pub(crate) fn signing_keys(keys: &Path) {
    policy_keys(keys);
    db_key(keys);
}

/// `keys`, the builder's alone, made where it is not there.
fn keys_directory(keys: &Path) {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(keys)
        .expect("a keys directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the kit gives the test's own key directory its keys mode"
    )]
    std::fs::set_permissions(keys, std::fs::Permissions::from_mode(0o700)).expect("its own");
}

/// The two PCR policy keys of the test's own in `keys` (decision 0065),
/// the first and the `ready` phase's, each unless one is there already.
fn policy_keys(keys: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    for policy in ["pcr-policy.key", "pcr-policy-ready.key"].map(|file| keys.join(file)) {
        if policy.exists() {
            continue;
        }
        keys_directory(keys);
        let made = atomos_build_signer::pcr_policy::PolicyKey::generate()
            .expect("a key of the test's own");
        std::fs::write(
            &policy,
            made.private_pem()
                .expect("written")
                .expose_secret()
                .as_bytes(),
        )
        .expect("the policy key");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the kit gives the policy key it just wrote its private mode"
        )]
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).expect("its own");
    }
}

/// A db key of the test's own and its certificate in `keys` (Q-405), as
/// `atomos init` makes a project's, unless one is there already.
fn db_key(keys: &Path) {
    if keys.join("secure-boot-db.key").exists() {
        return;
    }
    let (private, certificate) = atomos_build_signer::secure_boot::made_for_a_project("test")
        .expect("a key of the test's own");
    keys_directory(keys);
    crate::common::db_pair_laid(keys, (private.expose_secret(), &certificate));
}

/// The machine `configuration` names -- relative to this crate, or a copy
/// of its project a test made already -- in a copy of its project of the
/// test's own, `at/projects/<project>/`, made once, where it is this crate's
/// or the examples': a build writes beside the project it reads, and a test
/// never writes into the source tree. Its project's keys -- the db key's
/// one place, above its machines' own (Q-405) -- given the db key of the
/// test's own in `at/keys` ([`signing_keys`]), which signs every image the
/// test makes and which the firmware it starts enrols.
pub(crate) fn keyed_in_its_project(at: &Path, configuration: &str) -> PathBuf {
    let named = Path::new(configuration);
    // A relative path is this crate's or the examples', and is copied; an
    // absolute one is a copy a test made already. A copy is named by its
    // project's directory: the crate's fixtures and the examples share none.
    let machine = match named.parent() {
        Some(directory) if named.is_relative() => {
            let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(directory);
            let copy = at
                .join("projects")
                .join(project.file_name().expect("its project's name"));
            if !copy.exists() {
                crate::common::copied(&project, &copy);
            }
            copy.join(named.file_name().expect("the machine's file"))
        }
        _ => named.to_path_buf(),
    };
    the_project_keyed(&at.join("keys"), &project_keys(&machine));
    machine
}

/// The keys of the project whose machine's file is `machine`, or whose
/// file is: `atomos.project.keys/` beside it, where its db key is.
pub(crate) fn project_keys(machine: &Path) -> PathBuf {
    machine.with_file_name(Path::new(atomos_config::project::FILE).with_extension("keys"))
}

/// The db key in `keys` and its certificate, [`PROJECT_KEYS`], laid in the
/// project's keys `project`, the builder's alone, where no pair is there
/// ([`crate::common::db_pair_laid`], never over one): the one a build of
/// any of its machines signs with. Where another build of the project laid
/// its pair first -- two machines of one project built at once, each from
/// a directory of its own -- `keys` is given that pair in place of its own,
/// so that the firmware a test enrols from `keys` and the image the build
/// signs hold one key.
pub(crate) fn the_project_keyed(keys: &Path, project: &Path) {
    keys_directory(project);
    let own = |name: &str| std::fs::read_to_string(keys.join(name)).expect("the test's own");
    let (key, certificate) =
        crate::common::db_pair_laid(project, (&own(PROJECT_KEYS[0]), &own(PROJECT_KEYS[1])));
    for (name, held) in PROJECT_KEYS.into_iter().zip([key, certificate]) {
        if own(name) != held {
            // Written over the test's own file, which keeps its mode: the
            // key stays the builder's alone.
            std::fs::write(keys.join(name), held).expect("the project's pair");
        }
    }
}

/// The files of a keys directory every machine of one project shares: the
/// db key and its certificate (Q-405). The PCR policy keys are each
/// machine's own (decision 0065), and so is its vault.
pub(crate) const PROJECT_KEYS: [&str; 2] = ["secure-boot-db.key", "secure-boot-db.crt"];

/// The keys of the project the build in `first` kept, [`PROJECT_KEYS`], for
/// a build of another machine of that project in `second`: a directory of
/// the builder's alone, each file its own. Two machines of one project sign
/// with one db key -- what a build signs is part of its bytes (the UKI, the
/// loader, the modules it builds), so two keys are two images.
pub(crate) fn the_project_keys_of(first: &Path, second: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    let keys = second.join("keys");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)
        .expect("a keys directory");
    for name in PROJECT_KEYS {
        // A copy keeps the file's mode: the key stays the builder's alone.
        std::fs::copy(first.join("keys").join(name), keys.join(name)).expect("the project's key");
    }
}

/// The keys directory the build in `first` kept, for the build in `second`,
/// as one project keeps one machine's: a directory of the builder's alone,
/// every file of it, each its own. What a build reads there is an input of
/// the image's bytes. Two builds of one machine sign with one db key and one
/// pair of PCR policy keys -- what a build signs is part of its bytes (the UKI, the
/// loader, the modules it builds): two keys are two images. The vault of the
/// machine's own the image carries is its project's vault's, in the
/// machine's compartment (Q-489), which two builds of one project share.
pub(crate) fn the_keys_of(first: &Path, second: &Path) {
    crate::common::copied(&first.join("keys"), &second.join("keys"));
}

/// A db key of the test's own for the project in `project`, in its keys
/// -- `atomos.project.keys/`, a directory beside its machines -- and two PCR
/// policy keys for each of its machines in its own beneath, as `atomos init`
/// makes them (Q-405, decision 0065): what `atomos build`, `atomos install`
/// and `atomos test` of a machine of the project sign with. A key there
/// already is kept.
pub(crate) fn every_machine_keyed(project: &Path) {
    db_key(&project_keys(&project.join(atomos_config::project::FILE)));
    for entry in std::fs::read_dir(project).expect("the project's directory") {
        let file = entry.expect("an entry").file_name();
        if let Some(machine) = file
            .to_str()
            .filter(|&name| name != atomos_config::project::FILE)
            .and_then(|name| name.strip_suffix(".atomos.yaml"))
        {
            policy_keys(&machine_keys(project, machine));
        }
    }
}

/// Where the project in `project` keeps the keys of its machine `machine`
/// -- `atomos.project.keys/<machine>/`, beneath its own -- which its builds
/// and installs keep its material in: the keys `atomos test` of what they
/// wrote is named.
pub(crate) fn machine_keys(project: &Path, machine: &str) -> PathBuf {
    project
        .join(Path::new(atomos_config::project::FILE).with_extension("keys"))
        .join(machine)
}

/// Debian's OVMF built for Secure Boot, starting from variables that enrol
/// the db certificate in `keys` -- [`signing_keys`]'s -- in PK, KEK and db, as
/// `atomos test` starts a machine whose keys hold one (roadmap M0.47); its
/// store written into `workspace`.
pub(crate) fn enrolled_firmware(keys: &Path, workspace: &Path) -> Firmware {
    Firmware::enrolled(&db_certificate(keys), workspace)
}

/// [`enrolled_firmware`] of the build's keys in `at`, Secure Boot switched
/// off by its owner as on the test laptop: systemd's stub then takes the
/// entry's options for the kernel's command line, and PCR 7 measures
/// another Secure Boot state.
pub(crate) fn with_secure_boot_off(at: &Path) -> Firmware {
    use atomos_qemu::variables::{SECURE_BOOT_ENABLE_DISABLE, SETTING};
    enrolled_firmware(&at.join("keys"), at).changed(at, "secure-boot-off.vars.fd", |store| {
        store
            .set(
                "SecureBootEnable",
                SECURE_BOOT_ENABLE_DISABLE,
                SETTING,
                &[0],
            )
            .expect("room for the setting");
    })
}

/// The db certificate in `keys` -- [`signing_keys`]'s -- in DER, as the
/// firmware's store enrols it.
pub(crate) fn db_certificate(keys: &Path) -> Vec<u8> {
    atomos_cryptography::certificate::Certificate::read_pem(
        &std::fs::read(keys.join("secure-boot-db.crt")).expect("the db certificate"),
    )
    .expect("a certificate in PEM")
    .der()
    .expect("DER")
}

/// Whether the machine of the UKI `uki` takes updates, by the claims it
/// carries, as `atomos test` decides it
/// ([`atomos_test_image::fitting::takes_updates`]).
pub(crate) fn takes_updates(uki: &[u8]) -> bool {
    let claims = atomos_image::uki::carried(uki, atomos_image::uki::Section::Claims)
        .unwrap_or_else(|why| panic!("the image's claims: {why}"));
    atomos_test_image::fitting::takes_updates(
        std::str::from_utf8(claims).expect("the image's claims are text"),
    )
}

/// The count of the day of `version`, which atomos Setup counts the
/// minimum to as it installs a machine of it (decision 0094 as amended
/// 2026-12-26).
pub(crate) fn installed_count(version: &str) -> u64 {
    let day =
        atomos_update::floor::day_of(version).unwrap_or_else(|| panic!("{version} is of a day"));
    atomos_image::floor::count(day.number())
}

/// A virtual machine with nothing else to it, written as a disk and as its
/// UKI on its own.
pub(crate) const SIGNED_CONFIGURATION: &str = "data/machines/signed/signed.atomos.yaml";

/// Holds that the build `said` it removed the package tooling and then
/// built the image's caches, in that order: the tooling's going sets off
/// ldconfig's trigger, whose work is that stage's (roadmap M15.102). A
/// build that says either stage nowhere fails, naming it, rather than
/// passing on an order it never showed.
fn the_caches_follow_the_tooling(said: &str) {
    let place = |stage: &str| {
        said.lines()
            .position(|line| line.contains(stage))
            .unwrap_or_else(|| panic!("the build never said {stage:?}:\n{said}"))
    };
    assert!(
        place("Remove package tooling") < place("Build the image's caches"),
        "the image's caches built before the package tooling went:\n{said}"
    );
}

/// [`SIGNED_CONFIGURATION`], built into `at` as it ships, made into an image
/// for a test with the test daemon alone, and given the build's PCR policy:
/// the UKI a QEMU test lays on a disk of its own beside what it asks about.
pub(crate) fn signed_test_image(at: &Path) -> Vec<u8> {
    let configuration =
        super::vm::changed_in_its_project(at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(at, &configuration.display().to_string(), false, None);
    signed_as_built(
        at,
        &atomos_test_image::tested(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &atomos_test_image::fitting::TestFitting::alone(
                &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            ),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    )
}

/// Says how large what the build made is, each file the build wrote beside
/// its image and how many packages its record lists: how large a kiosk's
/// image is against a desktop's, said by the tests that boot each.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn say_what_was_built(at: &Path) {
    let mut written: Vec<(String, u64)> = std::fs::read_dir(at)
        .expect("the workspace")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("image."))
        .filter_map(|entry| {
            let size = entry.metadata().ok()?.len();
            Some((entry.file_name().to_string_lossy().into_owned(), size))
        })
        .collect();
    written.sort();
    for (name, size) in &written {
        println!("built {name}: {size} bytes");
    }
    let record: atomos_json::Value = atomos_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("the record"),
    )
    .expect("the record is JSON");
    let packages = record["packages"].as_array().map_or(0, Vec::len);
    println!("built with {packages} packages installed");
}

#[cfg(test)]
mod tests {
    use super::the_caches_follow_the_tooling;

    /// Verifies: REQ-BUILD-711. Technique: scenario. Oracle: specification.
    #[test]
    fn the_caches_after_the_tooling_hold() {
        the_caches_follow_the_tooling(
            "[46/54] Remove package tooling\n[48/54] Build the image's caches\n",
        );
    }

    /// Verifies: REQ-BUILD-711. Technique: error guessing. Oracle: specification.
    #[test]
    #[should_panic(expected = "the image's caches built before the package tooling went")]
    fn the_caches_before_the_tooling_fail() {
        the_caches_follow_the_tooling(
            "[46/54] Build the image's caches\n[48/54] Remove package tooling\n",
        );
    }

    /// Verifies: REQ-BUILD-711. Technique: error guessing. Oracle: specification.
    #[test]
    #[should_panic(expected = "the build never said \"Remove package tooling\"")]
    fn a_build_that_never_says_the_tooling_s_stage_fails_naming_it() {
        the_caches_follow_the_tooling("[48/54] Build the image's caches\n");
    }
}
