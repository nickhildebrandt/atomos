// SPDX-License-Identifier: Apache-2.0

//! `keyring`: the packages of the libraries `atomos-keyring` is linked
//! against, asked of apt with every vault, and with nothing else. Whether
//! the program then starts is the build's to check of the binary it puts
//! into the image, and the booted machine's to show by opening the vault.

mod common;

use atomos_config::schema::Config;
use atomos_engine::plan::{self, Auxiliary};

use common::files::text;
use common::sandboxes::Recording;

/// What apt was asked for in a build of `config`, and the plan's steps of
/// this module.
fn asked_and_steps(config: &Config) -> (Vec<String>, usize) {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
    let steps = plan::steps_of(&plan, atomos_modules::keyring::ID).len();
    let sandbox = Recording::default();
    common::build_config(config, &sandbox);
    (sandbox.installed(), steps)
}

#[test]
fn every_library_the_keyring_links_comes_with_a_vault() {
    // A machine that dials its uplink with a password from the vault.
    let (asked, steps) = asked_and_steps(&common::on(
        "networks:\n  - name: external\n    internet: exposed\n",
        "networks:\n  - network: external\n    pppoe:\n      username: isp\n      password: \
         vault:isp\nvault:\n  unlock: passphrase\n",
    ));
    // The libraries' step, and the units' that run the keyring.
    assert_eq!(steps, 2);
    for package in atomos_modules::keyring::LINKS {
        assert!(
            asked.contains(&(*package).to_owned()),
            "{package} in {asked:?}"
        );
    }
}

#[test]
fn a_machine_without_a_vault_has_no_keyring_and_none_of_its_libraries() {
    let (_, steps) = asked_and_steps(&common::alone(""));
    assert_eq!(steps, 0);
}

/// Debian's own package database, asked which package carries each library
/// the keyring is linked against (§7): every one comes with a package the
/// module installs, or with the C library's, which every image has. The
/// build machine's database, which is Debian 13's as the image is; a library
/// the program comes to link that no package here brings is one the image
/// would lack.
#[test]
#[ignore = "an oracle: needs dpkg, and the mechanism stage runs it"]
fn debian_says_the_keyring_s_libraries_come_with_the_packages_its_module_installs() {
    /// The C library's own packages, in every image Debian's base is.
    const EVERY_IMAGE: [&str; 2] = ["libc6", "libgcc-s1"];
    for library in atomos_keyring::LINKED {
        let out = atomos_testkit::run::command("dpkg")
            .args(["-S", &format!("/usr/lib/x86_64-linux-gnu/{library}")])
            .env("LANG", "C")
            .output()
            .expect("dpkg runs; the mechanism stage checks that it is installed");
        let said = String::from_utf8_lossy(&out.stdout);
        let package = said.split(':').next().unwrap_or_default().trim().to_owned();
        assert!(out.status.success(), "{library}: {said}");
        assert!(
            atomos_modules::keyring::LINKS.contains(&package.as_str())
                || EVERY_IMAGE.contains(&package.as_str()),
            "{library} comes with {package}, which nothing installs"
        );
    }
}

/// A machine whose vault its TPM opens (decision 0258): a password from the
/// vault, as [`every_library_the_keyring_links_comes_with_a_vault`] has.
const TPM: (&str, &str) = (
    "networks:\n  - name: external\n    internet: exposed\n",
    "networks:\n  - network: external\n    pppoe:\n      username: isp\n      password: \
     vault:isp\nvault:\n  unlock: tpm\n",
);

/// The unit that opens the passphrase the TPM keeps.
const OPEN: &str = "/etc/systemd/system/atomos-vault-open.service";

/// The unit that seals it again in full.
const SEAL: &str = "/etc/systemd/system/atomos-vault-seal.service";

/// The unit that makes the ESP's directory it is kept in.
const DIRECTORY: &str = "/etc/systemd/system/atomos-vault-directory.service";

/// The unit that marks in the TPM that the vault is sealed in full.
const MARK: &str = "/etc/systemd/system/atomos-vault-mark.service";

/// Decision 0065's barrier.
const BARRIER: &str = "/etc/systemd/system/systemd-pcrphase-sysinit.service.d/10-atomos.conf";

#[test]
fn the_tpm_s_way_is_one_step_more_with_the_tpm_stack_and_no_other_way_has_it() {
    let (asked, steps) = asked_and_steps(&common::on(TPM.0, TPM.1));
    // The libraries', the TPM's and the units' that run the keyring: one
    // more than every other way's.
    assert_eq!(steps, 3);
    // The stack systemd reaches the TPM through, as Debian's packages meet
    // it, and the tools the units ask it for its NV indices with and mark
    // it with.
    for package in atomos_modules::systemd::TPM_STACK
        .iter()
        .copied()
        .chain(["tpm2-tools"])
    {
        assert!(
            asked.contains(&package.to_owned()),
            "{package} in {asked:?}"
        );
    }
    let typed = common::build_on(
        TPM.0,
        &TPM.1.replace("unlock: tpm", "unlock: passphrase"),
        &Recording::default(),
    );
    for unit in [OPEN, SEAL, DIRECTORY, MARK, BARRIER] {
        assert!(!typed.exists(unit), "{unit} where no TPM opens the vault");
    }
}

#[test]
fn the_passphrase_the_tpm_keeps_opens_before_sysinit_and_the_barrier_holds() {
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let open = text(&image, OPEN);
    // Opened by the image's signed PCR policy alone, before sysinit.target
    // and the units that read it, after every unit of systemd's that
    // measures into a PCR before then; only where atomos-init handed one on.
    for line in [
        "\nExecStart=/usr/bin/systemd-creds decrypt --name=atomos-vault \
         --tpm2-signature=/run/systemd/tpm2-pcr-signature.json /run/atomos-init/vault.tpm \
         /run/atomos-vault/opened\n",
        "\nDefaultDependencies=no\n",
        "\nConditionPathExists=/run/atomos-init/vault.tpm\n",
        "\nRuntimeDirectory=atomos-vault\n",
        "\nRuntimeDirectoryPreserve=yes\n",
        "\nWantedBy=sysinit.target\n",
        "\nUser=root\n",
        "\nDevicePolicy=closed\n",
        "\nDeviceAllow=/dev/tpmrm0 rw\n",
        "\nCapabilityBoundingSet=\n",
        "\nRestrictAddressFamilies=none\n",
    ] {
        assert!(open.contains(line), "{line:?}: {open}");
    }
    let before = unit_list(&open, "Before=");
    for unit in [
        "sysinit.target",
        "atomos-early-unlock.service",
        "atomos-keyring.service",
    ] {
        assert!(before.contains(&unit), "{unit}: {open}");
    }
    let after = unit_list(&open, "After=");
    for unit in [
        "tpm2.target",
        "systemd-tpm2-setup-early.service",
        "systemd-tpm2-setup.service",
        "systemd-pcrmachine.service",
        "systemd-pcrfs-root.service",
    ] {
        assert!(after.contains(&unit), "{unit}: {open}");
    }
    assert!(image.exists("/etc/systemd/system/sysinit.target.wants/atomos-vault-open.service"));
    // Decision 0065's barrier: the measurement that ends the moment holds,
    // or the machine stops, before any network.
    let barrier = text(&image, BARRIER);
    for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
        assert!(barrier.contains(line), "{line:?}: {barrier}");
    }
}

#[test]
fn a_staged_passphrase_is_sealed_again_in_full_in_its_order_and_taken_away() {
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let seal = text(&image, SEAL);
    // Sealed where the keyring left the passphrase, after it, to the image's
    // policy key for PCR 11 and to PCR 7 and PCR 12 -- PCR 12 read as
    // noughts first -- under a name of its own on the ESP, what a sealing
    // cut short left taken away first, synced before it takes the seal's
    // name, the ESP synced again; the passphrase taken away however it
    // ended.
    let policed = atomos_init::sealed_key::Pcrs(atomos_init::sealed_key::POLICED);
    let bound = atomos_init::sealed_key::Pcrs(atomos_init::sealed_key::BOUND);
    let sealed = format!(
        "\nExecStart=/usr/bin/systemd-creds encrypt --name=atomos-vault \
         --with-key=tpm2-with-public-key \
         --tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem \
         --tpm2-public-key-pcrs={policed} --tpm2-pcrs={bound} \
         /run/atomos-keyring/seal/passphrase /efi/EFI/atomos/vault/vault.new\n"
    );
    for line in [
        sealed.as_str(),
        "\nExecStartPre=/usr/bin/rm -f /efi/EFI/atomos/vault/vault.new\n",
        "\nExecStopPost=/usr/bin/rm -f /run/atomos-keyring/seal/passphrase\n",
        "\nConditionPathExists=/run/atomos-keyring/seal/passphrase\n",
        // Wanted, and each path optional: nothing that fails before it
        // starts skips the removal of the passphrase it was left.
        "\nWants=atomos-vault-directory.service\n",
        "\nReadWritePaths=-/efi/EFI/atomos/vault -/run/atomos-keyring/seal\n",
        "\nWantedBy=multi-user.target\n",
        "\nDeviceAllow=/dev/tpmrm0 rw\n",
    ] {
        assert!(seal.contains(line), "{line:?}: {seal}");
    }
    let after = unit_list(&seal, "After=");
    for unit in [
        "atomos-keyring.service",
        "tpm2.target",
        "atomos-vault-directory.service",
    ] {
        assert!(after.contains(&unit), "{unit}: {seal}");
    }
    assert_eq!(
        seal.lines()
            .filter(|line| line.starts_with("ExecStartPost="))
            .collect::<Vec<_>>(),
        [
            "ExecStartPost=/usr/bin/sync -f /efi/EFI/atomos/vault/vault.new",
            "ExecStartPost=/usr/bin/mv -T /efi/EFI/atomos/vault/vault.new \
             /efi/EFI/atomos/vault/vault.tpm",
            "ExecStartPost=/usr/bin/sync -f /efi/EFI/atomos/vault/vault.tpm",
            // Said, last, for the unit that marks (decision 0258).
            "ExecStartPost=/usr/bin/touch /run/atomos-keyring/seal/sealed-in-full",
        ]
    );
    // PCR 12 read before anything is sealed, and why not said.
    assert!(seal.contains("pcr-sha256/12"), "{seal}");
    assert!(seal.contains("decision 0065"), "{seal}");
    assert!(!seal.contains("recovery passphrase"), "Q-484: {seal}");
    // The directory, made where the ESP has none by a unit that runs `mkdir`
    // alone: the one that seals writes its own directory, never the machine
    // ID beside it.
    let directory = text(&image, DIRECTORY);
    for line in [
        "\nConditionPathIsDirectory=!/efi/EFI/atomos/vault\n",
        "\nExecStart=/usr/bin/mkdir /efi/EFI/atomos/vault\n",
        "\nReadWritePaths=/efi/EFI/atomos\n",
        "\nDevicePolicy=closed\n",
    ] {
        assert!(directory.contains(line), "{line:?}: {directory}");
    }
    assert!(!directory.contains("tpmrm0"), "{directory}");
}

#[test]
fn the_passphrase_opened_is_the_copy_pid_1_held_to_how_atomos_seals_it() {
    // PID 1 reads the ESP's seal where the unit that seals it writes it, and
    // hands a copy on where the unit that opens it looks, said staged or
    // refused where the claim and the keyring read it
    // (atomos_init::sealed_key).
    use atomos_config::schema::vault;
    use atomos_init::sealed_key::VAULT;
    assert_eq!(
        format!("{}/{}", atomos_init::esp::RUNNING_AT, VAULT.sealed),
        vault::SEALED
    );
    for (pid_1, runtime) in [
        (VAULT.handed, vault::HANDED),
        (VAULT.refused, vault::REFUSED),
        (VAULT.none, vault::NONE),
        (VAULT.staged.unwrap_or_default(), vault::STAGED),
    ] {
        assert_eq!(format!("/{pid_1}"), runtime);
    }
    // A staged seal is bound to PCR 7 alone, what atomos Setup seals it to.
    assert_eq!(VAULT.stage_bound, Some(1 << 7));
}

/// The shell line of `unit`'s first `<key>=/bin/sh -c`, as systemd hands it
/// to the shell: unquoted, `$$` a `$` again.
fn shell_line(unit: &str, key: &str) -> String {
    let quoted = unit
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=/bin/sh -c \"")))
        .expect("a shell line");
    quoted
        .strip_suffix('"')
        .expect("quoted whole")
        .replace("\\\"", "\"")
        .replace("\\'", "'")
        .replace("$$", "$")
}

/// What a shell line of the vault's units meets: PCR 12 as it reads -- not
/// there where none -- whether atomos-init marked the seal staged, and the
/// NV indices the TPM lists -- none where it cannot be asked.
#[derive(Clone, Copy)]
struct Met<'a> {
    pcr: Option<&'a str>,
    staged: bool,
    listed: Option<&'a str>,
}

/// What `line` did where it met `met`: whether it ended well, what it said
/// on standard error, and the commands it gave the TPM's tools to define
/// and count, one a line. Run by `/bin/sh` as the unit runs it, the
/// kernel's and atomos-init's places and the TPM's tools a directory's of
/// the test's own.
fn checked_at(line: &str, met: Met<'_>) -> (bool, String, String) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-pcr-12-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let (read, mark, asked) = (at.join("pcr-12"), at.join("vault-staged"), at.join("asked"));
    if let Some(value) = met.pcr {
        std::fs::write(&read, format!("{value}\n")).expect("written");
    }
    if met.staged {
        std::fs::write(&mark, "staged\n").expect("written");
    }
    let listing = match met.listed {
        Some(listed) => format!("printf '%s' '{listed}'"),
        None => "echo 'ERROR: no TPM answered' >&2; exit 1".to_owned(),
    };
    for (tool, body) in [
        ("tpm2_nvreadpublic", listing),
        (
            "tpm2_nvdefine",
            format!("echo \"nvdefine $*\" >>'{}'", asked.display()),
        ),
        (
            "tpm2_nvincrement",
            format!("echo \"nvincrement $*\" >>'{}'", asked.display()),
        ),
    ] {
        // Written by a process of its own (§5d rule 36).
        atomos_testkit::executable::write(at.join(tool), format!("#!/bin/sh\n{body}\n"), 0o755);
    }
    let line = line
        .replace(
            "/sys/class/tpm/tpm0/pcr-sha256/12",
            &read.display().to_string(),
        )
        .replace(
            atomos_config::schema::vault::STAGED,
            &mark.display().to_string(),
        )
        .replace("/usr/bin/tpm2_", &format!("{}/tpm2_", at.display()));
    let ran = atomos_testkit::run::Run::new("/bin/sh")
        .args(["-c", &line])
        .output()
        .unwrap_or_else(|error| panic!("the unit's line runs: {}", atomos_error::said(&error)));
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
        std::fs::read_to_string(&asked).unwrap_or_default(),
    )
}

/// The TPM's list of its NV indices, as `tpm2_nvreadpublic` 5.7 begins
/// each: the minimum's counter alone, and beside it the vault's mark.
const UNMARKED: &str = "0x1a70001:\n  name: 000b\n";
const MARKED: &str = "0x1a70001:\n  name: 000b\n0x1a70005:\n  name: 000b\n";

#[test]
fn a_staged_seal_opens_and_a_full_one_is_sealed_where_nothing_configured_the_boot_alone() {
    // Decision 0258: the seal atomos Setup staged is not bound to PCR 12, so
    // the unit that opens it opens it where PCR 12 holds noughts alone -- as
    // a full seal, bound to it, opens -- and one sealed in full opens as
    // its binding says. The unit that seals seals to noughts alone.
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let (open, seal) = (
        shell_line(&text(&image, OPEN), "ExecStartPre"),
        shell_line(&text(&image, SEAL), "ExecStartPre"),
    );
    let noughts = "0".repeat(64);
    let measured = format!("{}1", "0".repeat(63));
    let at = |pcr: Option<&str>, staged: bool| {
        let met = Met {
            pcr,
            staged,
            listed: Some(UNMARKED),
        };
        let (ended, said, _) = checked_at(&open, met);
        (ended, said)
    };
    // Sealed in full: opened, whatever PCR 12 holds, which binds it.
    assert_eq!(at(Some(&measured), false), (true, String::new()));
    assert_eq!(at(None, false), (true, String::new()));
    // Staged: opened at a boot nothing configured from outside the image.
    assert_eq!(at(Some(&noughts), true), (true, String::new()));
    let (opened, said) = at(Some(&measured), true);
    assert!(!opened, "{said}");
    assert!(
        said.contains(&format!("PCR 12 holds {measured}, not noughts"))
            && said.contains("(decision 0258): the vault stays shut"),
        "{said}"
    );
    let (opened, said) = at(Some(""), true);
    assert!(!opened && said.contains("not noughts"), "{said}");
    let (opened, said) = at(None, true);
    assert!(!opened && said.contains("PCR 12 cannot be read"), "{said}");
    // Sealed again in full to noughts alone, the mark aside.
    let sealed_at = |pcr: Option<&str>| {
        let met = Met {
            pcr,
            staged: false,
            listed: None,
        };
        let (ended, said, _) = checked_at(&seal, met);
        (ended, said)
    };
    assert_eq!(sealed_at(Some(&noughts)), (true, String::new()));
    let (sealed, said) = sealed_at(Some(&measured));
    assert!(
        !sealed && said.contains("the vault is not sealed to it (decision 0065)"),
        "{said}"
    );
    let (sealed, said) = sealed_at(None);
    assert!(
        !sealed && said.contains("no TPM to seal its vault to"),
        "{said}"
    );
}

#[test]
fn a_staged_seal_is_never_opened_once_the_tpm_keeps_the_mark_of_the_full_one() {
    // Decision 0258, the coordinator's of 2026-12-22: the TPM's mark at
    // 0x01A70005, defined once the vault is sealed in full, keeps a staged
    // copy put back from ever opening again -- and one the TPM cannot be
    // asked about is not opened either. A full seal opens either way.
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let open = shell_line(&text(&image, OPEN), "ExecStartPre");
    let noughts = "0".repeat(64);
    let met = |staged: bool, listed: Option<&'static str>| Met {
        pcr: Some(&noughts),
        staged,
        listed,
    };
    assert!(checked_at(&open, met(true, Some(UNMARKED))).0);
    let (opened, said, asked) = checked_at(&open, met(true, Some(MARKED)));
    assert!(
        !opened
            && said.contains("the TPM keeps the mark that this machine sealed its vault in full")
            && said.contains("the vault stays shut"),
        "{said}"
    );
    assert_eq!(
        asked, "",
        "nothing defined or counted by the unit that opens"
    );
    let (opened, said, _) = checked_at(&open, met(true, None));
    assert!(
        !opened && said.contains("the TPM could not be asked for its NV indices"),
        "{said}"
    );
    assert!(checked_at(&open, met(false, Some(MARKED))).0);
    assert!(checked_at(&open, met(false, None)).0);
}

#[test]
fn the_mark_is_made_once_after_the_full_seal_opened_or_was_made_and_never_before() {
    // Decision 0258: the unit that marks runs after the opening held, where
    // the seal opened was the full one or the unit that seals made it at
    // this start -- never on the staged seal alone, which the mark would
    // keep shut for good -- and defines the counter with the brake anchor's
    // attributes and counts it once, nothing where it is there already.
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let unit = text(&image, MARK);
    for line in [
        "\nRequires=atomos-vault-open.service\n",
        "\nConditionPathExists=/run/atomos-init/vault.tpm\n",
        "\nConditionPathExists=|!/run/atomos-init/vault-staged\n",
        "\nConditionPathExists=|/run/atomos-keyring/seal/sealed-in-full\n",
        "\nEnvironment=TPM2TOOLS_TCTI=device:/dev/tpmrm0\n",
        "\nDeviceAllow=/dev/tpmrm0 rw\n",
        "\nWantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line:?}: {unit}");
    }
    let after = unit_list(&unit, "After=");
    for wanted in ["atomos-vault-open.service", "atomos-vault-seal.service"] {
        assert!(after.contains(&wanted), "{wanted}: {unit}");
    }
    assert!(image.exists("/etc/systemd/system/multi-user.target.wants/atomos-vault-mark.service"));
    // The unit that seals says it sealed in full, last, for it.
    let seal = text(&image, SEAL);
    assert!(
        seal.contains("\nExecStartPost=/usr/bin/touch /run/atomos-keyring/seal/sealed-in-full\n"),
        "{seal}"
    );
    let marking = shell_line(&unit, "ExecStart");
    let met = |listed| Met {
        pcr: None,
        staged: false,
        listed,
    };
    let (marked, said, asked) = checked_at(&marking, met(Some(UNMARKED)));
    assert!(marked, "{said}");
    assert_eq!(
        asked,
        "nvdefine 0x1a70005 -C o -s 8 -a 0x2040014\nnvincrement -C 0x1a70005 0x1a70005\n"
    );
    assert_eq!(
        checked_at(&marking, met(Some(MARKED))),
        (true, String::new(), String::new())
    );
    let (marked, _, asked) = checked_at(&marking, met(None));
    assert!(!marked && asked.is_empty());
}

/// The units a unit file's `key` lines name, every line of it.
fn unit_list<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    unit.lines()
        .filter_map(|line| line.strip_prefix(key))
        .flat_map(str::split_whitespace)
        .collect()
}

#[test]
fn the_barrier_is_one_file_of_one_writer_where_the_host_key_is_sealed_too() {
    // SSH on a machine without a pool seals its host key to the TPM and lays
    // decision 0065's barrier; the vault's units share it rather than write
    // it a second time (one file, one writer).
    let sealed_both = format!(
        "{}users:\n  - name: ada\n    service: false\nssh:\n  reachable_from: [external]\n  \
         users:\n    - user: ada\n      keys:\n        - ssh-ed25519 \
         AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n",
        TPM.1
    );
    let image = common::build_on(TPM.0, &sealed_both, &Recording::default());
    for unit in [OPEN, SEAL, DIRECTORY, BARRIER] {
        assert!(image.exists(unit), "{unit}");
    }
    assert!(image.exists("/etc/systemd/system/atomos-ssh-host-key-seal.service"));
}

/// Verifies: REQ-IMAGE-349. Technique: partition. Oracle: specification.
/// The step whose units seal the vault's passphrase to the TPM uses the
/// TPM Software Stack -- systemd's feature `tpm` and the device's TCTI --
/// as typed needs, each written as its interface's text; no other way of
/// opening the vault uses it (the ways: the TPM's, the passphrase's).
#[test]
fn the_tpm_s_way_needs_the_tpm_stack_and_the_passphrase_s_needs_nothing() {
    use std::collections::BTreeSet;

    let needs = |config: &Config| -> Vec<BTreeSet<atomos_composition::Need>> {
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::keyring::ID)
            .into_iter()
            .map(|planned| planned.step.uses.clone())
            .filter(|uses| !uses.is_empty())
            .collect()
    };
    let stack: BTreeSet<_> = atomos_modules::systemd::tpm_stack().into_iter().collect();
    assert_eq!(
        stack
            .iter()
            .map(atomos_composition::Need::text)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "interface:feature:systemd:tpm".to_owned(),
            "interface:soname:libtss2-tcti-device.so.0".to_owned(),
        ])
    );
    assert_eq!(needs(&common::on(TPM.0, TPM.1)), [stack]);
    assert_eq!(
        needs(&common::on(
            TPM.0,
            &TPM.1.replace("unlock: tpm", "unlock: passphrase")
        )),
        Vec::<BTreeSet<_>>::new()
    );
}
