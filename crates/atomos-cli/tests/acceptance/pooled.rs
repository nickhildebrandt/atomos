// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, is sealed (Q-439):
//! an administrator verifies it with the key the machine escrowed to them,
//! and a file changed after it was sealed fails.

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_secret::SecretBox;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, credential, described, plain};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::sealing::{self, ESCROW};

use super::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, tail,
};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, output, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::logged_in_as;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, common_name, every_pool_claim_holds, root_logs_in};

/// A virtual machine with a pool, which gets OpenZFS, that root logs in to
/// by the key its build made, and whose vault its hypervisor opens.
const POOLED_CONFIGURATION: &str = "data/machines/pooled/pooled.atomos.yaml";

/// The pooled machine built in `at` and booted under Secure Boot, once
/// every claim it makes about itself held and root logs in: the machine,
/// the port its SSH is reached at, root's key, and what it said.
pub(crate) fn booted_on_its_pool(at: &Path) -> (Machine, u16, PathBuf, String) {
    let own = pooled_built(at);
    let (machine, port) = pooled_started(at, at, &own);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    every_claim_it_makes_about_itself(&said, &[], 20);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
}

/// The pooled machine built in `at` for a test, signed with the same key
/// as the signed image's test signs its own: the passphrase of its own
/// vault, which its hypervisor is handed.
pub(crate) fn pooled_built(at: &Path) -> String {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    vault_secret(at, "passphrase_pooled")
}

/// The pooled machine built in `at` ([`pooled_built`]) started under Secure
/// Boot from its disk, its own passphrase `own` handed to it, with what
/// QEMU keeps of this start in `workspace`: the machine, and the port its
/// SSH is reached at.
pub(crate) fn pooled_started(at: &Path, workspace: &Path, own: &str) -> (Machine, u16) {
    pooled_started_as(at, workspace, own, (None, &[]))
}

/// [`pooled_started`], its real-time clock starting at `clock` where one is
/// given -- the host's moment otherwise -- and `handed` handed to it beside
/// its passphrase.
pub(crate) fn pooled_started_as(
    at: &Path,
    workspace: &Path,
    own: &str,
    (clock, handed): (Option<&machine::Moment>, &[machine::Credential]),
) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            workspace,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                clock: clock.cloned(),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: std::iter::once(credential("atomos.vault", own))
                    .chain(handed.iter().cloned())
                    .collect(),
                ports: vec![asked(workspace)],
                ..described(workspace)
            },
        )
    })
}

/// What the unit that creates the pool `data` says just before
/// `zpool create` runs.
const CREATING: &str = "creating the pool data on ";

/// What the kernel says as the machine starts again, once systemd has
/// stopped everything for a reboot.
const RESTARTING: &str = "reboot: Restarting system";

/// Q-370 against a reboot asked at the first start while the pool is
/// created: the pooled machine built in `at`, once it says it creates its
/// pool, told Ctrl-Alt-Del at its console -- which the kernel hands to
/// systemd, which starts `ctrl-alt-del.target`, the reboot: the way a person
/// asks for one before anything else runs -- and started again. Nothing fails
/// to start in the shutdown nor in the start after: the creation is ended
/// or finished before the ESP its GUID is kept on is unmounted, and the
/// pool's import, still to start, is cancelled rather than started with the
/// ESP gone. The pool is this machine's at the start after, imported by the
/// GUID its ESP keeps (`storage:imported/data`) -- created again where
/// nothing was committed, or kept as the one it made -- every claim about
/// it and every other holding.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn kept_as_its_own_after_a_reboot_asked_while_it_is_created(at: &Path) {
    let own = pooled_built(at);
    let (machine, _) = pooled_started(at, at, &own);
    let creating = plain(&machine.until(&[CREATING], Timeout::Boot.duration()));
    assert!(
        creating.contains(CREATING),
        "the first start did not create its pool:\n{}",
        tail(&creating)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    let said = plain(&machine.until(&[RESTARTING, "TESTD summary"], Timeout::Boot.duration() * 2));
    assert!(
        said.contains(RESTARTING),
        "the reboot asked was not done:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    every_pool_claim_holds(&said);
    every_claim_it_makes_about_itself(&said, &[], 20);
    // Both starts, the shutdown between them included.
    nothing_failed_to_start(&said);
}

/// The pooled machine built in `at` and booted under Secure Boot: every claim
/// it makes about itself holds, OpenZFS loads signed by the db key and of
/// one build with its programs, nothing is tainted as unsigned, and the pool
/// its first start created is mounted, every claim about it holding.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn loads_the_openzfs_its_build_signed(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );

    let (loaded, answered) = logged_in_as(
        "root",
        port,
        &root,
        "set -e; modprobe zfs; echo \"version $(cat /sys/module/zfs/version)\"; \
         echo \"signer $(modinfo -F signer zfs)\"; echo \"tainted $(cat /proc/sys/kernel/tainted)\"; \
         echo \"enforced $(cat /sys/module/module/parameters/sig_enforce)\"; zpool version",
    );
    assert!(
        loaded,
        "zfs did not load:\n{answered}\n{}",
        tail(&plain(&machine.said()))
    );
    let line = |name: &str| {
        answered
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name}:\n{answered}"))
            .trim()
            .to_owned()
    };
    assert!(line("version").starts_with("2.4.5"), "{answered}");
    assert_eq!(line("enforced"), "Y", "{answered}");
    assert_eq!(
        line("signer"),
        common_name(&at.join("keys/secure-boot-db.crt").display().to_string()),
        "signed by the db key"
    );
    // TAINT_UNSIGNED_MODULE, `E`: a module that loaded without a signature
    // the kernel believes. OpenZFS taints as out of tree and by its licence,
    // which says nothing of its signature.
    let tainted: u64 = line("tainted").parse().expect("a number");
    assert_eq!(
        tainted & (1 << 13),
        0,
        "a module loaded unsigned: {tainted}"
    );
    assert!(
        answered.contains("zfs-2.4.5") && answered.contains("zfs-kmod-2.4.5"),
        "the programs and the module are not of one build:\n{answered}"
    );

    // M19.4 and Q-370: the pool created at this first start on the
    // partition the build marked, imported and mounted by the image's own
    // units under Secure Boot: every claim about it holds, its scrub and its
    // trim run under their confinement among them.
    created_on_its_member(&said, "data", &output(at, "qcow2"), "/dev/vda");
    let (mounted, answered) = logged_in_as("root", port, &root, "findmnt -n -o SOURCE,FSTYPE /srv");
    assert!(
        mounted && answered.contains("data/srv zfs"),
        "not mounted:\n{answered}"
    );
    every_pool_claim_holds(&said);
    drop(machine);
}

/// That the sealed journal verified (`passed`, journalctl having said
/// `answered`) -- and where it did not, what moved the machine's clock this
/// boot, for a seal that failed on the order of its entries ("Older entry
/// after newer tag", 2026-12-18, four runs, no evidence kept): chrony's
/// steps and journald's own lines -- a time jump it rotated on -- each with
/// the wall clock and the monotonic one, and the clock's state now.
fn verified_or_accounted(passed: bool, answered: &str, port: u16, root: &Path) {
    assert!(
        passed,
        "the sealed journal did not verify:\n{answered}\n{}",
        logged_in_as(
            "root",
            port,
            root,
            "journalctl --boot --no-pager --output=short-monotonic --unit=chrony.service \
         --unit=systemd-journald.service; journalctl --boot --no-pager --output=short-full \
         --unit=chrony.service --lines=20; chronyc -n tracking; timedatectl",
        )
        .1
    );
}

/// What `script` says, run by root on the machine through `port` with
/// `root`'s key, held to have run.
pub(crate) fn as_root(port: u16, root: &Path, script: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    assert!(ran, "root's script did not run:\n{script}\n{said}");
    said
}

/// The pooled machine built in `at`, its journal sealed (Q-439, decision
/// 0083): the claims `journal:sealed` and
/// `journal:sealing_key_never_snapshotted` held at its first start; the escrow
/// beside the journal held to the SHA-256 its console showed then -- the
/// record off the machine -- and opened by the administrator the project
/// admits, off the machine, with the key `atomos admin init` made; and
/// `journalctl` on the machine -- the oracle -- verifying every file put
/// away with the key it gives back, each sealed to its last entry and
/// continuously. Then the breakers, where only the seal notices: in a copy
/// of a file put away, an entry's time a microsecond off, which
/// `journalctl` still reads, fails at the tag that seals it; and a key of
/// another pair verifies nothing. Last, a copy of the journal's directory
/// verified off the machine by `atomos journal verify` (decisions 0093 and
/// 0095), and a copy holding the changed file failing it.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn seals_its_journal_against_a_changed_file(at: &Path) {
    use atomos_testkit::sealed::{
        Said, TAG_FAILED, another_key, header, realtime_flipped, said as oracle, verification,
    };
    let (machine, port, root, said) = booted_on_its_pool(at);
    // Sealed, and no copy of the key anywhere on the machine (Q-454).
    for claim in ["journal:sealed", "journal:sealing_key_never_snapshotted"] {
        assert!(
            super::booted::reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    let recorded = said
        .lines()
        .find_map(|line| {
            let (_, rest) = line.split_once("SHA-256 SHA256:")?;
            let (digest, _) = rest.split_once(',')?;
            Some(format!("SHA256:{digest}"))
        })
        .unwrap_or_else(|| {
            panic!(
                "the console showed no SHA-256 of the escrow:\n{}",
                tail(&said)
            )
        });
    let own = "/var/log/journal/$(cat /etc/machine-id)";
    let escrow = as_root(port, &root, &format!("cat {own}/{ESCROW}"));
    let administrator = PrivateKey::read(
        &std::fs::read_to_string(super::vaulted::ADMINISTRATOR_KEY).expect("the key"),
        &SecretBox::new(PASSPHRASE.into()),
    )
    .expect("the administrator's key opens");
    let key = sealing::opened(&escrow, &recorded, &administrator).expect("the escrow opens");

    // The journal so far put away, sealed as it is.
    as_root(
        port,
        &root,
        "echo atomos-sealed-line | systemd-cat -t atomos-claim && journalctl --sync && \
         journalctl --rotate",
    );
    let listed: Vec<String> = as_root(port, &root, &format!("ls {own}/system@*.journal"))
        .lines()
        .map(str::to_owned)
        .collect();
    let every: Vec<&Path> = listed.iter().map(Path::new).collect();
    let named: Vec<&str> = listed.iter().map(String::as_str).collect();
    let ran = |command: Vec<String>| {
        let words: Vec<String> = command.iter().map(|word| format!("'{word}'")).collect();
        logged_in_as("root", port, &root, &words.join(" "))
    };
    let written =
        |key: &sealing::VerificationKey| -> String { key.written().expose_secret().to_string() };
    let (passed, answered) = ran(verification(&written(&key), &named));
    verified_or_accounted(passed, &answered, port, &root);
    for file in &named {
        let shown = ran(header(file));
        assert_eq!(
            oracle(file, (&shown.1, shown.0), (&answered, passed)),
            Said::Sealed { continuous: true },
            "{file}:\n{}\n{answered}",
            shown.1
        );
    }

    // The breaker the seal alone notices: an entry's time a microsecond off
    // in a copy of the first file put away -- read so by journalctl, and
    // failed at its tag.
    let changed = "/var/tmp/atomos-changed.journal";
    let now = as_root(
        port,
        &root,
        &format!(
            "cp '{}' {changed} && {}",
            every[0].display(),
            realtime_flipped(changed)
        ),
    );
    let now = now.trim();
    let exported = as_root(
        port,
        &root,
        &format!("journalctl --file={changed} --output=export | grep -a '^__REALTIME_TIMESTAMP='"),
    );
    assert!(
        exported
            .lines()
            .any(|line| line == format!("__REALTIME_TIMESTAMP={now}")),
        "journalctl does not read the changed time {now}:\n{exported}"
    );
    let (passed, answered) = ran(verification(&written(&key), &[changed]));
    assert!(!passed, "a changed file verified:\n{answered}");
    assert!(
        answered.contains(TAG_FAILED),
        "not the seal that failed it:\n{answered}"
    );

    // And a key of another pair verifies none of the files left alone.
    let other = sealing::VerificationKey::read(&another_key(&written(&key))).expect("a key");
    let (passed, answered) = ran(verification(&written(&other), &named));
    assert!(!passed, "a file verified with another key:\n{answered}");
    assert!(answered.contains(TAG_FAILED), "{answered}");

    // The file journald still writes, proved to its last seal off the
    // machine once journald sealed an entry of it -- an epoch after the
    // rotation, which the copy waits for by what journalctl says of it.
    let active = as_root(port, &root, &format!("ls {own}/system.journal"));
    active_file_sealed(port, &root, active.trim(), &written(&key));
    verified_by_the_command_line(at, (port, &root, own), (&every, changed), &recorded);
    drop(machine);
}

/// Once the file journald still writes, `active` on the machine reached at
/// `port` as root by `root`'s key, holds an entry sealed, as journalctl on
/// the machine -- the oracle -- says it, verifying it with `key`.
///
/// journalctl says a sealed file "Validated from" its first entry "to" the
/// end of its last seal's epoch, and a file rotated a moment ago says that
/// too: journald seals a new file's header at once, in a tag before any
/// entry, whose epoch ends after the entries written within it (stage 3 at
/// d03b39fa, and again here on 2026-12-16 with a span that held nothing
/// sealed). Every later tag follows the entries written before it --
/// journald appends one as the first entry of a new epoch is written
/// (`journal_file_maybe_append_tag`) -- so the end it names moving past the
/// one first said is a seal over entries that were there then. An entry is
/// written before each question, so that the next epoch's first one comes;
/// waited for within a boot's bound, a few epochs of a minute
/// ([`sealing::INTERVAL`]), and failed naming what it said last.
fn active_file_sealed(port: u16, root: &Path, active: &str, key: &str) {
    use atomos_testkit::sealed::{Heard, Validated, heard, verification};
    let words: Vec<String> = verification(key, &[active])
        .iter()
        .map(|word| format!("'{word}'"))
        .collect();
    let asked = format!(
        "echo atomos-sealed-epoch | systemd-cat -t atomos-claim && journalctl --sync && {}",
        words.join(" ")
    );
    let deadline = std::time::Instant::now() + Timeout::Boot.duration();
    let mut first_said: Option<String> = None;
    loop {
        let (passed, said) = logged_in_as("root", port, root, &asked);
        if let Heard::Passed(Validated {
            span: Some((_, sealed_to)),
            entries: true,
            ..
        }) = heard(active, &said, passed)
        {
            // Seconds as journalctl writes them, `YYYY-MM-DD HH:MM:SS`,
            // which order as their text does.
            match &first_said {
                Some(first) if sealed_to > *first => return,
                Some(_) => {}
                None => first_said = Some(sealed_to),
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "journald sealed no entry of {active} within {:?}, its seal's epoch still ending \
             at {first_said:?}:\n{said}",
            Timeout::Boot.duration()
        );
        // A pause between questions, a tenth of an epoch: no bound.
        std::thread::sleep(sealing::INTERVAL / 10);
    }
}

/// The journal of the pooled machine built in `at`, reached at `own`
/// through `port` as root by `root`'s key, verified off the machine by the
/// command line (decisions 0093 and 0095): every file of `every` put away
/// sealed, the file still written said so and listed with its span; a copy
/// whose first file says it is still written, and a copy holding the file
/// `changed`, failing the command; the escrow held to `recorded`.
fn verified_by_the_command_line(
    at: &Path,
    (port, root, own): (u16, &Path, &str),
    (every, changed): (&[&Path], &str),
    recorded: &str,
) {
    use atomos_testkit::sealed::TAG_FAILED;
    // And off the machine, by the command line (decisions 0093 and 0095):
    // the journal's directory copied, the escrow with it, and verified by
    // atomos itself, no journalctl run -- every file put away sealed, the
    // one journald writes proved to its last seal and its entries after it
    // said apart; then a copy holding the changed file fails the command,
    // whatever it is named and whatever its header's state says.
    let copy = at.join("journal-copy");
    copied_off(port, root, own, &copy, &[]);
    let (code, said) = verified_off_the_machine(at, &copy, recorded);
    assert_eq!(code, Some(0), "the copy did not verify:\n{said}");
    for file in every {
        let name = file.file_name().expect("a name").to_string_lossy();
        assert!(
            said.contains(&format!(
                "{name}: sealed without a gap from its first entry to its last"
            )),
            "{name} was not verified sealed:\n{said}"
        );
    }
    assert!(
        said.contains("system.journal: still being written; sealed: "),
        "{said}"
    );
    // Listed in the summary with what of it is proved, and the verifier
    // said as atomos's own: read as words, the table's borders left out,
    // as a cell wraps its text where the terminal's width ends it.
    let read: Vec<&str> = said
        .split_whitespace()
        .filter(|word| *word != "\u{2502}")
        .collect();
    let read = read.join(" ");
    for shown in [
        "Still written",
        "system.journal, sealed: ",
        "no journalctl run",
    ] {
        assert!(read.contains(shown), "{shown} is not said:\n{said}");
    }
    // The changed file under the name of a file journald writes, its state
    // set to say it is still written -- name and state are the machine's
    // to choose, outside the seal -- fails at its tag all the same.
    let set_online = at.join("journal-set-online");
    copied_off(
        port,
        root,
        own,
        &set_online,
        &[(changed, "user-4242.journal")],
    );
    let renamed = set_online.join("user-4242.journal");
    let mut bytes = std::fs::read(&renamed).expect("the copy");
    bytes[16] = 1;
    std::fs::write(&renamed, bytes).expect("written");
    let (code, said) = verified_off_the_machine(at, &set_online, recorded);
    assert_eq!(
        code,
        Some(4),
        "a changed file, renamed, did not fail:\n{said}"
    );
    assert!(
        said.contains("user-4242.journal: ") && said.contains(TAG_FAILED),
        "not the seal that failed it:\n{said}"
    );
    let changed_copy = at.join("journal-changed");
    copied_off(
        port,
        root,
        own,
        &changed_copy,
        &[(changed, "system@changed.journal")],
    );
    let (code, said) = verified_off_the_machine(at, &changed_copy, recorded);
    assert_eq!(
        code,
        Some(4),
        "a copy with a changed file did not fail:\n{said}"
    );
    assert!(
        said.contains("system@changed.journal: ") && said.contains(TAG_FAILED),
        "not the seal that failed it:\n{said}"
    );
}

/// The journal's directory `own` on the machine copied into `copy` -- the
/// escrow and every file of the journal -- and each of `more`, a file on
/// the machine, under a name of its own; through `port`, root by `root`'s
/// key.
fn copied_off(port: u16, root: &Path, own: &str, copy: &Path, more: &[(&str, &str)]) {
    std::fs::create_dir_all(copy).expect("a directory for the copy");
    let listed = as_root(port, root, &format!("cd {own} && ls -1 {ESCROW} *.journal"));
    let files = listed
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| (format!("{own}/{name}"), name.to_owned()));
    let more = more
        .iter()
        .map(|(path, name)| ((*path).to_owned(), (*name).to_owned()));
    for (path, name) in files.chain(more) {
        let encoded = as_root(port, root, &format!("base64 -w0 {path}"));
        let bytes = atomos_cryptography::base64::decode(encoded.trim())
            .unwrap_or_else(|error| panic!("{path} in base64: {}", atomos_error::said(&error)));
        std::fs::write(copy.join(name), bytes).expect("copied");
    }
}

/// What `atomos journal verify` said of the copy at `copy` of the pooled
/// machine's journal built in `at`, its escrow held to `recorded`, the
/// administrator's passphrase typed: the code it exited with, and what it
/// said.
fn verified_off_the_machine(at: &Path, copy: &Path, recorded: &str) -> (Option<i32>, String) {
    let out = crate::common::atomos(crate::common::released::alone())
        .env("ATOMOS_ADMIN_KEY", super::vaulted::ADMINISTRATOR_KEY)
        .args(["journal", "verify"])
        .args([at.join("pooled.atomos.yaml").as_os_str()])
        .args(["--from".as_ref(), copy.as_os_str()])
        .args(["--escrow-sha256", recorded])
        .stdin(format!("{PASSPHRASE}\n"))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The transcript the documentation shows (docs/cli.md).
    eprintln!("atomos journal verify of {}:\n{said}", copy.display());
    (out.status.code(), said)
}
