// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, is sealed from the
//! trusted clock on (Q-439, decision 0255), across boots with the clock
//! wrong at their start: an administrator verifies it with the key the
//! machine escrowed to them, and a file changed after it was sealed fails.

use std::path::{Path, PathBuf};

use atomos_cryptography::secret::SecretBox;
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, credential, described, plain};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::sealing::{self, ESCROW};

use super::booted::{every_claim_it_makes_about_itself, tail};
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

/// The pooled machine built in `at` and booted under Secure Boot, its
/// vault's credential handed it, once every claim it makes about itself
/// held and root logs in: the machine, the port its SSH is reached at,
/// root's key, and what it said.
pub(crate) fn booted_on_its_pool(at: &Path) -> (Machine, u16, PathBuf, String) {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    // Built for a test: the image made from it for one is signed with the
    // same key, as the signed image's test signs its own.
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "passphrase_pooled");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: vec![credential("atomos.vault", &own)],
                ports: vec![asked(at)],
                ..described(at)
            },
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    every_claim_it_makes_about_itself(&said, &[], 20);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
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

/// What a machine says of its clock and of the journal's units this boot,
/// for a seal that failed: chrony's steps and journald's own lines, each
/// with the wall clock and the monotonic one, the units that wait for the
/// clock and present the sealing key, and the journal's files.
fn accounted(port: u16, root: &Path) -> String {
    logged_in_as(
        "root",
        port,
        root,
        &format!(
            "journalctl --boot --no-pager --output=short-monotonic --unit=chrony.service \
             --unit=systemd-journald.service --unit={CLOCK_SET} --unit={SEALED_UNIT}; \
             chronyc -n tracking; timedatectl; ls -l --time-style=+%s {OWN}/"
        ),
    )
    .1
}

/// What `script` says, run by root on the machine through `port` with
/// `root`'s key, held to have run.
pub(crate) fn as_root(port: u16, root: &Path, script: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    assert!(ran, "root's script did not run:\n{script}\n{said}");
    said
}

/// The machine's own journal directory, as a script on it names it.
const OWN: &str = "/var/log/journal/$(cat /etc/machine-id)";

/// The unit that presents the sealing key to journald while the clock is
/// trusted (decision 0255).
const SEALED_UNIT: &str = "atomos-journal-sealed.service";

/// What makes `time-sync.target` mean the clock is set, until atomos's own
/// time service provides it: chrony's own unit that waits for chrony, which
/// the time module enables (decision 0255).
const CLOCK_SET: &str = "chrony-wait.service";

/// The claims of the journal's seal answered in what a boot of the machine
/// `said`: sealed, and no copy of the key anywhere on it (Q-454).
fn sealed_claims_hold(said: &str) {
    for claim in ["journal:sealed", "journal:sealing_key_never_snapshotted"] {
        assert!(
            super::booted::reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said)
        );
    }
}

/// The machine started again by root through `port` with `root`'s key,
/// once it said its claims again and root logs in: what it said this boot.
fn rebooted(machine: &Machine, port: u16, root: &Path) -> String {
    const SUMMARY: &str = "TESTD summary";
    let before = machine.said().matches(SUMMARY).count();
    as_root(port, root, "systemd-run --on-active=2 systemctl reboot");
    let deadline = std::time::Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&machine.said());
        if said.matches(SUMMARY).count() > before {
            let start = said
                .match_indices(SUMMARY)
                .nth(before.saturating_sub(1))
                .map_or(0, |(at, _)| at + SUMMARY.len());
            root_logs_in(machine, port, root);
            return said[start..].to_owned();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the machine did not start again within {:?}:\n{}",
            Timeout::Boot.duration(),
            tail(&said)
        );
        // A pause between looks, a second: no bound.
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// When, on the machine's monotonic clock this boot, `property` of `unit`.
fn monotonic(port: u16, root: &Path, unit: &str, property: &str) -> u64 {
    let said = as_root(port, root, &format!("systemctl show -P {property} {unit}"));
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("{unit} {property}: {said}"))
}

/// The pooled machine built in `at`, its journal sealed from the trusted
/// clock on (Q-439, decisions 0083 and 0255), across three boots: the clock
/// ten minutes behind at the first and ten minutes ahead at the second --
/// set by root with the seal and the time service stopped, through the
/// real-time clock `timedatectl` sets -- and right at the third, which stops
/// as every machine does. At each, chrony steps the clock before it is
/// trusted -- `chrony-wait.service`, the time module's, reaching
/// `time-sync.target` once chrony set it -- the key is presented only
/// after, and the claims
/// `journal:sealed` and `journal:sealing_key_never_snapshotted` hold. The
/// escrow beside the journal is held to the SHA-256 its console showed at
/// the first start -- the record off the machine -- and opened by the
/// administrator the project admits, off the machine, with the key `atomos
/// admin init` made; `journalctl` on the machine -- the oracle -- verifies
/// every file put away with the key it gives back: each sealed one to its
/// last entry and continuously, each boot's one file with no seal intact.
/// Then the breakers, where only the seal notices: in a copy of the first
/// file sealed, an entry's time a microsecond off, which `journalctl` still
/// reads, fails at the tag that seals it; and a key of another pair verifies
/// nothing. A copy of the journal's directory verified off the machine by
/// `atomos journal verify` (decisions 0093 and 0095), each file with no seal
/// at its boot's edge beside the start or the end of the boot's sealing, and
/// a copy holding the changed file failing it. Then journald restarted while
/// it seals: the file it sealed put away whole, and the file with no seal it
/// wrote meanwhile a pause the command line names. Then the sealed files
/// taken out of a copy, the files with no seal left in front of the one
/// still written: unmarked edges, which fail it. Last, the clock stepped back
/// while journald seals: an older entry after a newer tag, caught by
/// journalctl and the command line alike.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn seals_its_journal_from_the_trusted_clock_across_boots(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    sealed_claims_hold(&said);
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
    let escrow = as_root(port, &root, &format!("cat {OWN}/{ESCROW}"));
    let administrator = PrivateKey::read(
        &std::fs::read_to_string(super::vaulted::ADMINISTRATOR_KEY).expect("the key"),
        &SecretBox::new(PASSPHRASE.into()),
    )
    .expect("the administrator's key opens");
    let key = sealing::opened(&escrow, &recorded, &administrator).expect("the escrow opens");
    let written = key.written().expose_secret().to_string();

    three_boots(&machine, port, &root);
    a_person_s_lines_are_in_the_one_sealed_file(port, &root);

    // Every file put away, verified on the machine with the key: each
    // sealed one sealed to its last entry and continuously, each boot's
    // file with no seal intact -- one sealed file put away for each boot
    // before this one, whose own is still written, and at least one with no
    // seal for each start, beside those journald begins as the clock is
    // set back.
    let listed = put_away(port, &root);
    let (sealed, plain_files) = judged_on_the_machine(port, &root, &written, &listed);
    assert!(
        sealed.len() >= 3 && plain_files.len() >= 3,
        "{} sealed and {} with no seal, of:\n{listed:?}\n{}",
        sealed.len(),
        plain_files.len(),
        accounted(port, &root)
    );
    assert!(
        listed.iter().all(|file| !file.ends_with('~')),
        "a file was set aside:\n{listed:?}"
    );

    let changed = only_the_seal_fails(port, &root, &written, &sealed);

    // The file journald still writes, proved to its last seal.
    let active = as_root(port, &root, &format!("ls {OWN}/system.journal"));
    active_file_sealed(port, &root, active.trim(), &written);
    verified_by_the_command_line(
        at,
        (port, &root),
        (&sealed, &plain_files, changed),
        &recorded,
    );
    restarted_journald_pauses_the_seal(at, (port, &root), &written, &recorded);
    taken_away_and_written_again_fails(at, (port, &root), &written, &recorded);
    stepped_back_fails(at, (port, &root), &written, &recorded);
    drop(machine);
}

/// A person's lines on the machine reached through `port` as root by
/// `root`'s key, kept in the one sealed file (decision 0255,
/// `SplitMode=none`): uid 1000 writes a line and, an epoch on, another --
/// the machine's own file stepping the key's state meanwhile, which a file
/// of the person's own would fail on (measured, 2026-12-22) -- and no such
/// file is kept, both lines are the machine's, and the person's own
/// `journalctl --user` shows none of them.
fn a_person_s_lines_are_in_the_one_sealed_file(port: u16, root: &Path) {
    let person = "setpriv --reuid=1000 --regid=1000 --clear-groups";
    as_root(
        port,
        root,
        &format!(
            "echo atomos-person-first | {person} systemd-cat -t atomos-person && \
             for line in 1 2 3; do echo atomos-machine-$line | systemd-cat -t atomos-claim; \
             sleep 30; done && echo atomos-person-second | {person} systemd-cat -t atomos-person && \
             journalctl --sync"
        ),
    );
    let files = as_root(port, root, &format!("ls -1 {OWN}/"));
    assert!(
        !files.contains("user-"),
        "a file of a person's is kept:\n{files}"
    );
    let kept = as_root(
        port,
        root,
        &format!(
            "journalctl --file={OWN}/system.journal --identifier=atomos-person --output=cat \
             _UID=1000"
        ),
    );
    assert!(
        kept.contains("atomos-person-first") && kept.contains("atomos-person-second"),
        "a person's lines are not in the machine's file:\n{kept}"
    );
    let own = logged_in_as(
        "root",
        port,
        root,
        &format!("{person} journalctl --user --no-pager --identifier=atomos-person --output=cat"),
    )
    .1;
    assert!(
        !own.contains("atomos-person-first"),
        "a person without administration read their own lines:\n{own}"
    );
}

/// Three boots of `machine`, reached through `port` as root by `root`'s key:
/// the clock ten minutes behind at the first and ten minutes ahead at the
/// second -- set by root with the seal and the time service stopped,
/// through the real-time clock `timedatectl` sets -- and right at the third,
/// which stops as every machine does. At each, chrony steps the clock
/// before it is trusted, the key is presented only after, and the claims of
/// the seal hold.
fn three_boots(machine: &Machine, port: u16, root: &Path) {
    for (boot, shift) in [
        ("behind", Some(-600)),
        ("ahead", Some(600)),
        ("right", None),
    ] {
        if let Some(seconds) = shift {
            as_root(
                port,
                root,
                &format!(
                    "systemctl stop {SEALED_UNIT} chrony.service && timedatectl set-time \
                     \"$(date -u -d @$(( $(date +%s) + ({seconds}) )) '+%Y-%m-%d %H:%M:%S')\""
                ),
            );
        }
        let said = rebooted(machine, port, root);
        sealed_claims_hold(&said);
        let steps = stepped(port, root);
        if shift.is_some() {
            assert!(
                !steps.is_empty(),
                "{boot}: chrony did not step a clock it was set ten minutes off:\n{}",
                accounted(port, root)
            );
        }
        // The key presented once the clock was trusted, never before: once
        // chrony said it set the clock -- the wait done, not given up at
        // its bound -- and time-sync.target was reached.
        let (waited, result) = logged_in_as(
            "root",
            port,
            root,
            &format!("systemctl show -P Result {CLOCK_SET}"),
        );
        assert!(
            waited && result.trim() == "success",
            "{boot}: chrony's wait ended {result:?}:\n{}",
            accounted(port, root)
        );
        let trusted = monotonic(
            port,
            root,
            "time-sync.target",
            "ActiveEnterTimestampMonotonic",
        );
        let waited = monotonic(port, root, CLOCK_SET, "ActiveEnterTimestampMonotonic");
        let presented = monotonic(port, root, SEALED_UNIT, "InactiveExitTimestampMonotonic");
        assert!(
            waited > 0 && waited <= trusted && trusted <= presented,
            "{boot}: the key was presented at {presented} us, the clock trusted at {trusted} \
             us, chrony's wait done at {waited} us:\n{}",
            accounted(port, root)
        );
        // And every step chrony made this boot came before it: the first
        // sealed file, begun by the rotation after the key is presented, has
        // its first tag after the last step -- an epoch's tag written on the
        // clock before a step back is what fails a file with "Older entry
        // after newer tag" (QA, 2026-12-22: a tag at 11:23:00.000 on a clock
        // 1.27 s fast, chrony stepping it back at 19.99 s).
        assert!(
            steps.iter().all(|step| *step < presented),
            "{boot}: chrony stepped the clock at {steps:?} us, after the key was presented at \
             {presented} us:\n{}",
            accounted(port, root)
        );
    }
}

/// When chrony stepped the clock this boot, on the machine reached through
/// `port` as root by `root`'s key: the monotonic time of each of its "System
/// clock was stepped" lines, in microseconds, as `short-monotonic` writes it
/// (`[    23.064939] host chronyd[690]: ...`).
fn stepped(port: u16, root: &Path) -> Vec<u64> {
    let said = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=short-monotonic --unit=chrony.service",
    );
    said.lines()
        .filter(|line| line.contains("System clock was stepped by"))
        .map(|line| {
            let (seconds, micros) = line
                .trim_start_matches('[')
                .split_once(']')
                .and_then(|(time, _)| time.trim().split_once('.'))
                .unwrap_or_else(|| panic!("no monotonic time: {line}"));
            let number = |digits: &str| -> u64 {
                digits
                    .parse()
                    .unwrap_or_else(|_| panic!("no monotonic time: {line}"))
            };
            number(seconds) * 1_000_000 + number(micros)
        })
        .collect()
}

/// The breakers where the seal alone notices, on the machine reached
/// through `port` as root by `root`'s key: an entry's time a microsecond off
/// in a copy of the first of `sealed` -- read so by journalctl, and failed
/// at its tag when verified with `key` -- and a key of another pair, which
/// verifies none of `sealed`. Where the copy is.
fn only_the_seal_fails(port: u16, root: &Path, key: &str, sealed: &[String]) -> &'static str {
    use atomos_testkit::sealed::{TAG_FAILED, another_key, realtime_flipped, verification};
    // The breaker the seal alone notices: an entry's time a microsecond off
    // in a copy of the first file sealed -- read so by journalctl, and
    // failed at its tag.
    let changed = "/var/tmp/atomos-changed.journal";
    let now = as_root(
        port,
        root,
        &format!(
            "cp '{}' {changed} && {}",
            sealed[0],
            realtime_flipped(changed)
        ),
    );
    let now = now.trim();
    let exported = as_root(
        port,
        root,
        &format!("journalctl --file={changed} --output=export | grep -a '^__REALTIME_TIMESTAMP='"),
    );
    assert!(
        exported
            .lines()
            .any(|line| line == format!("__REALTIME_TIMESTAMP={now}")),
        "journalctl does not read the changed time {now}:\n{exported}"
    );
    let ran = |command: Vec<String>| {
        let words: Vec<String> = command.iter().map(|word| format!("'{word}'")).collect();
        logged_in_as("root", port, root, &words.join(" "))
    };
    let (passed, answered) = ran(verification(key, &[changed]));
    assert!(!passed, "a changed file verified:\n{answered}");
    assert!(
        answered.contains(TAG_FAILED),
        "not the seal that failed it:\n{answered}"
    );
    // And a key of another pair verifies none of the sealed files.
    let other = another_key(key);
    let named: Vec<&str> = sealed.iter().map(String::as_str).collect();
    let (passed, answered) = ran(verification(&other, &named));
    assert!(!passed, "a file verified with another key:\n{answered}");
    assert!(answered.contains(TAG_FAILED), "{answered}");

    changed
}

/// Each of `listed`, files of the journal on the machine reached through
/// `port` as root by `root`'s key, verified there by journalctl with `key`
/// -- the oracle: the sealed ones, which must be sealed to their last entry
/// and continuously, and the ones with no seal, which must be intact.
fn judged_on_the_machine(
    port: u16,
    root: &Path,
    key: &str,
    listed: &[String],
) -> (Vec<String>, Vec<String>) {
    use atomos_testkit::sealed::{Said, header, said as oracle, sealed_continuously, verification};
    let ran = |command: Vec<String>| {
        let words: Vec<String> = command.iter().map(|word| format!("'{word}'")).collect();
        logged_in_as("root", port, root, &words.join(" "))
    };
    let mut sealed = Vec::new();
    let mut plain_files = Vec::new();
    for file in listed {
        let shown = ran(header(file));
        let verified = ran(verification(key, &[file.as_str()]));
        let said = oracle(file, (&shown.1, shown.0), (&verified.1, verified.0));
        if sealed_continuously(&shown.1) {
            assert_eq!(
                said,
                Said::Sealed { continuous: true },
                "{file}:\n{}\n{}\n{}",
                shown.1,
                verified.1,
                accounted(port, root)
            );
            sealed.push(file.clone());
        } else {
            assert_eq!(
                said,
                Said::NotSealed,
                "{file}:\n{}\n{}\n{}",
                shown.1,
                verified.1,
                accounted(port, root)
            );
            plain_files.push(file.clone());
        }
    }
    (sealed, plain_files)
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

/// The journal of the pooled machine built in `at`, reached through `port`
/// as root by `root`'s key, verified off the machine by the command line
/// (decisions 0093 and 0095): every file of `sealed` put away sealed, each
/// of `plain_files` at its boot's edge, the file still written said so and
/// listed with its span; a copy whose changed file says it is still
/// written, and a copy holding the file `changed`, failing the command; the
/// escrow held to `recorded`.
fn verified_by_the_command_line(
    at: &Path,
    (port, root): (u16, &Path),
    (sealed, plain_files, changed): (&[String], &[String], &str),
    recorded: &str,
) {
    use atomos_testkit::sealed::TAG_FAILED;
    let named = |file: &String| {
        Path::new(file)
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned()
    };
    let copy = at.join("journal-copy");
    copied_off(port, root, OWN, &copy, &[]);
    let (code, said) = verified_off_the_machine(at, &copy, recorded);
    assert_eq!(code, Some(0), "the copy did not verify:\n{said}");
    for file in sealed {
        let name = named(file);
        assert!(
            said.contains(&format!(
                "{name}: sealed without a gap from its first entry to its last"
            )),
            "{name} was not verified sealed:\n{said}"
        );
    }
    for file in plain_files {
        let name = named(file);
        assert!(
            said.contains(&format!("{name}: written with no seal: ")),
            "{name} was not said to carry no seal:\n{said}"
        );
    }
    assert!(
        said.contains("system.journal: still being written; sealed: "),
        "{said}"
    );
    // Listed in the summary with what of it is proved, and the verifier
    // said as atomos's own: read as words, the table's borders left out,
    // as a cell wraps its text where the terminal's width ends it.
    let read = |said: &str| {
        said.split_whitespace()
            .filter(|word| *word != "\u{2502}")
            .collect::<Vec<_>>()
            .join(" ")
    };
    for shown in [
        "Still written",
        "system.journal, sealed: ",
        "no journalctl run",
        "No seal, at a boot's edge",
        "No seal, sealing paused none",
        // Each boot's file with no seal stands beside sealed files that hold
        // the start of its sealing, or the end: the markers the unit that
        // presents the key logged, sealed.
        "No seal, unmarked edge none",
    ] {
        assert!(read(&said).contains(shown), "{shown} is not said:\n{said}");
    }
    // The changed file under the name of a file journald writes, its state
    // set to say it is still written -- name and state are the machine's
    // to choose, outside the seal -- fails at its tag all the same.
    let set_online = at.join("journal-set-online");
    copied_off(
        port,
        root,
        OWN,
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
        OWN,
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

/// journald restarted while it seals, on the machine reached through
/// `port` as root by `root`'s key, the unit that presents the key with it
/// (`PartOf=`): the file it sealed put away whole -- verified with `key` by
/// journalctl on the machine -- and sealing again after; and the file with
/// no seal it wrote meanwhile, inside the span the boot's sealed files
/// cover, named by the command line as a pause, which leaves a copy
/// incomplete (exit 3), its escrow held to `recorded`.
fn restarted_journald_pauses_the_seal(
    at: &Path,
    (port, root): (u16, &Path),
    key: &str,
    recorded: &str,
) {
    as_root(
        port,
        root,
        "echo atomos-before-the-restart | systemd-cat -t atomos-claim && journalctl --sync && \
         systemctl restart systemd-journald.service && \
         echo atomos-after-the-restart | systemd-cat -t atomos-claim && journalctl --sync",
    );
    // The unit's own restart, carried over by `PartOf`, may still be
    // presenting the key when journald's returns: `start` waits for that
    // job, and is nothing more on a unit already active.
    let (ran, active) = logged_in_as(
        "root",
        port,
        root,
        &format!("systemctl start {SEALED_UNIT} && systemctl is-active {SEALED_UNIT}"),
    );
    assert!(
        ran && active.trim() == "active",
        "{active}\n{}",
        accounted(port, root)
    );
    let listed = put_away(port, root);
    let _ = judged_on_the_machine(port, root, key, &listed);
    let active = as_root(port, root, &format!("ls {OWN}/system.journal"));
    active_file_sealed(port, root, active.trim(), key);
    let copy = at.join("journal-restarted");
    copied_off(port, root, OWN, &copy, &[]);
    let (code, said) = verified_off_the_machine(at, &copy, recorded);
    assert_eq!(code, Some(3), "a pause in the seal was not said:\n{said}");
    let read: Vec<&str> = said
        .split_whitespace()
        .filter(|word| *word != "\u{2502}")
        .collect();
    assert!(
        read.join(" ").contains("No seal, sealing paused")
            && !read.join(" ").contains("No seal, sealing paused none")
            && read.join(" ").contains("No seal, unmarked edge none"),
        "{said}"
    );
}

/// The intruder of the review (decision 0255), on the machine reached
/// through `port` as root by `root`'s key: journald begins a new sealed file
/// -- `journalctl --rotate` -- and every sealed file put away is taken out of
/// a copy, the files with no seal left in front of the one still written,
/// as one who deleted the sealed files and wrote theirs unsealed in their
/// place would leave it. The sealed file still written holds no start of
/// its boot's sealing, so the files in front of it are named unmarked
/// edges and the copy fails (exit 4), its escrow held to `recorded`. Each
/// sealed file is judged by journalctl with `key` first, the oracle.
///
/// The rotation is the intruder's chance as much as the test's: without it
/// the file still written holds the start journald's restart logged, and
/// files taken away before that restart's pause are not noticed -- the
/// limit decision 0255 names.
fn taken_away_and_written_again_fails(
    at: &Path,
    (port, root): (u16, &Path),
    key: &str,
    recorded: &str,
) {
    as_root(port, root, "journalctl --rotate && journalctl --sync");
    let listed = put_away(port, root);
    let (sealed, _) = judged_on_the_machine(port, root, key, &listed);
    let active = as_root(port, root, &format!("ls {OWN}/system.journal"));
    active_file_sealed(port, root, active.trim(), key);
    let copy = at.join("journal-taken-away");
    copied_off(port, root, OWN, &copy, &[]);
    assert!(!sealed.is_empty(), "no sealed file put away:\n{listed:?}");
    for file in &sealed {
        let name = Path::new(file).file_name().expect("a name");
        std::fs::remove_file(copy.join(name)).expect("taken away");
    }
    let (code, said) = verified_off_the_machine(at, &copy, recorded);
    assert_eq!(
        code,
        Some(4),
        "sealed files taken away were not found out:\n{said}"
    );
    let read: Vec<&str> = said
        .split_whitespace()
        .filter(|word| *word != "\u{2502}")
        .collect();
    assert!(
        read.join(" ").contains("No seal, unmarked edge")
            && !read.join(" ").contains("No seal, unmarked edge none"),
        "{said}"
    );
}

/// The clock stepped back while journald seals, on the machine reached
/// through `port` as root by `root`'s key -- what decision 0255 rests on the
/// time service never to do once it has set the clock, and what a time
/// service stopped and a clock set by hand does: chrony stopped, the clock
/// set ten minutes back and a line logged. journald begins a new file at the
/// step, sealed under a key already past the line's epoch, and the step is
/// caught, not accepted: journalctl on the machine -- the oracle -- fails
/// the file still written with `key`, an older entry after a newer tag, and
/// `atomos journal verify` fails a copy (exit 4), its escrow held to
/// `recorded`, naming the same.
fn stepped_back_fails(at: &Path, (port, root): (u16, &Path), key: &str, recorded: &str) {
    use atomos_testkit::sealed::verification;
    as_root(
        port,
        root,
        "systemctl stop chrony.service && timedatectl set-time \
         \"$(date -u -d @$(( $(date +%s) - 600 )) '+%Y-%m-%d %H:%M:%S')\" && \
         echo atomos-after-the-step-back | systemd-cat -t atomos-claim && journalctl --sync",
    );
    // The file journald began at the step, by the path the machine names.
    let active = as_root(port, root, &format!("ls {OWN}/system.journal"));
    let words: Vec<String> = verification(key, &[active.trim()])
        .iter()
        .map(|word| format!("'{word}'"))
        .collect();
    let (passed, said) = logged_in_as("root", port, root, &words.join(" "));
    assert!(
        !passed && said.contains("Older entry after newer tag"),
        "a step back was not caught by journalctl:\n{said}\n{}",
        accounted(port, root)
    );
    let copy = at.join("journal-stepped-back");
    copied_off(port, root, OWN, &copy, &[]);
    let (code, verified) = verified_off_the_machine(at, &copy, recorded);
    assert_eq!(
        code,
        Some(4),
        "a step back was not caught:\n{verified}\n{}",
        accounted(port, root)
    );
    assert!(
        verified.contains("older entry after newer tag"),
        "not the step back that failed it:\n{verified}"
    );
}

/// The files of the journal journald put away, on the machine reached
/// through `port` as root by `root`'s key: each by its path there, the ones
/// it set aside among them.
fn put_away(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        &format!("cd {OWN} && ls -1 | grep -E '@.*\\.journal~?$' | sed \"s|^|$PWD/|\""),
    )
    .lines()
    .map(str::trim)
    .filter(|line| !line.is_empty())
    .map(str::to_owned)
    .collect()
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
