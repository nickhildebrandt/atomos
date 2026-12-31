// SPDX-License-Identifier: Apache-2.0

//! What the build delivers: the id a machine keeps and the UKI.

use atomos_config::expectations::{Breaker, Check, Expectation, Level};
use atomos_test_world::answer::Outcome;

use super::common::claims::claims;

/// The claims of the root's, by their names after `target:root/`.
fn of_the_root(source: &str) -> Vec<Expectation> {
    claims(source)
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("target:root/"))
        .collect()
}

#[test]
fn a_machine_booted_from_a_disk_claims_its_root_is_verified_from_its_slot() {
    // Decisions 0061 and 0063: every machine reads its system from its slot
    // through dm-verity -- that it does, the root hash the signed command
    // line's, the parity in use, a slot by the names it was laid out with.
    for source in ["", "target: vm\n"] {
        let claims = of_the_root(source);
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "target:root/verified",
                "target:root/hash",
                "target:root/parity",
                "target:root/slot",
                "target:root/hash_driver"
            ],
            "{source}"
        );
        for claim in &claims {
            assert_eq!(claim.level, Level::Two, "{}", claim.id);
            assert_eq!(claim.origin.field(), "target", "{}", claim.id);
            let Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{}: a command", claim.id);
            };
            assert_eq!(argv[..2], ["bash", "-c"], "{}", claim.id);
            assert!(
                argv[2].starts_with("line=$(cat /proc/cmdline)"),
                "{}",
                argv[2]
            );
        }
        // What can be broken on a running machine is: the command line
        // read, bound over by a copy that names another root; the slot's
        // name as the kernel shows it, bound over by a copy naming another;
        // what the kernel set up at the start is not.
        let breaker = |id: &str| {
            let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
            let Breaker::Commands {
                breaks,
                mends,
                outcome,
            } = &claim.breaker
            else {
                panic!("{id}: broken by commands");
            };
            assert_eq!(*outcome, Outcome::Otherwise, "{id}");
            (breaks.clone(), mends.clone())
        };
        let (breaks, mends) = breaker("target:root/hash");
        assert!(breaks.starts_with("sed 's/roothash="), "{breaks}");
        assert!(breaks.ends_with("mount --bind /run/atomos-broken-cmdline /proc/cmdline"));
        assert_eq!(
            mends,
            "umount /proc/cmdline && rm /run/atomos-broken-cmdline"
        );
        let (breaks, mends) = breaker("target:root/slot");
        assert!(breaks.starts_with("line=$(cat /proc/cmdline)"), "{breaks}");
        assert!(
            breaks
                .ends_with("mount --bind /run/atomos-broken-uevent /sys/class/block/$data/uevent"),
            "{breaks}"
        );
        assert!(mends.starts_with("umount "), "{mends}");
        // The kernel's list of its implementations, bound over by a copy
        // with a better one of the command line's hash than dm-verity took.
        let (breaks, mends) = breaker("target:root/hash_driver");
        assert!(breaks.starts_with("line=$(cat /proc/cmdline)"), "{breaks}");
        assert!(
            breaks.contains("algorithm=$(option hash) && { cat /proc/crypto; printf 'name ")
                && breaks.ends_with(
                    "> /run/atomos-broken-crypto && \
                     mount --bind /run/atomos-broken-crypto /proc/crypto"
                ),
            "{breaks}"
        );
        assert_eq!(mends, "umount /proc/crypto && rm /run/atomos-broken-crypto");
        for id in ["target:root/verified", "target:root/parity"] {
            let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
            assert!(
                matches!(claim.breaker, Breaker::Unbreakable(..)),
                "{id}: {:?}",
                claim.breaker
            );
        }
    }
}

#[test]
#[ignore = "an oracle: needs the pinned bash and sed, and the mechanism stage runs it"]
fn the_root_s_claims_are_bash_and_their_breakers_name_another_root() {
    // Every script as the image's bash reads it, and each breaker's copy of
    // a command line as the build writes one, made by the image's sed --
    // both Debian's pinned (decision 0077): the word changed, and nothing
    // else.
    let line = "atomos.upper_size=50% roothash=ab12 \
                systemd.verity_root_options=superblock=false,fec-roots=2 quiet";
    for claim in of_the_root("") {
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{}: a command", claim.id);
        };
        let read = atomos_testkit_oracles::oracle::pinned("bash")
            .args(["-n", "-c", &argv[2]])
            .status()
            .expect("bash runs");
        assert!(
            read.success(),
            "{} is no script bash reads:\n{}",
            claim.id,
            argv[2]
        );
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &claim.breaker
        else {
            continue;
        };
        assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
        for script in [breaks, mends] {
            let read = atomos_testkit_oracles::oracle::pinned("bash")
                .args(["-n", "-c", script])
                .status()
                .expect("bash runs");
            assert!(read.success(), "{}: {script}", claim.id);
        }
        if !breaks.starts_with("sed '") {
            continue;
        }
        let substitution = breaks
            .strip_prefix("sed '")
            .and_then(|rest| rest.split_once("' /proc/cmdline"))
            .map(|(expression, _)| expression)
            .expect("a sed expression");
        let out = atomos_testkit_oracles::oracle::pinned("sed")
            .arg(substitution)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut sed| {
                use std::io::Write as _;
                sed.stdin
                    .take()
                    .expect("its input")
                    .write_all(line.as_bytes())?;
                sed.wait_with_output()
            })
            .expect("sed runs");
        let changed = String::from_utf8(out.stdout).expect("text");
        let (before, after): (Vec<&str>, Vec<&str>) = (
            line.split_whitespace().collect(),
            changed.split_whitespace().collect(),
        );
        assert_eq!(before.len(), after.len(), "{changed}");
        let differ: Vec<(&&str, &&str)> = before
            .iter()
            .zip(&after)
            .filter(|(one, other)| one != other)
            .collect();
        assert_eq!(differ.len(), 1, "{}: {changed}", claim.id);
        assert!(
            differ[0].1.trim_end_matches(['0', '-']).ends_with('='),
            "{}: {changed}",
            claim.id
        );
    }
}

/// What a kernel lists of its implementations in `/proc/crypto`, in part:
/// Debian's 6.12 on a processor with SHA-NI -- the generic driver built in,
/// `sha256_ssse3`'s -- and beside them what no hash of the processor's is:
/// an offload engine's asynchronous driver of a higher priority (AMD's
/// CCP), an internal one, one not yet tested, and another hash's.
const CRYPTO: &str = "\
name         : sha256
driver       : sha256-generic
module       : kernel
priority     : 100
refcnt       : 1
selftest     : passed
internal     : no
type         : shash
blocksize    : 64
digestsize   : 32

name         : sha256
driver       : sha256-ni
module       : sha256_ssse3
priority     : 250
refcnt       : 2
selftest     : passed
internal     : no
type         : shash
blocksize    : 64
digestsize   : 32

name         : sha256
driver       : sha256-avx2
module       : sha256_ssse3
priority     : 170
refcnt       : 1
selftest     : passed
internal     : no
type         : shash
blocksize    : 64
digestsize   : 32

name         : sha256
driver       : sha256-ccp
module       : ccp_crypto
priority     : 300
refcnt       : 1
selftest     : passed
internal     : no
type         : ahash
async        : yes
blocksize    : 64
digestsize   : 32

name         : sha256
driver       : sha256-internal
module       : kernel
priority     : 400
refcnt       : 1
selftest     : passed
internal     : yes
type         : shash
blocksize    : 64
digestsize   : 32

name         : sha256
driver       : sha256-untested
module       : kernel
priority     : 500
refcnt       : 1
selftest     : unknown
internal     : no
type         : shash
blocksize    : 64
digestsize   : 32

name         : sha512
driver       : sha512-avx2
module       : sha512_ssse3
priority     : 170
refcnt       : 1
selftest     : passed
internal     : no
type         : shash
blocksize    : 128
digestsize   : 64

";

#[test]
#[ignore = "an oracle: needs the pinned bash, sed, awk and head, and the mechanism stage runs it"]
fn the_hash_driver_claim_holds_where_dm_verity_took_the_processor_s_best() {
    // The claim's own script, run against what a kernel lists and says --
    // the command line, `/proc/crypto` and the journal's kernel lines each
    // a file of the test's own in their place: it holds where dm-verity
    // took SHA-NI's driver, the best of the processor's, whatever an
    // offload engine, an internal or an untested driver claims; it fails
    // where dm-verity took the generic one, as it did before roadmap
    // M15.87, and where the breaker's copy lists a better one.
    let claims = of_the_root("");
    let claim = claims
        .iter()
        .find(|claim| claim.id == "target:root/hash_driver")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command");
    };
    let Breaker::Commands {
        breaks, outcome, ..
    } = &claim.breaker
    else {
        panic!("broken by commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    let directory = tempfile::Builder::new()
        .prefix("atomos-config-hash-driver-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = |name: &str, text: &str| {
        let path = directory.path().join(name);
        std::fs::write(&path, text).expect("written");
        path.display().to_string()
    };
    let cmdline = file(
        "cmdline",
        "roothash=3f0c systemd.verity_root_options=superblock=false,format=1,hash=sha256,\
         data-block-size=4096,hash-block-size=4096,data-blocks=60251,hash-offset=4096 \
         console=ttyS0\n",
    );
    let crypto = file("crypto", CRYPTO);
    // The kernel's lines, read by the test daemon's verb the script names.
    let journal = atomos_config::expectations::reading::read(
        "--dmesg --boot --output=cat '--grep=^device-mapper: verity: '",
    );
    assert!(argv[2].contains(&journal), "{}", argv[2]);
    let holds = |taken: &str, listed: &str| {
        let said = file(
            "said",
            &format!("device-mapper: verity: sha256 using {taken}\n"),
        );
        let script = argv[2]
            .replace(&journal, &format!("cat {said}"))
            .replace("/proc/cmdline", &cmdline)
            .replace("/proc/crypto", listed);
        atomos_testkit_oracles::oracle::pinned("bash")
            .args(["-c", &script])
            .status()
            .expect("bash runs")
            .success()
    };
    assert!(holds("shash \"sha256-ni\"", &crypto));
    assert!(!holds("shash \"sha256-generic\"", &crypto));
    assert!(!holds("shash \"sha256-avx2\"", &crypto));
    // The breaker's copy, written where the test says rather than over
    // the kernel's list.
    let broken = directory.path().join("broken").display().to_string();
    let copied = breaks
        .strip_suffix(" && mount --bind /run/atomos-broken-crypto /proc/crypto")
        .expect("the copy bound over the kernel's list")
        .replace("/run/atomos-broken-crypto", &broken)
        .replace("/proc/cmdline", &cmdline)
        .replace("/proc/crypto", &crypto);
    let made = atomos_testkit_oracles::oracle::pinned("bash")
        .args(["-c", &copied])
        .status()
        .expect("bash runs");
    assert!(made.success(), "{copied}");
    assert!(!holds("shash \"sha256-ni\"", &broken));
}

#[test]
fn a_machine_booted_from_a_disk_claims_the_id_it_keeps_on_its_esp() {
    // Q-149: whatever the pools, a machine booted from a disk runs with the
    // ID atomos-init kept on its ESP -- asked at L3, of what atomos-init said.
    for source in ["", "target: installation\n", "target: vm\n"] {
        let claims = claims(source);
        let claim = claims
            .iter()
            .find(|expectation| expectation.id == "boot:machine_id_kept")
            .unwrap_or_else(|| panic!("no machine ID claim for {source:?}"));
        assert_eq!(claim.check, Check::MachineIdKept, "{source}");
        assert_eq!(claim.level, Level::Three);
        assert_eq!(claim.origin.field(), "target");
    }
    // Nothing claims the first-boot unit any more: it never existed.
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.starts_with("first_boot:"))
    );
}

#[test]
fn every_target_s_uki_is_claimed_at_its_target_and_no_disk_is() {
    // The build writes the UKI and its system of every target; a virtual
    // machine's disk is the installer's, written later, which no claim of
    // the build's is about (decision 0141).
    for target in ["installation", "vm"] {
        let expectations = claims(&format!("target: {target}\n"));
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == "output:built/uki")
            .expect("the uki claim");
        assert_eq!(claim.origin.field(), "target");
        assert!(claim.origin.line().is_some(), "{:?}", claim.origin);
        assert!(matches!(
            &claim.check,
            Check::ArtefactExists { kind } if kind == "uki"
        ));
        let built: Vec<&str> = expectations
            .iter()
            .filter(|expectation| expectation.id.starts_with("output:"))
            .map(|expectation| expectation.id.as_str())
            .collect();
        assert_eq!(built, ["output:built/uki"], "{target}");
    }
}

/// Verifies: REQ-TESTIMAGE-12. Technique: partition -- a virtual machine's
/// line as it ships and as its test image keeps it, the test's words after
/// its own and no serial console of the harness's. Oracle: Q-075, the
/// console on `tty0` and `ttyS0`; and
/// sed(1)'s `s` without `g`, which replaces the first match of a line
/// alone: the breaker's copy of the line names another first serial
/// console, and the claim's needle is gone from it.
#[test]
fn a_virtual_machine_s_serial_console_is_claimed_of_its_own_words_and_broken_by_another() {
    let expectations = claims("target: vm\n");
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "target:vm/serial_console")
        .expect("the console claim");
    let Check::FileContains { path, needle } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(
        (path.as_str(), needle.as_str()),
        ("/proc/cmdline", "console=ttyS0")
    );
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    let expression = breaks
        .strip_prefix("sed 's/")
        .and_then(|rest| rest.split_once("/' /proc/cmdline > /run/atomos-broken-cmdline"))
        .map(|(expression, _)| expression)
        .expect("a substitution of the line's copy");
    assert_eq!(expression, "console=ttyS[^ ]*/console=ttyS9");
    assert_eq!(
        mends,
        "umount /proc/cmdline && rm /run/atomos-broken-cmdline"
    );
    // The first word that begins `console=ttyS` replaced whole, as the
    // expression's `[^ ]*` takes the rest of the word.
    let broken = |line: &str| {
        let at = line.find("console=ttyS").expect("a serial console");
        let end = line[at..].find(' ').map_or(line.len(), |end| at + end);
        format!("{}console=ttyS9{}", &line[..at], &line[end..])
    };
    let shipped = "atomos.upper_size=50% roothash=ab12 systemd.gpt_auto=0 console=tty0 \
                   console=ttyS0";
    for line in [
        shipped.to_owned(),
        format!("{shipped} systemd.journald.forward_to_console=1 atomos.rescue"),
    ] {
        assert!(line.contains(needle.as_str()), "{line}");
        assert!(
            !broken(&line).contains(needle.as_str()),
            "{}",
            broken(&line)
        );
    }
}
