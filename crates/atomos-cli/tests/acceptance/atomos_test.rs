// SPDX-License-Identifier: Apache-2.0

//! What `atomos test` is run with and what it said: the claims it held when
//! first told, the providers it stood in front of, and what a breaking run broke.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use atomos_pppoe::{Concentrator, Proof};

use super::booted::{every_claim_it_makes_about_itself, nothing_failed_to_start, reported, tail};
use super::building::{every_machine_keyed, every_program, machine_keys, signing_keys};
use super::projects::INSTALLED;
use super::vaulted::atomos_installed;

/// `atomos test` on an image, as an operator runs it: with the init and the
/// daemon a release puts beside the program, and a cache of its own, where
/// the prober is built. What it printed, and whether it passed.
pub(crate) fn atomos_test(image: &Path, at: &Path) -> (String, bool) {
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
pub(crate) fn release_tier() -> bool {
    std::env::var_os("ATOMOS_TIER").is_some_and(|tier| tier == "release")
}

/// What every breaking test but the gateway's answers and does not break in
/// a merge (measurement 0073): a scan of every port of a network, twice for
/// each, which the gateway's test breaks on every network it has and the
/// release tier on every machine.
pub(crate) const FIREWALL_ANSWERS: &str = "firewall:answers/";

/// How many machines told `claim` as held when it was first answered --
/// the line that says how many of all it was, after the note that says
/// they are said as they are answered -- and not as it was asked again
/// after a disturbance, nor as it was broken, which the release tier adds and
/// counts as well.
pub(crate) fn held_when_first_told(said: &str, claim: &str) -> usize {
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

/// A test's `cache`, with the downloads and recipe results every run and
/// test shares, and the
/// prober every acceptance test stands up: one directory all of a run's
/// tests share, under `target/`, which the prober builds in with a cache of
/// its own (measurement 0069). It is the test's, not what is
/// tested: the machine is still built from nothing but its downloads, and
/// the prober's build is a lock's turn each, warm after the first.
pub(crate) fn shared_with_every_test(cache: &Path) {
    let shared = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-prober");
    std::fs::create_dir_all(&shared).expect("a place for the prober");
    std::fs::create_dir_all(cache).expect("a cache");
    // The downloads, shared across runs and tests (Q-081) -- and so the
    // prober's, which it links to where they really are.
    let downloads = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-downloads");
    // And what recipes built, kept under keys of their inputs alone, nothing
    // of a machine's: the first test that builds a pool compiles OpenZFS for
    // every other (docs/build/cache.md). The steps' results stay each test's.
    let recipes = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-recipes");
    for (kept, shared) in [
        ("blobs", downloads.join("blobs")),
        ("packages", downloads.join("packages")),
        ("recipes", recipes),
    ] {
        std::fs::create_dir_all(&shared).expect("a place for what is shared");
        if std::fs::symlink_metadata(cache.join(kept)).is_err() {
            std::os::unix::fs::symlink(&shared, cache.join(kept))
                .expect("what is shared, linked in");
        }
    }
    let prober = cache.join("prober");
    if std::fs::symlink_metadata(&prober).is_err() {
        std::os::unix::fs::symlink(&shared, &prober).expect("the prober, linked in");
    }
}

/// The same, with more said on its command line and `typed` on its standard
/// input, a line each.
pub(crate) fn atomos_test_told(
    image: &Path,
    at: &Path,
    arguments: &[&str],
    typed: &[&str],
) -> (String, bool) {
    let arguments = if release_tier() {
        leaving_nothing_out(arguments)
    } else {
        arguments.to_vec()
    };
    atomos_test_run(image, at, (&arguments, typed), "real")
}

/// Every machine `atomos test` of `image` with `arguments` boots keyed to
/// be tested under Secure Boot (M0.47). A configuration is built by the test, so its
/// keys may be made here: the keys named, where they are, or each machine's
/// of a project, by its file -- the project named, or the one beside the
/// machine named -- a db key of the test's own where it holds none. An
/// image was built already: it is tested under the keys it was built with,
/// which the caller names with `--keys` and which hold the db certificate
/// its boot loader was signed under -- never keys made here, which signed
/// nothing of it and which the test refuses before anything boots.
fn keyed(image: &Path, arguments: &[&str]) {
    let named = arguments
        .iter()
        .position(|&word| word == "--keys")
        .and_then(|at| arguments.get(at + 1))
        .map(Path::new);
    let project = if image.is_dir() {
        Some(image)
    } else if image.extension().is_some_and(|ending| ending == "yaml") {
        image.parent()
    } else {
        None
    };
    match (named, project) {
        (Some(keys), Some(_)) => signing_keys(keys),
        (None, Some(project)) => every_machine_keyed(project),
        (named, None) => assert!(
            named.is_some_and(|keys| keys.join("secure-boot-db.crt").is_file()),
            "{} is an image: name the keys it was built with, whose db certificate its boot \
             loader is signed under, with --keys",
            image.display()
        ),
    }
}

/// `atomos test` of `image`, its machine keeping the clock `clock` names
/// (`ATOMOS_TEST_CLOCK`), with `arguments` said as they are -- what the long
/// tier leaves out of others is the test's to leave out here -- and `typed`
/// on its standard input: what it said, and whether it passed.
pub(crate) fn atomos_test_run(
    image: &Path,
    at: &Path,
    (arguments, typed): (&[&str], &[&str]),
    clock: &str,
) -> (String, bool) {
    use std::io::Write as _;
    shared_with_every_test(&at.join("cache"));
    keyed(image, arguments);
    let mut child = Command::new(crate::common::released::alone())
        .env("ATOMOS_ADMIN_KEY", super::vaulted::ADMINISTRATOR_KEY)
        .env("ATOMOS_TEST_CLOCK", clock)
        .arg("test")
        .arg(image)
        .arg("--cache")
        .arg(at.join("cache"))
        .args(every_program("test"))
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

/// A virtual machine that mounts two subvolumes of one file system found by
/// its label, and another found by its UUID: disks a machine of its own
/// would be given, which `atomos test` stands in for (M3.24) -- one for each
/// file system.
pub(crate) const TESTED_CONFIGURATION: &str = "data/machines/tested/tested.atomos.yaml";

/// Every claim about the file systems [`TESTED_CONFIGURATION`] mounts held,
/// on the disks the test stood in for them (M3.24).
pub(crate) fn its_mounts_held(said: &str) {
    for claim in [
        "mounts:mounted/srv/work",
        "mounts:filesystem/srv/work",
        "mounts:subvolume/srv/work",
        "mounts:filesystem/srv/home",
        "mounts:subvolume/srv/home",
        "mounts:filesystem/srv/spare",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim}:\n{said}"
        );
    }
}

/// `atomos test` of `configuration`, copied to a directory of its own: the
/// image it describes built into the cache under `at`, tested, and nothing
/// placed beside it or left in the cache once it passed.
pub(crate) fn tested_elsewhere_it_places_nothing(at: &Path, configuration: &Path) {
    let elsewhere = at.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("a directory of its own");
    let moved = elsewhere.join("tested.atomos.yaml");
    std::fs::copy(configuration, &moved).expect("the machine");
    std::fs::copy(
        configuration.with_file_name(atomos_config::project::FILE),
        elsewhere.join(atomos_config::project::FILE),
    )
    .expect("its project");
    // The machine's keys made before the run, as `atomos_test` would make
    // them, so that what the run does to them is seen: each by its SHA-256,
    // which says a key changed without saying the key.
    super::building::every_machine_keyed(&elsewhere);
    let signing = super::building::machine_keys(&elsewhere, "tested");
    let before = digests_in(&signing);
    let (said, passed) = atomos_test(&moved, at);
    assert!(passed, "the configuration's image did not pass:\n{said}");
    assert!(
        said.contains("Build complete") && said.contains("Test passed"),
        "{said}"
    );
    // Beside the project and its machine only the project's lock list, which
    // a build without one writes for every project (M15.22) and which is
    // read back as atomos writes it -- and the project's keys, which the
    // operator keeps there as `atomos init` makes them (Q-405, Q-223, behind
    // the `.gitignore` lines it writes), and which this test made before
    // the run, as `atomos_test` makes them for every machine of a project.
    // The run added nothing to them and changed none: its machine's
    // directory holds the keys the test made, each as it was, and no key of
    // the run's.
    let lock = "atomos.project.lock";
    let keys = Path::new(atomos_config::project::FILE).with_extension("keys");
    let keys = keys.to_str().expect("a name");
    assert_eq!(
        names_in(&elsewhere),
        [
            keys,
            lock,
            atomos_config::project::FILE,
            "tested.atomos.yaml"
        ],
        "nothing but the lock list placed beside the project and its machine"
    );
    assert_eq!(names_in(&elsewhere.join(keys)), ["tested"]);
    let mut made = super::building::SIGNING_KEYS.to_vec();
    made.sort_unstable();
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        made,
        "the test made the operator's keys"
    );
    assert_eq!(
        digests_in(&signing),
        before,
        "the run kept nothing of its own among the operator's keys, and changed none of them"
    );
    let written = std::fs::read_to_string(elsewhere.join(lock)).expect("the lock list");
    atomos_engine::lock::read(&written).unwrap_or_else(|error| {
        panic!(
            "the lock list reads back: {}
{written}",
            atomos_journal::said(&error)
        )
    });
    // And nothing kept of the run once it passed: the image built for it
    // was in the run's own directory.
    assert_eq!(
        names_in(&at.join("cache/test")),
        Vec::<String>::new(),
        "a run that passed leaves nothing behind"
    );
}

/// That the breaking run `said` tells passed (Q-239), and each of `claims`,
/// by its id, was broken, asked failing and mended in it: told held -- a
/// check mark -- after the run counts what it breaks, as only a claim that
/// failed while broken and held once mended is.
pub(crate) fn broken_and_mended(said: &str, claims: &[&str]) {
    assert!(said.contains("Breaking passed"), "{said}");
    let Some((_, broken)) = said.split_once("each said as it is broken") else {
        panic!("no breaking run was told:\n{said}");
    };
    for claim in claims {
        assert!(
            broken.contains(&format!("\u{2713} {claim} [")),
            "{claim} was not broken, asked failing and mended:\n{said}"
        );
    }
}

/// Each file `directory` holds, by name, with its SHA-256 in hexadecimal.
fn digests_in(directory: &Path) -> std::collections::BTreeMap<String, String> {
    names_in(directory)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).expect("the file");
            (
                name,
                hex::encode(atomos_cryptography::digest::sha256(&bytes)),
            )
        })
        .collect()
}

/// What a directory holds, by name, in order.
pub(crate) fn names_in(directory: &Path) -> Vec<String> {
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

/// What leaves a machine that neither dials nor joins a WLAN two
/// disturbances: its power lost -- the reset button -- and its writable
/// layer and pool filled and emptied (Q-265). The journal outlives the full
/// pool since Q-287 is built: its dataset keeps room of its own, a
/// `reservation`, which nothing else written to the pool takes, so journald
/// goes on writing this boot to it (`journal:boot_kept`).
pub(crate) const LOSES_ITS_POWER: &[&str] = &[
    "--leave-out",
    "cables",
    "--leave-out",
    "dhcp",
    "--leave-out",
    "dns",
    "--leave-out",
    "reboot",
];

/// The operator's own tests the kept machine asks (Q-186, Q-254, Q-256),
/// each once: one of each kind it answers of itself.
pub(crate) const KEPT_TESTS: &[&str] = &[
    "hostname-written",
    "no-telnet",
    "ssh-configured",
    "home-mounted",
    "sshd-active",
    "sshd-running",
    "not-forwarding",
    "zfs-loaded",
    "ada-known",
    "systemd-ran",
    "sudo-known",
    "systemd-installed",
    "machine-id-linked",
    "sshd-listening",
    "memory-to-spare",
    "room-at-home",
];

/// A machine that dials its provider (Q-157).
pub(crate) const DIALLING_CONFIGURATION: &str = "data/machines/dialing/dialing.atomos.yaml";

/// Wait until the provider saw `step`, or fail with what it saw.
pub(crate) fn provider_saw(provider: &Concentrator, step: &str, patience: Duration) {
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

/// That in what the provider `seen` of a session, it asked for `declined`
/// first and the machine declined it -- never agreeing to it -- then proved
/// itself by `then` (the cryptography standard of 2026-12-13: MS-CHAPv1 and
/// EAP-MD5 are refused always).
pub(crate) fn declined_for(seen: &[String], declined: Proof, then: Proof) {
    for step in [
        format!("LCP declined {declined}"),
        format!("{then} accepted"),
    ] {
        assert!(seen.contains(&step), "{step}: {seen:?}");
    }
    let agreed = |saw: &String| saw.starts_with("LCP: the machine agreed to");
    assert!(!seen.iter().any(agreed), "{seen:?}");
}

/// What the provider `seen` from its first hang-up on: the session dialled
/// after it.
pub(crate) fn hung_up(seen: &[String]) -> Vec<String> {
    let after = seen
        .iter()
        .position(|step| step == "hung up session 1")
        .unwrap_or_else(|| panic!("never hung up: {seen:?}"));
    seen[after..].to_vec()
}

/// That the prober held every claim it makes about itself, as `atomos test`
/// said in `said` -- it warns where one did not: `updates:blessed` among
/// them, which holds only where its own disk starts it as a machine's does,
/// by its systemd-boot under the version's name (stage 3 of 46a2735c).
pub(crate) fn the_prober_held_its_own_claims(said: &str) {
    assert!(
        !said.contains("the prober's claims about itself did not all hold"),
        "{said}"
    );
}

/// That a machine booted to break what it claims (Q-230) held first what it
/// should, as the same machine booted to hold them does: every claim it
/// makes about itself but those `not_built` excuses, each with its reason
/// ([`every_claim_it_makes_about_itself`]), and nothing failed to start
/// ([`nothing_failed_to_start`]) -- a claim that failed there is one no
/// breaker is asked of, and a unit that failed takes what hangs on it out
/// of the run unseen. Then that it said so of each, and as it should: none
/// held while broken, none was left unmended, and none was without a
/// breaker -- a claim its module says is unbreakable says why.
pub(crate) fn broke_as_it_should(said: &str, not_built: &[(&str, &str)]) {
    // What it said until its daemon's first summary: the boot, and every
    // claim asked once before anything was broken.
    let holding = said
        .find("TESTD summary ")
        .and_then(|at| said[at..].find('\n').map(|end| &said[..at + end]))
        .unwrap_or_else(|| panic!("the daemon did not report before it broke:\n{}", tail(said)));
    every_claim_it_makes_about_itself(holding, not_built, 20);
    nothing_failed_to_start(holding);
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

/// That `atomos test` said it started the machine under Secure Boot, on
/// firmware enrolling its db certificate (M0.47) -- a key of the test's own,
/// which [`atomos_test_run`] makes -- and that OpenZFS's module, its build
/// signed it with, loaded there under `module.sig_enforce=1`: the ARC is
/// what it was loaded with, and the pool is imported.
pub(crate) fn zfs_loaded_under_secure_boot(said: &str) {
    assert!(
        said.contains("starts under Secure Boot"),
        "not started under Secure Boot:\n{said}"
    );
    for claim in ["storage:arc", "storage:imported/data"] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold, so zfs.ko did not load:\n{said}"
        );
    }
}

/// `atomos install` of the installed fixture onto a disk that is a file,
/// laid out in `sector` sectors (`--sector-size`, given only where they are
/// not 512, the default), its build-PC warning
/// said, and the disk booted in those sectors by `atomos test`: every
/// claim holds.
pub(crate) fn installed_and_booted(at: &Path, sector: atomos_image::sector::Size) {
    let project = at.join("box");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in ["atomos.project.yaml", "box.atomos.yaml", "settings.yaml"] {
        std::fs::copy(Path::new(INSTALLED).join(file), project.join(file)).expect("the fixture");
    }
    // Its db key where the project keeps it, which the install signs with.
    every_machine_keyed(&project);
    shared_with_every_test(&at.join("cache"));
    // A boot disk holds the ESP and both slots before its pool (decision
    // 0061): sparse, so it takes on the host what was written.
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a disk of twenty-four gibibytes");
    let named = format!("TEST-DISK-1={}", disk.display());
    let (machine, settings) = (
        project.join("box.atomos.yaml"),
        project.join("settings.yaml"),
    );
    let (cache, programs) = (at.join("cache"), every_program("install"));
    let bytes = sector.bytes().to_string();
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "install".as_ref(),
        machine.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--disk".as_ref(),
        named.as_ref(),
        "--cache".as_ref(),
        cache.as_os_str(),
    ];
    // 512 where nothing is said: only a disk of other sectors is named so.
    if sector != atomos_image::sector::Size::Bytes512 {
        arguments.extend([std::ffi::OsStr::new("--sector-size"), bytes.as_ref()]);
    }
    arguments.extend(programs.iter().map(std::ffi::OsString::as_os_str));
    let said = atomos_installed(&arguments);
    assert!(said.contains("Installed"), "{said}");
    assert!(said.contains("Read every disk back"), "{said}");
    // Installed from the build PC onto a disk that is a file: the hardware
    // selection is the machine's settings', and said to be not detected
    // here, with what to check on the machine (decision 0133).
    assert!(
        said.contains("hardware-selection-not-detected")
            && said.contains("was NOT DETECTED on the machine installing it")
            && said.contains("the disks are for another machine"),
        "the build PC's install did not say its selection was not detected:\n{said}"
    );
    // Laid out in the sectors asked for: the GPT's header in the second of
    // them, the ESP's FAT counting in them.
    assert_eq!(
        atomos_image::read::sector(&disk).expect("a disk laid out"),
        sector,
        "the disk's sectors"
    );
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    assert_eq!(esp.sector, sector, "the ESP's sectors");
    // What was installed is what the firmware starts: the UKI on the disk's
    // ESP, the machine's ID beside it.
    let read = atomos_image::read::image(&disk).expect("a disk image with a UKI");
    assert_eq!(read.format, atomos_image::read::Format::Raw);
    // Under the keys it was installed with, whose db certificate signed its
    // boot loader (commit 91718bcc).
    let keys = machine_keys(&project, "box").display().to_string();
    let (said, passed) = atomos_test_told(
        &disk,
        at,
        &[
            "--keys",
            &keys,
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
