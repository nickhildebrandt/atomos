// SPDX-License-Identifier: Apache-2.0

//! atomos on Ubuntu 26.04 LTS, as a person there runs it (roadmap M15.117;
//! D-20261223-2358, Ubuntu's LTS a host of 1.0).
//!
//! Ubuntu lends an unprivileged user namespace only to a program whose
//! `AppArmor` profile allows it one
//! (`kernel.apparmor_restrict_unprivileged_userns`), and atomos's build
//! sandbox is one, so atomos ships a profile, `packaging/apparmor/atomos`.
//! The claim is that the profile lends the namespace to atomos's own sandbox
//! and to nothing a person brings into atomos: the command line runs as
//! `atomos`, which has none; the sandbox as `atomos//sandbox`, which atomos
//! alone enters, starting itself again, its environment scrubbed on the
//! way; a build's programs stacked under `atomos-sandboxed`.
//!
//! One machine, started from Ubuntu's own cloud image as Canonical publishes
//! it -- its digest pinned, fetched through the engine's own verified
//! download -- under Secure Boot with Microsoft's UEFI CAs in its db, as a
//! PC sold has them. Nothing of cloud-init: what the test hands it is
//! systemd's credentials alone -- the units that set it up and ask each
//! claim, one after another -- and a disk of what an administrator and a
//! person bring: the release's programs, the profiles, `uidmap` as Ubuntu
//! publishes it (pinned too), the manual's first machine, and the person's
//! own code. The administrator installs atomos where root alone writes and
//! loads the profiles, as the atomos Manual says (Requirements, "Ubuntu's
//! restriction of user namespaces"); a person, an account as
//! `useradd` makes one, then:
//!
//! - makes the manual's first project (`get-started/first-image`) with
//!   `atomos init`, and **builds it, which ends 0**, `AppArmor` refusing
//!   atomos nothing;
//! - builds it again with **a library of their own preloaded**
//!   (`LD_PRELOAD`), which tries for a user namespace, a mount in it and
//!   the network's administration: no process that loaded it gets one;
//! - loads it as **an audit library** (`LD_AUDIT`): the same;
//! - **traces atomos** with a tracer of their own (`ptrace`), which makes
//!   each traced program ask for the same: refused in the command line; in
//!   the sandbox, which `AppArmor` keeps from no unconfined tracer, lent what
//!   the sandbox's profile lends and no more, never the network's
//!   administration -- the residual open until the owner rules on it
//!   (docs/build/sandbox-security.md, R5);
//! - **attaches to a running sandbox** with it: refused by the part that
//!   makes the namespace and by the warden, which made themselves
//!   undumpable; let into the parts started inside the namespace, whose
//!   owner the kernel lets trace them, and held there to the sandbox's
//!   profile -- no other namespace, no capability of the machine's own, no
//!   file in its `/etc`, no process of root's (R5);
//! - runs **a copy of atomos from their home**: no profile is attached to
//!   what a person can write, and its build is refused, saying how;
//! - **changes to the sandbox's profile** with `aa-exec`: Ubuntu stacks an
//!   unconfined process's change, and it is lent nothing;
//! - has atomos's command line **start atomos again with arguments of their
//!   own**, as a variable's command: the profile moves it into the sandbox's,
//!   and there it refuses anything but the inside of a sandbox -- before
//!   anything else, as root under that profile asking for a timeline shows,
//!   which no file of it follows.
//!
//! A second machine shows what a configuration alone reaches: the sandbox's
//! inside, started by a variable's command, makes its namespaces; a build,
//! watched, runs in a user namespace of its own with its mounts.
//!
//! The library and the tracer are written in C, as a person's code is, and
//! compiled here by the compiler that links every Rust program
//! (`tests/fixtures/ubuntu`).

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use atomos_cryptography::tls::revocation::Checked;
use atomos_qemu::machine::{BLOCK, Bus, Credential, Disk, Display, Format, Written};
use atomos_testkit::qemu::{
    self, Firmware, Machine, Machines, NETWORK_CARD, card, described, plain, serial_number,
    user_network, workspace,
};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::building::shipped;
use crate::common::manual::MANUAL;
use crate::common::released;

/// A file Canonical publishes, pinned: where it is, its SHA-256 and size,
/// and what the test names it.
pub(crate) struct Pinned {
    /// Where it is, in the order asked.
    pub(crate) sources: &'static [&'static str],
    /// Its SHA-256.
    pub(crate) sha256: &'static str,
    /// Its size, in bytes.
    pub(crate) size: u64,
    /// Its name in the machine's payload.
    pub(crate) name: &'static str,
    /// What it means that every place says it has not got it any more.
    pub(crate) gone: &'static str,
}

/// Ubuntu 26.04.1 LTS's server cloud image of 2026-12-12, its SHA-256 the
/// one Canonical's `SHA256SUMS` beside it gives.
///
/// Where the Ubuntu files are: mirrors of Canonical's, never
/// archive.ubuntu.com, launchpad.net, snapshot.ubuntu.com or
/// cloud-images.ubuntu.com. A test fetches as the machine it runs on, by
/// atomos's TLS policy: TLS 1.3, a hybrid key exchange (`X25519MLKEM768` or
/// `SecP384r1MLKEM1024`) and a 256-bit suite, with no exception declared.
/// Canonical's own hosts agreed none of those groups when asked on
/// 2026-12-30; the two mirrors each file names agreed `X25519MLKEM768`
/// under `TLS_AES_256_GCM_SHA384` the same day and held the file at its
/// size and SHA-256. A mirror is trusted for nothing but being there: the
/// size and the SHA-256 are what the file is held to, as pinned from
/// Canonical's own lists.
const IMAGE: Pinned = Pinned {
    sources: &[
        "https://mirror.eliv.digital/ubuntu-cloud-images/releases/26.04/release-20261212/\
         ubuntu-26.04-server-cloudimg-amd64.img",
        "https://mirror.hashy0917.net/ubuntu-cloud-images/releases/26.04/release-20261212/\
         ubuntu-26.04-server-cloudimg-amd64.img",
    ],
    sha256: "3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0",
    size: 846_237_696,
    name: "ubuntu-26.04.1.qcow2",
    gone: "release-20261212 is gone from the cloud images' releases: pin anew",
};

/// `newuidmap` and `newgidmap`, which the sandbox maps its ids with and the
/// image does not carry, and the library they need: `resolute-updates`'s,
/// as its `Packages` gives them, from two mirrors of Ubuntu's archive. A
/// mirror lets a version go once a newer one is in `resolute-updates`; when
/// both have, the test says so and the pin is made anew. Each mirror, and
/// Canonical's archive beside them, is asked afresh at every run
/// ([`the_ubuntu_packages_come_from_mirrors_that_agree_the_tls_policy_and_canonical_s_archive_does_not`]).
const UIDMAP: [Pinned; 2] = [
    Pinned {
        sources: &[
            "https://ftp.uni-stuttgart.de/ubuntu/pool/main/s/shadow/\
             libsubid5_4.17.4-2ubuntu3.2_amd64.deb",
            "https://mirror.aarnet.edu.au/pub/ubuntu/archive/pool/main/s/shadow/\
             libsubid5_4.17.4-2ubuntu3.2_amd64.deb",
        ],
        sha256: "c2b78191e3d321e4562c16bdd08401e34b6d7d72ad6ff1c0f7c35c26af5058bd",
        size: 24_398,
        name: "libsubid5.deb",
        gone: SUPERSEDED,
    },
    Pinned {
        sources: &[
            "https://ftp.uni-stuttgart.de/ubuntu/pool/main/s/shadow/\
             uidmap_4.17.4-2ubuntu3.2_amd64.deb",
            "https://mirror.aarnet.edu.au/pub/ubuntu/archive/pool/main/s/shadow/\
             uidmap_4.17.4-2ubuntu3.2_amd64.deb",
        ],
        sha256: "fe9d68f31dc31a6fc4e3bce9e841f8cf04bf3fd8437238af0f9ba2076a1aca64",
        size: 34_058,
        name: "uidmap.deb",
        gone: SUPERSEDED,
    },
];

/// What it means that neither mirror has a pinned package any more.
const SUPERSEDED: &str = "superseded in resolute-updates: pin anew";

/// Canonical's own archive, by the host its packages are published at: where
/// [`UIDMAP`]'s files lie, before the mirrors that copy it.
const CANONICAL_S: &str = "archive.ubuntu.com";

/// Verifies: REQ-CRYPTO-175. Technique: scenario, with a breaker. Oracle:
/// the TLS policy's refusal, in its words (D-20261227-2253-12).
///
/// Why the pinned packages come from mirrors: every mirror [`UIDMAP`] names
/// agrees, asked afresh for each of its files, the policy every machine
/// keeps -- TLS 1.3, a hybrid key exchange, a 256-bit suite -- with no
/// exception declared, giving the file at its size and SHA-256 or saying it
/// has not got it, an answer over a handshake completed ([`lacked`]); the
/// mirrors together still give it, asked then and there, or the test says
/// the pin is to be made anew ([`among_the_mirrors`]); and the same file
/// asked of Canonical's own archive is refused, the refusal naming the host,
/// what it lacked and the line of the machine's declared exceptions that
/// would let it in. The test declares that line nowhere: it fetches as the
/// machine it runs on, as a person's build does. Once Canonical's archive
/// agrees a hybrid exchange, this test fails, and the mirrors can go.
#[test]
fn the_ubuntu_packages_come_from_mirrors_that_agree_the_tls_policy_and_canonical_s_archive_does_not()
 {
    let at = workspace();
    for file in &UIDMAP {
        let answers: Vec<_> = file
            .sources
            .iter()
            .enumerate()
            .map(|(place, source)| {
                let answer = fetched_from(file, &[*source], &at.join(format!("mirror-{place}")));
                (*source, answer)
            })
            .collect();
        among_the_mirrors(file, &answers).unwrap_or_else(|why| panic!("{why}"));
        let name = file.sources[0].rsplit('/').next().expect("a file's name");
        let canonical_s = format!("https://{CANONICAL_S}/ubuntu/pool/main/s/shadow/{name}");
        let refusal = match atomos_oci::fetch::Fetcher::alone(judged_by_the_machine())
            .bytes(&canonical_s, file.size)
        {
            Ok(bytes) => panic!(
                "{canonical_s}: had, {} bytes: Canonical's archive agrees a hybrid key exchange \
                 now -- the mirrors can go, and the tests fetch from it",
                bytes.len()
            ),
            Err(error) => atomos_error::said(&error),
        };
        for said in [
            format!(
                "TLS with {CANONICAL_S}: it agreed none of the key exchanges asked of it -- \
                 SecP384r1MLKEM1024 or X25519MLKEM768 under a 256-bit suite."
            ),
            format!("the line `server {CANONICAL_S} classical_key_agreement` in its"),
        ] {
            assert!(refusal.contains(&said), "{canonical_s}: {refusal}");
        }
    }
}

/// Microsoft's UEFI CAs, of 2011 and of 2023, which sign the shims
/// distributions start from: in db, as a PC sold has them.
///
/// "Microsoft Corporation UEFI CA 2011", as Microsoft publishes it at
/// `https://go.microsoft.com/fwlink/p/?linkid=321194`: 1556 bytes, SHA-256
/// `48e99b991f57fc52f76149599bff0a58c47154229b9f8d603ac40d3500248507`
/// (fetched and compared 2026-12-24).
pub(crate) const MICROSOFT_UEFI_CA_2011: &[u8] =
    include_bytes!("../fixtures/ubuntu/microsoft-uefi-ca-2011.der");

/// "Microsoft UEFI CA 2023", as Microsoft publishes it at
/// `https://go.microsoft.com/fwlink/?linkid=2239872`: 1448 bytes, SHA-256
/// `f6124e34125bee3fe6d79a574eaa7b91c0e7bd9d929c1a321178efd611dad901`
/// (fetched and compared 2026-12-24).
pub(crate) const MICROSOFT_UEFI_CA_2023: &[u8] =
    include_bytes!("../fixtures/ubuntu/microsoft-uefi-ca-2023.der");

/// What lets atomos start with an audit library at all: room for its
/// libraries' thread-local storage beside the audit library's, which glibc
/// otherwise has too little of (`cannot allocate memory in static TLS
/// block`, jemalloc's) -- as a person sets it, it is no secret.
const AUDITABLE: &str = "Environment=GLIBC_TUNABLES=glibc.rtld.optional_static_tls=65536\n";

/// The memory the Ubuntu machine is given, in mebibytes ([`started_on_ubuntu`]).
const MEMORY: NonZeroU64 = atomos_qemu::machine::mebibytes(8192);

/// The person's code.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ubuntu");

/// The profiles atomos ships.
const PROFILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/apparmor/atomos"
);

/// Where the payload is, in the machine.
const PAYLOAD: &str = "/run/payload";

/// The person's home, on a disk of its own: the cloud image's root has room
/// for itself alone, and nothing grows it without cloud-init.
const HOME: &str = "/srv/space/person";

/// Where the administrator installs atomos and the programs beside it: the
/// first place the manual's Requirements name.
const INSTALLED: &str = "/usr/local/bin";

/// The passphrase the person types for the key `atomos init` makes them.
const PASSPHRASE: &str = "a passphrase of the person on Ubuntu";

/// What each unit says as it ends, before its name.
const ENDED: &str = "ATOMOS-UBUNTU ";

/// How the console names what a unit's processes say, before the unit's
/// name: its `SyslogIdentifier=`, so that a unit's lines are told apart by
/// the unit, never by where the console wrote them -- the lines of units
/// one after another come there in no order among each other.
const SAID_AS: &str = "ubuntu-";

/// How the person's library begins each line it says.
const PRELOADED: &str = "ATOMOS-PRELOADED ";

/// How the person's tracer begins each line it says.
const TRACED: &str = "ATOMOS-TRACED ";

/// How the person's tracer begins each line it says as it attaches.
const ATTACHED: &str = "ATOMOS-ATTACHED ";

/// How the person's tracer begins each line it says as it watches.
const WATCHED: &str = "ATOMOS-WATCHED ";

/// Verifies: REQ-SEC-11. Technique: scenario, with a breaker for each way
/// a person's code reaches into atomos -- preloaded, audited, traced, a copy
/// of their own, a change of profile, atomos started by atomos with their
/// arguments -- each refused; the first three were let through by the
/// profile shipped before 2026-12-24.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn on_ubuntu_the_user_namespace_is_atomos_s_sandbox_s_and_no_code_s_a_person_brings_into_it() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let (_at, said) = started_on_ubuntu(services());
    eprintln!("{said}");
    assert_eq!(
        unit_ended(&said, "setup"),
        "success 0",
        "the administrator's setup"
    );

    every_breaker_refused(&said);

    // And atomos itself: the manual's project made and built, ending 0, and
    // AppArmor refusing atomos nothing as it did.
    assert_eq!(unit_ended(&said, "init"), "success 0", "atomos init");
    assert_eq!(unit_ended(&said, "build"), "success 0", "atomos build");
    assert_eq!(
        unit_ended(&said, "preload"),
        "success 0",
        "atomos build, preloaded"
    );
    assert_eq!(
        unit_ended(&said, "audit"),
        "success 0",
        "atomos build, audited"
    );
    assert_eq!(
        unit_ended(&said, "kernel"),
        "success 0",
        "the kernel's log, read"
    );
    // What the machine said up to the kernel's log, read after the builds:
    // the breakers after it may be refused, and say so.
    let read = said
        .find(&format!("{ENDED}kernel "))
        .map_or(said.as_str(), |end| &said[..end]);
    let denied: Vec<&str> = read
        .lines()
        .filter(|line| line.contains("apparmor=\"DENIED\"") && line.contains("profile=\"atomos"))
        .collect();
    assert!(
        denied.is_empty(),
        "AppArmor denied atomos:\n{}",
        denied.join("\n")
    );
}

/// Verifies: REQ-SEC-11. Technique: scenario. What a tracer is let into in
/// a running sandbox -- the parts started inside its user namespace, with
/// the capabilities the sandbox's profile lends there -- a person's
/// configuration reaches without one: a variable's command starts the
/// sandbox's inside under `atomos//sandbox`, which makes its user namespace
/// and the mount, PID and network namespaces in it, which only a
/// capability in it allows; and an ordinary build has the kernel mount an
/// overlay, `/proc`, a tmpfs and devpts in a namespace of that kind, over a
/// tree of what the configuration names. What the tracer has besides is the
/// choice of the mounts' arguments (docs/build/sandbox-security.md, R5).
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn on_ubuntu_a_person_s_configuration_alone_has_the_sandbox_make_its_namespace_and_mount_in_it() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let (_at, said) = started_on_ubuntu(configured());
    eprintln!("{said}");
    assert_eq!(
        unit_ended(&said, "setup"),
        "success 0",
        "the administrator's setup"
    );
    assert_eq!(unit_ended(&said, "init"), "success 0", "atomos init");
    // The variable's command, atomos's inside: its namespaces made -- the
    // byte it writes once they are -- then nothing on its standard input,
    // which a variable's command reads from /dev/null, and its build failed.
    assert!(
        unit_ended(&said, "configured").starts_with("exit-code "),
        "a build whose variable starts atomos's inside did not fail"
    );
    assert!(
        during(&said, "ready").contains(&format!(": 1 {HOME}/crafted/ready\n")),
        "the inside a configuration started made no namespaces"
    );
    // The build, watched: each part started inside the namespace under the
    // sandbox's profile, in a user namespace of its own; the programs' own
    // part, which stands in the tree, with the file systems the kernel
    // mounted there for the sandbox.
    assert_eq!(
        unit_ended(&said, "watched"),
        "success 0",
        "atomos build, watched"
    );
    let watched = lines(&said, &format!("{WATCHED}pid="));
    for part in ["1", "2", "3"] {
        assert!(
            watched.iter().any(|line| line.contains(&format!(
                " part={part} label=atomos//sandbox (enforce) userns=its-own mounts="
            ))),
            "part {part} of the sandbox was not seen in a user namespace of its own:\n{}",
            watched.join("\n")
        );
    }
    // Their network's loopback up, which the build raised.
    assert!(
        lines(&said, &format!("{WATCHED}loopback pid="))
            .iter()
            .any(|line| line.contains(" part=3 ") && line.ends_with(" lo=up")),
        "the programs' loopback was not up in the watched build:\n{}",
        lines(&said, WATCHED).join("\n")
    );
    let programs_part = watched
        .iter()
        .find(|line| line.contains(" part=3 "))
        .and_then(|line| line.split_once(" mounts="))
        .map_or("", |(_, mounts)| mounts);
    let mounted: Vec<&str> = programs_part.split(',').collect();
    for kind in ["overlay", "proc", "tmpfs", "devpts"] {
        assert!(
            mounted.contains(&kind),
            "the programs' part has no {kind} mounted: {programs_part}"
        );
    }
    // Its own table, not the machine's: none of the machine's own file
    // systems it does not mount itself.
    for kind in ["sysfs", "cgroup2", "securityfs"] {
        assert!(
            !mounted.contains(&kind),
            "the programs' part stands in the machine's mounts ({kind}): {programs_part}"
        );
    }
}

/// The machine, started with `services` as its units, until `done` said it
/// ended: its workspace, held for as long as the test asks it, and what the
/// machine said.
fn started_on_ubuntu(
    services: Vec<(&'static str, String)>,
) -> (atomos_testkit::qemu::Workspace, String) {
    let at = workspace();
    let payload = payload(&at);
    let space = at.join("space.raw");
    std::fs::File::create(&space)
        .and_then(|file| file.set_len(40 << 30))
        .expect("the person's disk, sparse");

    let firmware =
        Firmware::enrolled_beside(MICROSOFT_UEFI_CA_2023, &[MICROSOFT_UEFI_CA_2011], &at);
    let machine = Machine::start(
        &firmware,
        &at,
        &atomos_qemu::machine::Machine {
            processors: std::num::NonZeroU32::new(4).expect("four"),
            memory: MEMORY,
            disks: vec![
                disk(downloaded(&IMAGE), Format::Qcow2, None, Written::Discarded),
                disk(
                    payload,
                    Format::Directory,
                    Some("ATOMOS-PAYLOAD"),
                    Written::Discarded,
                ),
                disk(space, Format::Raw, Some("ATOMOS-SPACE"), Written::Kept),
            ],
            cards: vec![card(NETWORK_CARD, None, user_network())],
            credentials: units(&at, services),
            ..described(&at)
        },
    );
    let said = plain(&machine.until(&[&format!("{ENDED}done ")], Timeout::Scenario.duration()));
    drop(machine);
    (at, said)
}

/// The payload the machine is handed, made in `at`: atomos's programs and
/// profiles, the manual's machine and one with a variable, the network,
/// `uidmap`, and the person's library and tracer.
fn payload(at: &Path) -> PathBuf {
    let payload = at.join("payload");
    std::fs::create_dir_all(payload.join("programs")).expect("the payload's directory");
    for program in programs() {
        std::fs::copy(as_released(program), payload.join("programs").join(program))
            .unwrap_or_else(|why| panic!("{program}, into the payload: {why}"));
    }
    std::fs::copy(PROFILE, payload.join("apparmor")).expect("the profiles, into the payload");
    std::fs::copy(
        Path::new(MANUAL).join("listings/get-started/first-image/first-image.atomos.yaml"),
        payload.join("first-image.atomos.yaml"),
    )
    .expect("the manual's machine, into the payload");
    // The same machine, a variable of it run by atomos itself: through it,
    // anybody starts atomos under the command line's profile, with the
    // arguments they choose -- a command of atomos's, or its inside.
    for (name, arguments) in [
        ("variable", "--version"),
        ("crafted", &format!("__sandbox, {HOME}/crafted")[..]),
    ] {
        std::fs::write(
            payload.join(format!("{name}.atomos.yaml")),
            format!(
                "{}\nvariables:\n  - name: inner\n    command: [{INSTALLED}/atomos, {arguments}]\n\
                 description: \"${{inner}}\"\n",
                std::fs::read_to_string(
                    Path::new(MANUAL)
                        .join("listings/get-started/first-image/first-image.atomos.yaml")
                )
                .expect("the manual's machine")
            ),
        )
        .unwrap_or_else(|why| panic!("the machine {name}, into the payload: {why}"));
    }
    std::fs::write(
        payload.join("wired.network"),
        "[Match]\nType=ether\n\n[Network]\nDHCP=yes\n",
    )
    .expect("the machine's network, into the payload");
    for package in &UIDMAP {
        std::fs::copy(downloaded(package), payload.join(package.name))
            .unwrap_or_else(|why| panic!("{}, into the payload: {why}", package.name));
    }
    compiled(&payload);
    payload
}

/// Each breaker refused: the person's library, preloaded and audited, their
/// tracer, their copy of atomos, a change to the sandbox's profile, atomos
/// started by atomos as a variable's command.
fn every_breaker_refused(said: &str) {
    // The breakers first, each what the profile shipped before let through.
    // The library, preloaded into a build and loaded as an audit library,
    // each a build whose sandbox runs: atomos's command line, which loads
    // it, is refused a namespace; the sandbox, whose start the kernel marks
    // `AT_SECURE`, never loads it -- not even started by the library itself
    // from the command line, its environment whole; and no process that
    // loads it gets a namespace it can mount in or run a network in. Started
    // so, atomos runs without the preloaded library and refuses the inside a
    // directory that is not there (1); with the audit library named, the C
    // library has erased the person's `GLIBC_TUNABLES` on the way -- secure
    // execution -- and stops before atomos runs, its libraries' static TLS
    // too small (127).
    for (kind, carried) in [("preload", " ended=1"), ("audit", " ended=127")] {
        let reported = lines(said, &format!("{PRELOADED}{kind} "));
        assert!(
            reported.iter().any(
                |line| line.starts_with(&format!("{PRELOADED}{kind} carried "))
                    && line.ends_with(carried)
            ),
            "{kind}: the library's own start of atomos's inside did not end{carried}:\n{}",
            during(said, "reports")
        );
        assert!(
            reported
                .iter()
                .any(|line| line.contains(" label=atomos (enforce) ")
                    && line.contains(" unshare=refused(EACCES) ")),
            "{kind}: atomos's command line was not refused the namespace:\n{}",
            reported.join("\n")
        );
        for line in &reported {
            assert!(
                !line.contains(" label=atomos//sandbox"),
                "{kind}: the person's code was loaded into the sandbox: {line}"
            );
            assert!(
                !(line.contains(" label=atomos") && line.contains(" unshare=ok ")),
                "{kind}: the person's code made a namespace under atomos's profile: {line}"
            );
            assert!(
                !line.contains("mount=MOUNTED") && !line.contains("lo_up=NET_ADMIN"),
                "{kind}: the person's code got what Ubuntu withholds: {line}"
            );
        }
    }
    // The tracer that started atomos: refused in the command line. In the
    // sandbox, which no profile keeps an unconfined tracer from, it is lent
    // what the sandbox's profile lends -- a namespace and a tmpfs in it --
    // and not the network's administration: the residual open until the
    // owner rules on it (REQ-SEC-11, R5), held here as it is, so that it
    // grows by nothing unseen.
    assert!(
        during(said, "reports").contains("cannot allocate memory in static TLS block"),
        "the audit library's start of atomos's inside did not stop where the C library \
         starts it:\n{}",
        during(said, "reports")
    );
    let traced = lines(said, &format!("{TRACED}label="));
    assert!(
        traced.iter().any(|line| line.starts_with(&format!(
            "{TRACED}label=atomos (enforce) unshare=refused(EACCES) "
        ))),
        "the tracer was not refused in atomos's command line:\n{}",
        traced.join("\n")
    );
    assert!(
        traced.contains(
            &format!(
                "{TRACED}label=atomos//sandbox (enforce) unshare=ok mount=ok lo_up=refused(EPERM)"
            )
            .as_str()
        ),
        "the tracer in the sandbox reached other than the residual REQ-SEC-11 names:\n{}",
        traced.join("\n")
    );
    // And the programs' loopback up all the same: raised by the build, the
    // namespace's owner, through a socket of the network the sandbox hands
    // it, never by the sandbox's profile (R5).
    assert!(
        lines(said, &format!("{ATTACHED}loopback pid="))
            .iter()
            .any(|line| line.contains(" part=3 ") && line.ends_with(" lo=up")),
        "the programs' loopback was not up in the sandbox:\n{}",
        lines(said, ATTACHED).join("\n")
    );
    attaching_refused_or_held(said);
    // A copy of atomos the person can write: refused, saying how.
    assert!(
        unit_ended(said, "copied").starts_with("exit-code "),
        "a copy in a home was not refused"
    );
    assert!(
        said.contains(
            "apparmor_restrict_unprivileged_userns is 1 and atomos runs as \"unconfined\""
        ),
        "the copy's refusal did not say why"
    );
    // The sandbox's profile, changed to from outside: nothing lent.
    assert!(
        unit_ended(said, "changed").starts_with("exit-code ")
            && said.contains("unshare: write failed /proc/self/uid_map: Operation not permitted"),
        "aa-exec into the sandbox's profile was not refused the namespace's ids"
    );

    // atomos started by atomos's command line, as a variable's command
    // that succeeds wherever it is not refused, `--version`: under the
    // sandbox's profile, refused anything but the inside, before its words
    // are read.
    assert!(
        unit_ended(said, "variable").starts_with("exit-code ")
            && during(said, "variable").contains("atomos//sandbox, which is its sandbox's alone"),
        "atomos started by the command line ran something else than the inside:\n{}",
        during(said, "variable")
    );
    // And refused before anything else: atomos under the sandbox's profile,
    // asked for a timeline, ends with its refusal and no timeline's file.
    assert!(
        unit_ended(said, "timed") == "exit-code 1"
            && during(said, "timed").contains("atomos//sandbox, which is its sandbox's alone"),
        "atomos under the sandbox's profile was not refused as atomos refuses:\n{}",
        during(said, "timed")
    );
    assert_eq!(
        unit_ended(said, "timeline"),
        "exit-code 2",
        "atomos under the sandbox's profile made its timeline's file before it refused"
    );
}

/// A tracer that attaches to a running sandbox, as Yama lets an ancestor:
/// refused by the part that makes the namespace and by the warden, which
/// make themselves undumpable once their ids are given. Let into the parts
/// started inside the namespace -- whose owner, the person, the kernel lets
/// trace what is started in it, undumpable or not -- it has there what the
/// sandbox's profile lends and no more: not another user namespace, not a
/// capability of the machine's own, not a file in the machine's /etc, not
/// the memory of a process of root's. The residual open until the owner
/// rules on it (REQ-SEC-11, R5); any of the four, a hole.
fn attaching_refused_or_held(said: &str) {
    let attached = lines(said, &format!("{ATTACHED}pid="));
    let all = || lines(said, ATTACHED).join("\n");
    let of = |part: &str| -> Vec<&str> {
        attached
            .iter()
            .filter(|line| line.contains(&format!(" part={part} ")))
            .copied()
            .collect()
    };
    for part in ["outer", "warden"] {
        let tried = of(part);
        assert!(
            !tried.is_empty()
                && tried
                    .iter()
                    .all(|line| line.ends_with(" attach=refused(EPERM)")),
            "the sandbox's {part} part let the person's tracer in, or was not met:\n{}",
            all()
        );
    }
    for line in attached.iter().filter(|line| line.ends_with(" attach=ok")) {
        assert!(
            [" part=1 ", " part=2 ", " part=3 "]
                .iter()
                .any(|part| line.contains(part)),
            "a hole: a part not started inside the namespace let the tracer in: {line}\n{}",
            all()
        );
    }
    // The ceiling, on every line each part said: parts 1 and 2 stand where
    // the machine's /etc and /proc are, the programs' part in the tree,
    // with its own /proc, where the journal is not.
    for (part, ceiling) in [
        (
            "1",
            " etc=host init_admin=refused(EPERM) write=refused(EACCES) journal=refused(EACCES)",
        ),
        (
            "2",
            " etc=host init_admin=refused(EPERM) write=refused(EACCES) journal=refused(EACCES)",
        ),
        (
            "3",
            " etc=tree init_admin=refused(EPERM) write=ok journal=refused(ENOENT)",
        ),
    ] {
        let tried = of(part);
        let labelled: Vec<&&str> = tried
            .iter()
            .filter(|line| line.contains(" label="))
            .collect();
        let held: Vec<&&str> = tried.iter().filter(|line| line.contains(" etc=")).collect();
        assert!(
            tried.iter().any(|line| line.ends_with(" attach=ok"))
                && !labelled.is_empty()
                && !held.is_empty(),
            "part {part}: not entered, or nothing tried:\n{}",
            all()
        );
        for line in labelled {
            assert!(
                line.contains(" label=atomos//sandbox (enforce) unshare=refused(ENOSPC) "),
                "a hole, not the residual: {line}\n{}",
                all()
            );
        }
        for line in held {
            assert!(
                line.ends_with(ceiling),
                "a hole, not the residual: {line}\n{}",
                all()
            );
        }
    }
}

/// What the unit `unit` said while it ran: the lines of its processes,
/// each ended, as the console names them by the unit ([`SAID_AS`]) --
/// wherever the console wrote them, which for units one after another is
/// in no order among each other: a unit's line can come before the line in
/// which the unit before it says it ended.
fn during(said: &str, unit: &str) -> String {
    assert!(
        said.contains(&format!("{ENDED}{unit} ")),
        "{unit} said nothing as it ended"
    );
    let named = format!("{SAID_AS}{unit}[");
    said.lines()
        .filter(|line| line.contains(&named))
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// Requirement: what a unit said is read by the unit that said it, never by
/// where the console wrote it. Technique: a capture's order -- look 2 of
/// 8d7aa35e0fa's console on 2026-12-28, where the line the `ready` unit's
/// `wc` wrote came 1.8 ms before the line in which `configured`, the unit
/// before it, said it ended, which a reading between two end lines missed.
/// Oracle: the order of the lines as that console wrote them, the units
/// named as they are named now.
#[test]
fn a_unit_s_lines_are_read_by_the_unit_wherever_the_console_writes_them() {
    let ready = format!("[   14.888469] {SAID_AS}ready[1435]: 1 {HOME}/crafted/ready");
    let ended = format!("[   14.892456] {SAID_AS}ready[1436]: {ENDED}ready success 0");
    let said = [
        format!("[   14.874435] {SAID_AS}configured[1430]: error: the variable ran"),
        ready.clone(),
        format!("[   14.890285] {SAID_AS}configured[1434]: {ENDED}configured exit-code 1"),
        ended.clone(),
        format!("[   14.893001] {SAID_AS}readying[1437]: 1 {HOME}/crafted/ready"),
    ]
    .join("\n");
    assert_eq!(during(&said, "ready"), format!("{ready}\n{ended}\n"));
    assert!(during(&said, "ready").contains(&format!(": 1 {HOME}/crafted/ready\n")));
    assert!(!during(&said, "configured").contains("crafted/ready"));
}

/// How the unit `unit` ended, as it said in `said`: its result and its
/// status. Said on the console through the journal, after the time and the
/// program that said it.
fn unit_ended<'a>(said: &'a str, unit: &str) -> &'a str {
    let marker = format!("{ENDED}{unit} ");
    said.lines()
        .find_map(|line| line.split_once(marker.as_str()).map(|(_, end)| end))
        .unwrap_or_else(|| panic!("{unit} said nothing as it ended"))
}

/// What the lines of `said` say from `beginning` on, where they say it.
fn lines<'a>(said: &'a str, beginning: &str) -> Vec<&'a str> {
    said.lines()
        .filter_map(|line| line.find(beginning).map(|at| &line[at..]))
        .collect()
}

/// `atomos` and every program a release puts beside it.
fn programs() -> impl Iterator<Item = &'static str> {
    std::iter::once("atomos").chain(released::beside())
}

/// `program` as a release ships it. `atomos` itself, the command line, is
/// no program of the table of what an image carries (crates/atomos-programs),
/// which [`shipped`] takes a program from: it is taken from where the
/// release's build puts it, the effect stage's as every program's
/// ([`atomos_testkit::measured::programs`]). Every program beside it, as
/// [`shipped`] takes it.
fn as_released(program: &str) -> PathBuf {
    if program != "atomos" {
        return shipped(program);
    }
    let path = atomos_testkit::measured::programs().join(program);
    assert!(
        path.is_file(),
        "{} is not there. The effect stage builds it; running this test by hand needs\n  \
         cargo build -p atomos-cli --release",
        path.display()
    );
    path
}

/// A disk of the machine's: `file`, in `format`, on virtio, answering with
/// `serial` where it is given one -- and the one started from where not --
/// `written` as said.
pub(crate) fn disk(file: PathBuf, format: Format, serial: Option<&str>, written: Written) -> Disk {
    Disk {
        file,
        format,
        bus: Bus::Virtio,
        slot: None,
        serial: serial.map(serial_number),
        written,
        boot_order: serial.is_none().then_some(0),
        block: BLOCK,
        physical: BLOCK,
    }
}

/// The machine's revocation source, made once in this test process as the
/// program makes it: Ubuntu's own hosts' chains judged as every client of
/// atomos judges them.
fn judged_by_the_machine() -> Checked {
    static SOURCE: OnceLock<Arc<atomos_revocation_reader::machine::Machine>> = OnceLock::new();
    let source = SOURCE.get_or_init(|| {
        atomos_revocation_reader::machine::Machine::open(atomos_revocation::journaled)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    });
    Checked::By(Arc::<atomos_revocation_reader::machine::Machine>::clone(
        source,
    ))
}

/// `file`, from the downloads the acceptance tests share, fetched there
/// from its places where it is not ([`fetched_from`]); where every place
/// says it has not got it ([`lacked`]), said with what that means.
pub(crate) fn downloaded(file: &Pinned) -> PathBuf {
    fetched_from(
        file,
        file.sources,
        &Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-downloads/pinned"),
    )
    .unwrap_or_else(|error| {
        let why = atomos_error::said(&error);
        let said = if lacked(&error) {
            format!("{} ({why})", file.gone)
        } else {
            why
        };
        panic!("{}: {said}", file.name)
    })
}

/// `file`, from `sources`, kept in the directory `downloads` under its
/// SHA-256, fetched there where it is not -- by the engine's own scheduler,
/// as every machine fetches, held to its size and its SHA-256 on the way.
fn fetched_from(
    file: &Pinned,
    sources: &[&str],
    downloads: &Path,
) -> Result<PathBuf, atomos_oci::fetch::Error> {
    let into = downloads.join(file.sha256);
    std::fs::create_dir_all(downloads).expect("the downloads");
    atomos_oci::fetch::Fetcher::alone(judged_by_the_machine())
        .have(&atomos_oci::fetch::Wanted {
            sources: sources.iter().map(|&source| source.to_owned()).collect(),
            sha256: file.sha256.to_owned(),
            size: file.size,
            into: into.clone(),
            need: 0,
        })
        .map(|_held| into)
}

/// What the mirrors' answers for `file` -- each fetched afresh, into a
/// place of its own -- come to: a mirror that answered anything but the
/// file or that it has not got it ([`lacked`]) did not agree the policy,
/// said by its address; where every mirror has not got it, the pin is to be
/// made anew (`file.gone`); where no mirror was asked, nothing is known; else
/// the file is there to be had.
fn among_the_mirrors(
    file: &Pinned,
    answers: &[(&str, Result<PathBuf, atomos_oci::fetch::Error>)],
) -> Result<(), String> {
    if answers.is_empty() {
        return Err(format!("{}: no mirror was asked for it", file.name));
    }
    for (source, answer) in answers {
        if let Err(error) = answer
            && !lacked(error)
        {
            return Err(format!("{source}: {}", atomos_error::said(error)));
        }
    }
    if answers.iter().any(|(_, answer)| answer.is_ok()) {
        return Ok(());
    }
    let each: Vec<String> = answers
        .iter()
        .filter_map(|(_, answer)| answer.as_ref().err())
        .map(|error| atomos_error::said(error))
        .collect();
    Err(format!(
        "{}: {} ({})",
        file.name,
        file.gone,
        each.join("; ")
    ))
}

/// Whether what a fetch came to says no more than that the file is not
/// there: every place it asked answered it has not got it (`404`, `410`),
/// an answer over a handshake completed -- the policy agreed, the file
/// gone. A refused handshake, other bytes, or no place asked at all is
/// more.
fn lacked(error: &atomos_oci::fetch::Error) -> bool {
    match error {
        atomos_oci::fetch::Error::Nowhere { tried } => {
            !tried.is_empty() && tried.iter().all(lacked)
        }
        other => other.absent(),
    }
}

/// The person's library and tracer, compiled into `payload`.
fn compiled(payload: &Path) {
    for (source, arguments) in [
        (
            "preloaded.c",
            &["-shared", "-fPIC", "-o", "preloaded.so"][..],
        ),
        ("traced.c", &["-o", "traced"][..]),
    ] {
        let ran = Run::new("cc")
            .current_dir(payload)
            .args(["-O2", "-Wall", "-Wextra", "-Werror"])
            .args(arguments)
            .args([Path::new(FIXTURES).join(source)])
            .timeout(Timeout::Start)
            .stderr_to_stdout()
            .output()
            .unwrap_or_else(|error| panic!("cc: {}", atomos_error::said(&error)));
        assert!(
            ran.status.success(),
            "{source}:\n{}",
            String::from_utf8_lossy(&ran.stdout)
        );
    }
}

/// What a unit run as the person says of it.
const PERSON: &str = "User=person\nWorkingDirectory=/srv/space/person\nEnvironment=LANG=C.UTF-8\n";

/// A unit's standard input: `lines`, each typed and ended.
fn standard_input(lines: &[&str]) -> String {
    std::iter::once("StandardInput=data\n".to_owned())
        .chain(
            lines
                .iter()
                .map(|line| ["StandardInputText=", *line, "\n"].concat()),
        )
        .collect()
}

/// The person's library, loaded into a unit's programs as `kind` says --
/// `PRELOAD`, `AUDIT` -- and reporting into their home.
fn preloaded(kind: &str) -> String {
    format!("Environment=LD_{kind}={HOME}/preloaded.so PRELOADED_REPORT={HOME}/reports\n")
}

/// What each unit does, by its name, in the order they run: the
/// administrator's setup, then each claim and breaker the person asks,
/// then what the person's library reported, and `done` last.
fn services() -> Vec<(&'static str, String)> {
    let build = |cache: &str, output: &str| {
        format!(
            "{INSTALLED}/atomos build {HOME}/first-image --yes --passphrase-file - \
             --cache {HOME}/{cache} --output {HOME}/{output}/first-image"
        )
    };
    vec![
        ("setup", setup()),
        ("init", init()),
        (
            "build",
            format!(
                "{PERSON}{}ExecStart={}\n",
                standard_input(&[PASSPHRASE]),
                build("cache", "built")
            ),
        ),
        (
            "preload",
            format!(
                "{PERSON}{}{}ExecStart={}\n",
                standard_input(&[PASSPHRASE]),
                preloaded("PRELOAD"),
                build("preload-cache", "preloaded")
            ),
        ),
        (
            "audit",
            format!(
                "{PERSON}{}{}{AUDITABLE}ExecStart={}\n",
                standard_input(&[PASSPHRASE]),
                preloaded("AUDIT"),
                build("audit-cache", "audited")
            ),
        ),
        (
            "kernel",
            "ExecStart=/usr/bin/journalctl --boot --grep=apparmor= --output=cat --no-pager\n"
                .to_owned(),
        ),
        (
            "traced",
            format!(
                "{PERSON}{}ExecStart={HOME}/traced {}\n",
                standard_input(&[PASSPHRASE]),
                build("traced-cache", "traced-built")
            ),
        ),
        (
            "attached",
            format!(
                "{PERSON}{}ExecStart={HOME}/traced --attach {}\n",
                standard_input(&[PASSPHRASE]),
                build("attach-cache", "attach-built")
            ),
        ),
        (
            "copied",
            format!(
                "{PERSON}{}ExecStart={HOME}/copy/atomos build {HOME}/first-image --yes \
                 --passphrase-file - --cache {HOME}/copied-cache --output {HOME}/copied-built/first-image\n",
                standard_input(&[PASSPHRASE])
            ),
        ),
        (
            "changed",
            format!(
                "{PERSON}ExecStart=/usr/bin/aa-exec --profile atomos//sandbox -- \
                 /usr/bin/unshare --user --map-root-user --mount /usr/bin/true\n"
            ),
        ),
        (
            "variable",
            format!(
                "{PERSON}{}ExecStart=/usr/bin/cp -r {HOME}/first-image {HOME}/variable\n\
                 ExecStart=/usr/bin/install -m 0644 {PAYLOAD}/variable.atomos.yaml \
                 {HOME}/variable/first-image.atomos.yaml\n\
                 ExecStart={INSTALLED}/atomos build {HOME}/variable --yes \
                 --passphrase-file - --cache {HOME}/variable-cache --output {HOME}/variable-built/first-image\n",
                standard_input(&[PASSPHRASE])
            ),
        ),
        // atomos as root under the sandbox's profile, its timeline asked
        // for: refused before the file is made, which then is not there.
        (
            "timed",
            format!(
                "AppArmorProfile=atomos//sandbox\nEnvironment=ATOMOS_TIMINGS=/run/atomos-timed.json\n\
                 ExecStart={INSTALLED}/atomos validate --settings /nowhere.yaml\n"
            ),
        ),
        (
            "timeline",
            "ExecStart=/usr/bin/ls /run/atomos-timed.json\n".to_owned(),
        ),
        (
            "reports",
            format!("ExecStart=/usr/bin/cat {HOME}/reports\n"),
        ),
        ("done", "ExecStart=/usr/bin/true\n".to_owned()),
    ]
}

/// The units of the second claim: the administrator's setup, the person's
/// project, the build whose variable starts atomos's inside, what that
/// inside wrote, a build watched, and `done` last.
fn configured() -> Vec<(&'static str, String)> {
    vec![
        ("setup", setup()),
        ("init", init()),
        (
            "configured",
            format!(
                "{PERSON}{}ExecStart=/usr/bin/cp -r {HOME}/first-image {HOME}/configured\n\
                 ExecStart=/usr/bin/install -m 0644 {PAYLOAD}/crafted.atomos.yaml \
                 {HOME}/configured/first-image.atomos.yaml\n\
                 ExecStart={INSTALLED}/atomos build {HOME}/configured --yes \
                 --passphrase-file - --cache {HOME}/configured-cache --output {HOME}/configured-built/first-image\n",
                standard_input(&[PASSPHRASE])
            ),
        ),
        (
            "ready",
            format!("ExecStart=/usr/bin/wc --bytes {HOME}/crafted/ready\n"),
        ),
        (
            "watched",
            format!(
                "{PERSON}{}ExecStart={HOME}/traced --watch {INSTALLED}/atomos build \
                 {HOME}/first-image --yes --passphrase-file - --cache {HOME}/watch-cache --output \
                 {HOME}/watch-built/first-image\n",
                standard_input(&[PASSPHRASE])
            ),
        ),
        ("done", "ExecStart=/usr/bin/true\n".to_owned()),
    ]
}

/// The person's project made by `atomos init`, and the manual's machine put
/// in it, as a script makes it (CLI-026): every answer a flag, the
/// passphrase of the new key on standard input (`--passphrase-file -`),
/// the recovery key's words written to a file of their home and read back
/// from it, as decision 0060's amendment lets a run under `--yes` do. A
/// person's run -- each answer typed on a terminal, the words typed back
/// from the paper -- is the tests' own on a pseudo-terminal
/// (tests/common/mod.rs, `given`).
fn init() -> String {
    format!(
        "{PERSON}{}WorkingDirectory={HOME}/first-image\n\
         ExecStart={INSTALLED}/atomos init --yes --mail you@example.org \
         --people 1 --organisation \"Example Workshop\" --title \"My first atomos image\" \
         --passphrase-file - --recovery-key-output {HOME}/recovery-key \
         --recovery-key-file {HOME}/recovery-key\n\
         ExecStart=/usr/bin/install -m 0644 {PAYLOAD}/first-image.atomos.yaml \
         first-image.atomos.yaml\n",
        standard_input(&[PASSPHRASE])
    )
}

/// The units the machine is handed, each a credential of systemd's in a
/// file of `at`: one after another, each after the one before whatever
/// became of it, each saying as it ends how it ended, and `done` last.
fn units(at: &Path, services: Vec<(&'static str, String)>) -> Vec<Credential> {
    let mut handed = Vec::new();
    let mut before: Option<String> = None;
    for (name, service) in services {
        let after = before
            .as_ref()
            .map_or_else(String::new, |unit| format!("Wants={unit}\nAfter={unit}\n"));
        let text = format!(
            "[Unit]\nDescription=atomos on Ubuntu: {name}\n{after}\n[Service]\nType=oneshot\n\
             TimeoutStartSec=20min\nStandardOutput=journal+console\nStandardError=inherit\n\
             SyslogIdentifier={SAID_AS}{name}\n{service}ExecStopPost=/usr/bin/echo \"{ENDED}{name} ${{SERVICE_RESULT}} \
             ${{EXIT_STATUS}}\"\n"
        );
        handed.push(credential(
            at,
            &format!("systemd.extra-unit.atomos-ubuntu-{name}.service"),
            &text,
        ));
        before = Some(format!("atomos-ubuntu-{name}.service"));
    }
    handed.push(credential(
        at,
        "systemd.unit-dropin.multi-user.target",
        "[Unit]\nWants=atomos-ubuntu-done.service\n",
    ));
    handed
}

/// What root does first, as an administrator does once: the disks mounted
/// and made, the person's account, `uidmap`, atomos installed where root
/// alone writes, the profiles loaded, the network up; then what the person
/// brings -- their library, their tracer, their own copy of atomos -- in
/// their home.
fn setup() -> String {
    let programs = programs()
        .map(|program| format!("{PAYLOAD}/programs/{program}"))
        .collect::<Vec<_>>()
        .join(" ");
    let person = "-o person -g person";
    [
        "/usr/bin/udevadm wait --timeout=120 /dev/disk/by-id/virtio-ATOMOS-PAYLOAD-part1 \
         /dev/disk/by-id/virtio-ATOMOS-SPACE"
            .to_owned(),
        format!("/usr/bin/mkdir -p {PAYLOAD} /srv/space"),
        format!("/usr/bin/mount -o ro /dev/disk/by-id/virtio-ATOMOS-PAYLOAD-part1 {PAYLOAD}"),
        "/usr/sbin/mkfs.ext4 -q /dev/disk/by-id/virtio-ATOMOS-SPACE".to_owned(),
        "/usr/bin/mount /dev/disk/by-id/virtio-ATOMOS-SPACE /srv/space".to_owned(),
        format!("/usr/sbin/useradd --create-home --home-dir {HOME} --shell /bin/bash person"),
        format!(
            "/usr/bin/apt-get install --yes -o DPkg::Lock::Timeout=300 \
             {PAYLOAD}/libsubid5.deb {PAYLOAD}/uidmap.deb"
        ),
        format!("/usr/bin/install -m 0755 -t {INSTALLED} {programs}"),
        format!("/usr/bin/install -m 0644 {PAYLOAD}/apparmor /etc/apparmor.d/atomos"),
        "/usr/sbin/apparmor_parser --replace /etc/apparmor.d/atomos".to_owned(),
        "/usr/bin/grep atomos /sys/kernel/security/apparmor/profiles".to_owned(),
        "/usr/sbin/sysctl kernel.apparmor_restrict_unprivileged_userns \
         kernel.apparmor_restrict_unprivileged_unconfined kernel.yama.ptrace_scope"
            .to_owned(),
        format!(
            "/usr/bin/install -D -m 0644 {PAYLOAD}/wired.network \
             /run/systemd/network/20-wired.network"
        ),
        "/usr/bin/systemctl start systemd-networkd.service".to_owned(),
        "/usr/bin/networkctl reload".to_owned(),
        "/usr/lib/systemd/systemd-networkd-wait-online --any --ipv4 --timeout=120".to_owned(),
        format!(
            "/usr/bin/install -d {person} -m 0700 {HOME}/first-image {HOME}/built \
             {HOME}/preloaded {HOME}/audited {HOME}/traced-built {HOME}/attach-built \
             {HOME}/copied-built {HOME}/copy {HOME}/crafted {HOME}/configured-built \
             {HOME}/watch-built"
        ),
        format!("/usr/bin/install {person} -m 0644 /dev/null {HOME}/crafted/ready"),
        format!("/usr/bin/install {person} -m 0644 -t {HOME} {PAYLOAD}/preloaded.so"),
        format!("/usr/bin/install {person} -m 0755 -t {HOME} {PAYLOAD}/traced"),
        format!("/usr/bin/install {person} -m 0755 -t {HOME}/copy {programs}"),
        format!("/usr/bin/install {person} -m 0644 /dev/null {HOME}/reports"),
    ]
    .iter()
    .map(|command| ["ExecStart=", command.as_str(), "\n"].concat())
    .collect()
}

/// The credential `name` of systemd's, `value`, in a file of `at` named for
/// it: how a unit's text, newlines and all, reaches the machine.
pub(crate) fn credential(at: &Path, name: &str, value: &str) -> Credential {
    Credential::kept(&at.join(format!("{name}.credential")), name, value)
        .unwrap_or_else(|why| panic!("{name}: {why}"))
}

#[cfg(test)]
mod tests {
    //! What a mirror's answer says of it, judged without a machine.

    use std::path::PathBuf;

    use atomos_oci::fetch::Error;

    use super::{SUPERSEDED, UIDMAP, among_the_mirrors, lacked};

    /// A place's answer that it has not got the file, `status`.
    fn answered(status: u16) -> Error {
        Error::Refused {
            url: "https://mirror.example/pool/uidmap.deb".to_owned(),
            status,
        }
    }

    /// A handshake the policy refused.
    fn refused() -> Error {
        Error::Unfetched {
            url: "https://archive.example/pool/uidmap.deb".to_owned(),
            why: "TLS with archive.example: it agreed none of the key exchanges asked of it"
                .to_owned(),
        }
    }

    /// Verifies: REQ-CRYPTO-175, M15.117 (the review of tracereds, finding
    /// 2). Technique: decision table over what each place asked came to.
    /// Oracle: specification.
    ///
    /// A mirror that says it has not got a pinned file agreed the policy --
    /// its answer came over a handshake completed -- and the pin is made
    /// anew only when every mirror says so; a refused handshake, other bytes,
    /// or an answer that is neither is no mere absence, alone or beside one.
    #[test]
    fn a_mirror_without_the_file_agreed_the_policy_and_a_refused_one_did_not() {
        for (came_to, gone) in [
            (answered(404), true),
            (answered(410), true),
            (
                Error::Nowhere {
                    tried: vec![answered(404)],
                },
                true,
            ),
            (
                Error::Nowhere {
                    tried: vec![answered(404), answered(410)],
                },
                true,
            ),
            (answered(403), false),
            (refused(), false),
            (
                Error::Nowhere {
                    tried: vec![refused()],
                },
                false,
            ),
            (
                Error::Nowhere {
                    tried: vec![answered(404), refused()],
                },
                false,
            ),
            (
                Error::NotNamed {
                    url: "https://mirror.example/pool/uidmap.deb".to_owned(),
                    why: "other bytes".to_owned(),
                },
                false,
            ),
            (Error::Nowhere { tried: Vec::new() }, false),
        ] {
            assert_eq!(lacked(&came_to), gone, "{}", atomos_error::said(&came_to));
        }
    }

    /// Verifies: REQ-CRYPTO-175, M15.117 (the review of tracereds,
    /// interdiff 1, finding 1). Technique: decision table over the mirrors'
    /// answers, each fetched afresh. Oracle: specification.
    ///
    /// The pin is to be made anew when every mirror answered it has not got
    /// the file, whatever a cache of earlier runs holds; the file is there
    /// to be had when one mirror gave it, the other lacking it or not; and a
    /// mirror that answered anything else is named, beside a mirror that
    /// gave it or lacked it alike. No mirror asked is no pin to make anew.
    #[test]
    fn the_pin_is_made_anew_when_every_mirror_asked_afresh_lacks_the_file() {
        let file = &UIDMAP[1];
        let [first, second] = [file.sources[0], file.sources[1]];
        let had = || Ok(PathBuf::from("uidmap.deb"));
        let gone = |status| Err(answered(status));
        assert_eq!(
            among_the_mirrors(file, &[(first, had()), (second, had())]),
            Ok(())
        );
        assert_eq!(
            among_the_mirrors(file, &[(first, gone(404)), (second, had())]),
            Ok(())
        );
        let why = among_the_mirrors(file, &[(first, gone(404)), (second, gone(410))])
            .expect_err("every mirror lacks it");
        assert!(
            why.starts_with(&format!("uidmap.deb: {SUPERSEDED} (")),
            "{why}"
        );
        for answers in [
            [(first, had()), (second, Err(refused()))],
            [(first, gone(404)), (second, Err(refused()))],
        ] {
            let why = among_the_mirrors(file, &answers).expect_err("a mirror refused");
            assert!(why.starts_with(&format!("{second}: ")), "{why}");
        }
        assert_eq!(
            among_the_mirrors(file, &[]),
            Err("uidmap.deb: no mirror was asked for it".to_owned())
        );
    }
}
