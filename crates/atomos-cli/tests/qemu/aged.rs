// SPDX-License-Identifier: Apache-2.0

//! Every image of the example library lives the long run (Q-266 as the
//! owner widened it on 2026-12-20, roadmap M0.78; by image, never by a kind
//! of machine, D-20261223-0828): each machine of each example checked out
//! as a person checks it out, founded as its build is (`warmed`), and tested
//! by `atomos test` on the virtual clock with every disturbance -- thirty-six
//! hours of its own time lived in legs, one before each disturbance, each
//! leg measured by its own clock -- and every claim it makes asked after
//! each. A test of ageing (P3, Q-326), of nights of its own: beside each
//! other on the release tier's one VM, each with its neighbours and a
//! prober, they cannot end within its night and starve its other tests, so
//! the effect stage of no tier runs them (`NIGHTS_OF_THEIR_OWN_TESTS`,
//! ci/legacy.sh) until each has a VM of its own (03-longrun2): the
//! continuous jobs run each by its name, one a night, on a VM of its own,
//! with `ATOMOS_TIER=release` (the coordinator's ruling of 2026-12-29).
//! Run without it, each says it was skipped.
//!
//! Each image is a test of its own, so that each is run alone and a red
//! names its image; the table holds every machine of every example, which
//! [`every_image_of_the_example_library_lives_the_long_run`] holds to the
//! checkout. The breaking run is left out: it boots the machine again to
//! break each claim, which the examples' own tests do on the real clock;
//! here what is asked is that every claim holds again after the long run's
//! legs and its disturbances.
//!
//! A machine's networks are bound to sockets of the test's own where its
//! file names none, as the flagship's test binds them
//! (`acceptance::building::flagship_bound`), until a test can give each
//! machine its settings (brief 03-settingspermachine): every network of
//! every machine of the project, as the others are booted beside the one
//! under test, each on a slot of its own on the first bus -- a tunnel's
//! end takes none.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::atomos_test_run;
use crate::acceptance::vaulted::PASSPHRASE;

/// One image of the example library: the example, by its directory, and
/// the machine, by its name.
#[derive(Debug, Clone, Copy)]
struct Image {
    /// The example's directory under `examples/`.
    example: &'static str,
    /// The machine, by its name.
    machine: &'static str,
}

/// Each example's networks its machines' files bind to no socket a virtual
/// machine is given, in the project's order of its machines and each file's
/// of its networks: the machine, the network, and the socket its file names
/// where it names one -- the company's laptop's card is function 6 of
/// device 1f, a slot `atomos test` gives no machine. A
/// tunnel's end -- `remote`, the studio's `WireGuard` network -- is on no
/// wire, and a machine whose file binds its one network to a socket a
/// virtual machine is given is not listed.
const UNBOUND: &[(&str, &[Unbound])] = &[
    ("ci", &[]),
    (
        "company",
        &[
            Unbound::new("gw-berlin", "berlin-office", None),
            Unbound::new("gw-berlin", "berlin-line", None),
            Unbound::new("gw-vienna", "vienna-office", None),
            Unbound::new("gw-vienna", "vienna-line", None),
            Unbound::new("gw-zurich", "zurich-office", None),
            Unbound::new("gw-zurich", "zurich-line", None),
            Unbound::new("files", "berlin-office", None),
            Unbound::new("laptop", "berlin-office", Some("pci-0000:00:1f.6")),
        ],
    ),
    ("laptop-desktop", &[]),
    ("lobby", &[]),
    (
        "office",
        &[
            Unbound::new("gw01", "private", None),
            Unbound::new("gw01", "admin", None),
            Unbound::new("gw01", "external", None),
            Unbound::new("files", "private", None),
        ],
    ),
    (
        "studio",
        &[
            Unbound::new("router", "staff", None),
            Unbound::new("router", "servers", None),
            Unbound::new("router", "guests", None),
            Unbound::new("router", "uplink", None),
            Unbound::new("files", "servers", None),
            Unbound::new("intranet", "servers", None),
        ],
    ),
];

/// A network a machine's file binds to no socket a virtual machine is
/// given.
#[derive(Debug, Clone, Copy)]
struct Unbound {
    /// The machine, by its name.
    machine: &'static str,
    /// The network, by its name.
    network: &'static str,
    /// The socket the file names, where it names one.
    named: Option<&'static str>,
}

impl Unbound {
    /// `network` of `machine`, its file naming `named`.
    const fn new(
        machine: &'static str,
        network: &'static str,
        named: Option<&'static str>,
    ) -> Self {
        Self {
            machine,
            network,
            named,
        }
    }
}

/// The first slot of the first bus a bound network takes, the next one
/// each after it: as the flagship's test binds the office.
const FIRST_SLOT: u8 = 0x10;

/// The one table of the images that live the long run: for each a test of
/// its own, named after its example and its machine.
macro_rules! long_runs {
    ($($test:ident => $image:expr,)+) => {
        /// Every image, by the name of its own test.
        const LIVING: &[(&str, Image)] = &[$((stringify!($test), $image)),+];

        $(
            /// Verifies: REQ-TEST-91, REQ-TEST-264, REQ-TEST-889, REQ-TEST-890,
            /// REQ-TEST-891, REQ-TEST-892, Q-266, roadmap M0.78. Technique:
            /// scenario -- the long run of one image of the example
            /// library. Oracle: specification: every claim held after each
            /// disturbance, and thirty-six hours of the machine's own time
            /// measured.
            #[test]
            fn $test() {
                lived_through($image);
            }
        )+
    };
}

long_runs! {
    the_example_ci_runner_lives_the_long_run => Image { example: "ci", machine: "runner" },
    the_example_company_files_lives_the_long_run => Image { example: "company", machine: "files" },
    the_example_company_gw_berlin_lives_the_long_run => Image { example: "company", machine: "gw-berlin" },
    the_example_company_gw_vienna_lives_the_long_run => Image { example: "company", machine: "gw-vienna" },
    the_example_company_gw_zurich_lives_the_long_run => Image { example: "company", machine: "gw-zurich" },
    the_example_company_laptop_lives_the_long_run => Image { example: "company", machine: "laptop" },
    the_example_laptop_desktop_kq7zvx_lives_the_long_run => Image { example: "laptop-desktop", machine: "kq7zvx" },
    the_example_lobby_kiosk01_lives_the_long_run => Image { example: "lobby", machine: "kiosk01" },
    the_example_office_files_lives_the_long_run => Image { example: "office", machine: "files" },
    the_example_office_gw01_lives_the_long_run => Image { example: "office", machine: "gw01" },
    the_example_studio_desk_lives_the_long_run => Image { example: "studio", machine: "desk" },
    the_example_studio_files_lives_the_long_run => Image { example: "studio", machine: "files" },
    the_example_studio_intranet_lives_the_long_run => Image { example: "studio", machine: "intranet" },
    the_example_studio_router_lives_the_long_run => Image { example: "studio", machine: "router" },
}

/// Verifies: Q-266, roadmap M0.78, D-20261223-0828. Technique: exhaustive
/// -- a registry held to what it registers, every machine of every
/// directory of the checkout's `examples/`. Oracle: specification: each
/// image named once, by a test named after its example and its machine,
/// each of a night of its own and none the release tier's (the
/// coordinator's ruling of 2026-12-29), and each example's networks bound
/// to no socket listed once.
#[test]
fn every_image_of_the_example_library_lives_the_long_run() {
    let mut listed: Vec<(String, String)> = LIVING
        .iter()
        .map(|(_, image)| (image.example.to_owned(), image.machine.to_owned()))
        .collect();
    listed.sort();
    let mut every: Vec<(String, String)> = crate::warmed::examples()
        .into_iter()
        .flat_map(|example| {
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples")
                .join(&example);
            crate::warmed::machines(&source)
                .into_iter()
                .map(move |(machine, _)| (example.clone(), machine))
        })
        .collect();
    every.sort();
    assert_eq!(listed, every);
    for (test, image) in LIVING {
        assert_eq!(
            *test,
            format!(
                "the_example_{}_{}_lives_the_long_run",
                image.example.replace('-', "_"),
                image.machine.replace('-', "_")
            ),
            "a test is named after its image"
        );
    }
    let examples: Vec<&str> = UNBOUND.iter().map(|(example, _)| *example).collect();
    assert_eq!(examples, crate::warmed::examples(), "each example once");
    // Each example's networks bound to no socket a virtual machine is
    // given, as its files say them.
    for (example, unbound) in UNBOUND {
        let listed: Vec<(String, String, Option<String>)> = unbound
            .iter()
            .map(|entry| {
                (
                    entry.machine.to_owned(),
                    entry.network.to_owned(),
                    entry.named.map(str::to_owned),
                )
            })
            .collect();
        assert_eq!(listed, unbound_in(example), "{example}");
    }
    // Each of a night of its own: the effect stage of no tier runs it, the
    // release tier's among them, until each has a VM of its own.
    let pipeline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/legacy.sh");
    let text = std::fs::read_to_string(&pipeline)
        .unwrap_or_else(|error| panic!("{}: {}", pipeline.display(), atomos_error::said(&error)));
    let own = listed_in(&text, "NIGHTS_OF_THEIR_OWN_TESTS");
    let release = listed_in(&text, "RELEASE_TIER_TESTS");
    let living: Vec<String> = LIVING
        .iter()
        .map(|(test, _)| format!("aged::{test}"))
        .collect();
    assert_eq!(own, living, "every image's long run a night of its own");
    assert!(
        release.iter().all(|test| !test.starts_with("aged::")),
        "no image's long run is the release tier's: {release:?}"
    );
}

/// The tests the shell array `array` of the pipeline's `text` names, in its
/// order.
fn listed_in(text: &str, array: &str) -> Vec<String> {
    let (_, listed) = text
        .split_once(&format!("\n{array}=("))
        .and_then(|(before, after)| Some((before, after.split_once(')')?.0)))
        .unwrap_or_else(|| panic!("ci/legacy.sh has no {array}"));
    listed.split_whitespace().map(str::to_owned).collect()
}

/// Of the example `example`, as its files say them, each network of each
/// machine -- in the project's order of its machines and each file's of its
/// networks -- that is bound to no socket a virtual machine is given: by
/// none, or by one that is neither a hardware address nor a slot on the
/// first bus, a device's first function between 02 and 1f, which
/// `atomos test` gives -- the machine, the network, and the socket its file
/// names. A tunnel's end, a network the project gives `wireguard`, is on no
/// wire.
fn unbound_in(example: &str) -> Vec<(String, String, Option<String>)> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(example);
    let file = source.join(atomos_config::project::FILE);
    let read = |file: &Path| {
        std::fs::read_to_string(file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)))
    };
    let project = atomos_config::project::read(&file.display().to_string(), &read(&file))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let tunnels: Vec<&str> = project
        .networks
        .iter()
        .filter(|network| network.wireguard.is_some())
        .map(|network| network.name.value.as_str())
        .collect();
    let mut unbound = Vec::new();
    for (machine, file) in crate::warmed::machines(&source) {
        let image = atomos_config::project::image(&file.display().to_string(), &read(&file))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for attachment in image.networks {
            let network = attachment.network.value;
            if tunnels.contains(&network.as_str()) {
                continue;
            }
            match attachment.socket.map(|socket| socket.value) {
                None => unbound.push((machine.clone(), network, None)),
                Some(socket) if !atomos_test_gives(&socket) => {
                    unbound.push((machine.clone(), network, Some(socket)));
                }
                Some(_) => {}
            }
        }
    }
    unbound
}

/// Whether `socket` is one `atomos test` gives a virtual machine: a
/// hardware address, six bytes in hexadecimal between colons, or a slot on
/// the first bus, a device's first function between 02 and 1f.
fn atomos_test_gives(socket: &str) -> bool {
    let hardware = socket.split(':').count() == 6
        && socket
            .split(':')
            .all(|byte| byte.len() == 2 && byte.bytes().all(|digit| digit.is_ascii_hexdigit()));
    let slot = socket
        .strip_prefix("pci-0000:00:")
        .and_then(|device| device.strip_suffix(".0"))
        .filter(|device| device.len() == 2)
        .and_then(|device| u8::from_str_radix(device, 16).ok())
        .is_some_and(|device| (0x02..=0x1f).contains(&device));
    hardware || slot
}

/// The long run of `image`: its example founded in a workspace of the
/// test's own, its networks bound, and `atomos test` of its machine on the
/// virtual clock, every disturbance done and the breaking run left out.
fn lived_through(image: Image) {
    if !crate::the_long_run_s_tier() {
        return;
    }
    let at = workspace();
    let project = crate::warmed::founded(&at, image.example);
    bound(&project, image.example);
    let began = std::time::Instant::now();
    let (said, passed) = atomos_test_run(
        &project.join(format!("{}.atomos.yaml", image.machine)),
        &at,
        (&["--yes", "--leave-out", "breaking"], &[PASSPHRASE]),
        "virtual",
    );
    eprintln!(
        "{} {}: the long run took {} s of the host's",
        image.example,
        image.machine,
        began.elapsed().as_secs()
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    lived_whole(&said);
}

/// Every network of every machine of the example at `project` that its
/// file binds to no socket a virtual machine is given ([`UNBOUND`]) bound
/// to a slot of its own, one after another from [`FIRST_SLOT`], untagged
/// -- or as its file says it, where it names a socket.
fn bound(project: &Path, example: &str) {
    let (_, unbound) = UNBOUND
        .iter()
        .find(|(name, _)| *name == example)
        .unwrap_or_else(|| panic!("{example} is no example of the table"));
    for (
        slot,
        Unbound {
            machine,
            network,
            named,
        },
    ) in (FIRST_SLOT..).zip(unbound.iter())
    {
        let file = project.join(format!("{machine}.atomos.yaml"));
        let text = std::fs::read_to_string(&file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        let entry = format!("  - network: {network}\n");
        let socket = format!("    socket: pci-0000:00:{slot:02x}.0\n");
        let bound = match named {
            Some(named) => crate::common::fixtures::edited(
                &text,
                &format!("{entry}    socket: {named}\n"),
                &format!("{entry}{socket}"),
            ),
            None => crate::common::fixtures::edited(
                &text,
                &entry,
                &format!("{entry}{socket}    tagged: false\n"),
            ),
        };
        std::fs::write(&file, bound).expect("the machine's file, bound");
    }
}

/// That the run `said` lived the long run whole: its summary's row says
/// what passed of the machine's own time over every leg, which is no less
/// than thirty-six hours -- a leg short of its span fails the disturbing,
/// which passed -- and says it, for the night's record of how long each
/// image takes.
pub(crate) fn lived_whole(said: &str) {
    let row = said
        .lines()
        .find(|line| line.contains("The long run"))
        .unwrap_or_else(|| panic!("no long run was lived:\n{said}"));
    eprintln!("{}", row.trim());
    let hours: f64 = row
        .split_once("The long run")
        .and_then(|(_, rest)| rest.trim_start().split(' ').next())
        .and_then(|hours| hours.parse().ok())
        .unwrap_or_else(|| panic!("the long run's row says no hours: {row}"));
    assert!(hours >= 36.0, "{hours} h of its own, not 36: {row}");
}
