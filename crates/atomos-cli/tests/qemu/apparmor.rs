// SPDX-License-Identifier: Apache-2.0

//! The enforced system services' `AppArmor` profiles in a test guest, and
//! the record of observed reach they are completed by (roadmap M4.9, the
//! coordinator's ruling of 2026-12-29 on the review of block apparmor1; the
//! block enforcedonly): `AppArmor`'s parser, pinned (ci/oracles/packages,
//! decision 0077), laid into the test image with the ABI the profiles name,
//! runs inside the guest alone -- never on a host, neither in a test nor in
//! the build (CONTRIBUTING.md section 15). The image lays the profiles of
//! the services it enforces and of no other; the test daemon compiles every
//! one and loads it in complain mode before `sysinit.target`
//! (`atomos-testd load-profiles`), timing both, and each of those services'
//! units is attached to its profile by a drop-in the test lays
//! (`AppArmorProfile=`, without `-`). Each profile is laid over the image's
//! without the rules the record and the reach kept by hand give it
//! (`untraced`), so that the trace sees again every access they grant.
//! What a service then does beyond its manifest the kernel allows and
//! records (`apparmor="ALLOWED"`): its rows, held to the record checked in
//! (crates/atomos-modules/data/observed-reach.tsv,
//! `atomos_modules::systemd::reach`) and the reach kept by hand beside it,
//! from which the unit builder compiles each enforced profile -- a new row
//! fails this test, a row of the guest's the trace no longer sees fails it
//! by name, and `ATOMOS_BLESS=1` writes the guest's rows as seen, neither
//! more nor fewer (the coordinator, 2027-01-01, finding tracereds-1). This
//! test measures, in complain mode and for these profiles alone; the
//! profiles as shipped, the record's rules in them and enforced, are proven
//! on the real image by the QEMU tests `enforced::`.
//!
//! A red says what it means (`fault`, the coordinator, 2026-12-30): every
//! service traced is enforced, so a new row is a fault of the product --
//! every machine refuses it what it did here. Each new row is said with the
//! kernel's record it was read from. A record whose name or
//! other field would hold a tab or a line's end in the record is refused,
//! quoted: such a row would read as another, one that grants (coretech-r93
//! A93-1); so is a grant beneath the guest's own PCI slots, which its
//! service's manifest says by its kind.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_config::accounts::MACHINE_PIDS;
use atomos_config::schema::telemetry::SECURITY_UNIT;
use atomos_modules::systemd::reach::{self, Access, Row, Trace, Tracing};
use atomos_qemu::machine::Display;
use atomos_test_image::fitting::Laid;
use atomos_test_world::TEST_SLICE;
use atomos_test_world::refusal::{Fields, Record};
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::received::Received;

use crate::acceptance::building::{laying, output};
use crate::acceptance::desktop::{
    self, DesktopMachine, PROCESSORS, a_desktop_built, a_desktop_started,
};
use crate::acceptance::desktop_keys::signed_in_by_her_keys;
use crate::acceptance::pooled::{ORDINARY, as_root, pooled_built_laying_as, pooled_started_as};
use crate::acceptance::shipped::{
    another_project_s_root, certified_by_the_world, securing_built, shipping_started, taken_until,
};
use crate::common::fixtures::PROVIDING;
use crate::{Timeout, plain, tail};

/// Where the guest's parser is laid: where Debian's package puts it.
const PARSER: &str = "/usr/sbin/apparmor_parser";

/// The ABI the profiles are written against (`abi <abi/4.0>,`), where the
/// parser looks for it.
const ABI: &str = "/etc/apparmor.d/abi/4.0";

/// Where the profiles lie, in the image and in the pinned environment.
const PROFILES: &str = "/etc/apparmor.d";

/// The test's unit that has the daemon load the profiles.
const LOADER: &str = "atomos-test-apparmor.service";

/// Why the trace's machines are judged at their end by their journals:
/// their kernels print a record of each access a profile in complain mode
/// allows, by the hundred at a start, and a record printed while a
/// process's line is half written on the console continues it, never a
/// line the judge can take for the kernel's.
const BY_THE_JOURNAL: &str = "a boot with every enforced service's profile in complain mode, \
                              whose records the console cannot keep each on a line of its own";

/// Where the units are.
const UNITS: &str = "/etc/systemd/system";

/// The record of observed reach checked in, from this crate's directory.
const RECORD: &str = "../atomos-modules/data/observed-reach.tsv";

/// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle: the record of
/// observed reach checked in.
///
/// A router -- the pooled machine providing a network, its pool's upkeep
/// among its services, each started by its claim -- started with every
/// enforced service's profile loaded in complain mode by the pinned parser
/// inside it, each without the rules its record gives it: every profile
/// the image carries compiled and loaded, what each run took said; every
/// enforced service's access beyond its manifest one the record checked in
/// or the reach kept by hand holds, and every row the record holds of the
/// router one its trace saw again.
#[test]
fn a_router_s_profiles_load_in_its_guest_and_its_services_keep_to_the_trace() {
    // A router whose project's plane runs on it: its memory raised to the
    // plane's floor its image carries (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::plane_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let own = pooled_built_laying_as(&at, &[], &PROVIDING);
    let profiles = listed_in_the_system(&at, PROFILES.trim_start_matches('/'));
    assert!(!profiles.is_empty(), "the image lays no profile");
    laying(
        &at,
        &at.join("pooled.atomos.yaml"),
        &laid_for_the_trace(&at, &profiles),
    );
    let (mut machine, _) = pooled_started_as(&at, &at, &own, (None, &[]));
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    // Twice a boot's patience: every access a profile does not allow is a
    // line of the kernel's on the serial console, thousands at a router's
    // start, and the console is as slow as its line.
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration() * 2));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    held_to_the_trace(&at, ROUTER, &profiles, &said);
}

/// The router's name in the record's rows.
const ROUTER: &str = "router";

/// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle: the record of
/// observed reach checked in.
///
/// A desktop -- the bounded machine with a person's desktop session --
/// started as the router is, with every enforced service's profile loaded
/// in complain mode, each without the rules its record gives it -- the
/// login daemon's (coretech-r116 B116-1) among them: every profile the
/// image carries compiled and loaded, what each run took said; every
/// enforced service's access beyond its manifest one the record checked in
/// or the reach kept by hand holds, and every row the record holds of the
/// desktop one its trace saw again -- the login daemon's as a person signs
/// in at the login screen, which root starts, by her keys, a wrong
/// password and then hers
/// (`acceptance::desktop_keys::signed_in_by_her_keys`), and as it refuses
/// a caller of the login screen's account outside its unit, which no boot
/// alone does: PAM's reads, its helper's, the person's session started,
/// her key handed to her store -- a stand-in of it, which no image carries
/// before M6.29 (`store_handed::a_store_stood_in`) -- and logind's records
/// read.
#[test]
fn a_desktop_s_profiles_load_in_its_guest_and_its_services_keep_to_the_trace() {
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let key = a_desktop_built(&at);
    let profiles = listed_in_the_system(&at, PROFILES.trim_start_matches('/'));
    assert!(!profiles.is_empty(), "the image lays no profile");
    laying(
        &at,
        &at.join("bounded.atomos.yaml"),
        &laid_for_the_trace(&at, &profiles),
    );
    let DesktopMachine {
        mut machine,
        told,
        port,
        ..
    } = a_desktop_started(&at, &at, &key, PROCESSORS).session();
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    // A person's store for the daemon to hand her key to as she signs in,
    // which no image carries before M6.29: the store-key claim's stand-in
    // (`store_handed`), so that the daemon's connection to the store's
    // socket, and its judgement of the store's process, are traced.
    crate::store_handed::the_guest_laid(
        port,
        &at.join("keys/ssh-root"),
        &crate::store_handed::store_guest_built(&at),
    );
    crate::store_handed::a_store_stood_in(port, &at.join("keys/ssh-root"));
    signed_in_by_her_keys(&machine, port, &at.join("keys/ssh-root"));
    // The daemon's word of her store, which says whether the hand-over the
    // trace is to hold came at all.
    let store = crate::acceptance::pooled::as_root(
        port,
        &at.join("keys/ssh-root"),
        &format!(
            "journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT={} | grep -F -e store -e TPM || true",
            atomos_config::expectations::LOGIN_UNIT
        ),
    );
    println!("READ apparmor: the login daemon's word of her store\n{store}");
    // And a caller of the login screen's account outside its unit, which
    // the daemon judges by logind's records and refuses: its reads of
    // them, which no sign-in makes.
    crate::acceptance::pooled::as_root(
        port,
        &at.join("keys/ssh-root"),
        &format!(
            "systemd-run --uid={account} --wait --pipe --collect \
             --unit=atomos-greeter-elsewhere varlinkctl call {daemon} \
             de.ts13.atomos.Login.ListPeople '{{}}' 2>&1 || true",
            account = atomos_login::caller::GREETER_ACCOUNT,
            daemon = atomos_login::protocol::SOCKET,
        ),
    );
    let said = plain(told.said());
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    held_to_the_trace(&at, DESKTOP, &profiles, &said);
}

/// The desktop's name in the record's rows.
const DESKTOP: &str = "desktop";

/// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle: the record of
/// observed reach checked in.
///
/// A desktop whose barrier at sysinit fails and halts it (decision 0269
/// point 3; the early key halts nothing since decision 0152 §7 as amended
/// 2026-12-30) -- one that seals its SSH host key, the barrier made to fail
/// by the test image's drop-in: the unit that puts its consoles back on
/// the screen as it halts, which runs only then, its profile laid without
/// the rules its record gives it and loaded by the one loader in complain
/// mode as the halt starts it, and the consoles on the screen before the
/// halt; its every access beyond its manifest, as the console's records
/// show them, one the record checked in or the reach kept by hand holds,
/// and every row the record holds of the halting desktop one its trace saw
/// again. Its machine halts in its start, before its journal leaves it,
/// and the one profile in complain mode prints few records, each on a line
/// of its own. Its unit runs only as the machine halts, so that a desktop's
/// start traces it never (the block enforcedonly): the bounded desktop's
/// start traces the login daemon's
/// ([`a_desktop_s_profiles_load_in_its_guest_and_its_services_keep_to_the_trace`]).
#[test]
fn a_halting_desktop_s_consoles_keep_to_the_trace() {
    use crate::acceptance::halted::{a_desktop_sealing_its_host_key, halted_by_its_barrier};

    // The desktop on its hardware (`desktop::its_hardware`), started once.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let configuration = a_desktop_sealing_its_host_key(&at);
    let unit = atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;
    let profile = unit.trim_end_matches(".service");
    let profiles = listed_in_the_system(&at, PROFILES.trim_start_matches('/'));
    assert!(
        profiles.iter().any(|laid| laid == profile),
        "the image lays no profile {profile}: {profiles:?}"
    );
    let path = format!("{PROFILES}/{profile}");
    let text = String::from_utf8(in_the_system(&at, &path)).expect("a profile's text");
    let halted = halted_by_its_barrier(
        &at,
        &configuration,
        (
            &[
                Laid::file(&path, 0o644, untraced(&text).into_bytes()).expect("a place"),
                complained_by_its_own_loader(unit),
            ],
            &|_| (),
        ),
        "traced",
    );
    halted.the_consoles_shown_before_the_halt();
    let console = atomos_test_world::refusal::Console::read(&halted.said);
    let mut unproven: Vec<String> = console
        .unreadable
        .iter()
        .map(|unreadable| format!("{unreadable:?}"))
        .chain(console.losses.iter().cloned())
        .collect();
    if console.records.is_empty() {
        unproven.push("no audit record of the kernel's was read".to_owned());
    }
    // Where it halted, the consoles shown before the halt are its unit's
    // work: it ran.
    let ran = BTreeSet::from([reach::said_of_its_kind(profile, "").0]);
    held_with(
        HALTING_DESKTOP,
        &record_rows_of(
            &console.records,
            &BTreeSet::from([profile]),
            HALTING_DESKTOP,
        ),
        &ran,
        (!unproven.is_empty()).then(|| unproven.join("; ")),
    );
}

/// The halting desktop's name in the record's rows.
const HALTING_DESKTOP: &str = "halting-desktop";

/// The drop-in over the image's one loader of the enforced profiles that
/// has it load `unit`'s profile again, in complain mode, for the trace,
/// once it has loaded every enforced profile as the image does: the
/// image's own parser, the one that enforces the profile there -- Debian's
/// `apparmor` 4.1.0-1, the version `ci/oracles/packages.lock` pins as well
/// --, the same profile replaced, the kernel recording what it allows
/// beyond it rather than refusing it, and every other profile enforced.
fn complained_by_its_own_loader(unit: &str) -> Laid {
    let loader = atomos_config::expectations::profiles_loader_unit();
    let profile = unit.trim_end_matches(".service");
    Laid::file(
        &format!("{UNITS}/{loader}.d/50-atomos-test-apparmor.conf"),
        0o644,
        format!(
            "[Service]\n\
             ExecStart={PARSER} --replace --skip-cache --complain -- {PROFILES}/{profile}\n"
        )
        .into_bytes(),
    )
    .expect("a place")
}

/// Verifies: STD-SEC-38, M4.9, M7.55. Technique: scenario. Oracle: the
/// record of observed reach checked in.
///
/// A machine that ships its journal and its security events -- the
/// shipping machine, its project naming a security receiver beside its
/// journal's: the test's own two, on the host, each reached by its name,
/// which the shipper asks the machine's resolver for -- started as the
/// router is: every enforced service's profile its image carries compiled
/// and loaded in complain mode inside it, the security shipper's among
/// them; root logged in, a session logind says and the security shipper
/// sends, until the SIEM takes it; and every enforced service's access
/// beyond its manifest one the record checked in or the reach kept by hand
/// holds -- the security shipper's lookup of its receiver's name among
/// them --, and every row the record holds of the shipping machine one its
/// trace saw again.
#[test]
fn a_shipping_machine_s_profiles_load_in_its_guest_and_its_shippers_keep_to_the_trace() {
    // The shipping machine in its 2 GiB (`shipping_started`).
    let _machines = qemu::declared(Machines::of(
        1,
        atomos_qemu::machine::mebibytes(2048),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (world, world_key) = certified_by_the_world();
    let elsewhere = another_project_s_root();
    let received = Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let siem = Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let built = securing_built(&at, received.address().port(), siem.address().port());
    let (certificate, key) = &built.receiver;
    received.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );
    let (certificate, key) = built
        .siem
        .as_ref()
        .expect("the security receiver's certificate");
    siem.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );
    let profiles = listed_in_the_system(&at, PROFILES.trim_start_matches('/'));
    let security = SECURITY_UNIT.trim_end_matches(".service");
    assert!(
        profiles.iter().any(|profile| profile == security),
        "the image lays no profile of {SECURITY_UNIT}: {profiles:?}"
    );
    let (mut machine, port) = shipping_started(&at, &built, &laid_for_the_trace(&at, &profiles));
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration() * 2));
    // Root's login: a session logind says, which the security shipper
    // sends to the SIEM it looked up by its name.
    as_root(port, &at.join("keys/ssh-root"), "true");
    taken_until(
        &siem,
        &machine,
        Timeout::Boot,
        ("the SIEM takes a security event", |records: &[_]| {
            !records.is_empty()
        }),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    held_to_the_trace(&at, SHIPPING, &profiles, &said);
}

/// The pooled machine with its one pool named `system`, not `data`: each
/// unit of a pool is named for its pool (`atomos-pool-reserve-system`),
/// and the record holds a unit's rows by its name.
const A_POOL_NAMED_SYSTEM: crate::common::fixtures::Form = crate::common::fixtures::Form {
    name: "the pooled machine, its pool named system",
    fixture: "pooled",
    machine: Some(("pooled.atomos.yaml", its_pool_named_system)),
    project: None,
    given: None,
    acknowledges: &[crate::common::administrator::Acknowledged {
        warning: "data-without-backup",
        because: "the test's disk is thrown away with the test",
    }],
};

/// The pooled machine's file with its pool named `system`, and the
/// acknowledgement of its pool's missing backup taken out, which names the
/// pool among its facts: written again as the finding raised says it.
fn its_pool_named_system(machine: &str) -> String {
    use crate::common::fixtures::edited;
    let renamed = edited(machine, "  - name: data\n", "  - name: system\n");
    let acknowledged = renamed
        .lines()
        .position(|line| line == "  - warning: data-without-backup")
        .expect("the fixture acknowledges its pool's missing backup");
    renamed
        .lines()
        .enumerate()
        .filter(|(at, _)| !(acknowledged..acknowledged + 3).contains(at))
        .fold(String::new(), |mut kept, (_, line)| {
            kept.push_str(line);
            kept.push('\n');
            kept
        })
}

/// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle: the record of
/// observed reach checked in.
///
/// The pooled machine whose one pool is named `system` -- its pool's units
/// named for it, `atomos-pool-reserve-system` among them -- started as the
/// router is: every enforced service's profile its image carries compiled
/// and loaded in complain mode inside it, and every enforced service's
/// access beyond its manifest one the record checked in or the reach kept
/// by hand holds, and every row the record holds of this machine one its
/// trace saw again, so that a unit of a pool does what the same unit of a
/// pool of another name does, by its own rows. Escape: ESC-108.
#[test]
fn a_machine_whose_pool_is_named_system_keeps_its_pool_s_units_to_the_trace() {
    let _machines = qemu::declared(Machines::of(1, ORDINARY.memory, Display::OF_A_MACHINE));
    let at = workspace();
    let own = pooled_built_laying_as(&at, &[], &A_POOL_NAMED_SYSTEM);
    let profiles = listed_in_the_system(&at, PROFILES.trim_start_matches('/'));
    assert!(
        profiles
            .iter()
            .any(|profile| profile == "atomos-pool-reserve-system"),
        "the image lays no profile of the system pool's reserve: {profiles:?}"
    );
    laying(
        &at,
        &at.join("pooled.atomos.yaml"),
        &laid_for_the_trace(&at, &profiles),
    );
    let (mut machine, _) = pooled_started_as(&at, &at, &own, (None, &[]));
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration() * 2));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    held_to_the_trace(&at, POOL_NAMED_SYSTEM, &profiles, &said);
}

/// The pooled machine whose pool is named `system`, by its name in the
/// record's rows.
const POOL_NAMED_SYSTEM: &str = "pool-named-system";

/// The shipping machine's name in the record's rows.
const SHIPPING: &str = "shipping";

/// What the machine started in `at` -- `machine`, by its name in the record
/// -- said, `said`, to its claims' summary, and wrote into its journal,
/// held to the record of observed reach: every profile of `profiles`
/// loaded, what compiling and loading them took said; and the machine's
/// rows of the record exactly what its services did beyond their
/// manifests (`reach::traced`) -- a new row, a row no longer seen, and a
/// row kept by hand that was seen each said and failing the test
/// (`ATOMOS_BLESS=1` writes the machine's rows as seen), and a program of
/// the record's of which nothing was seen failing it whether or not it
/// blesses; a row put in by hand that nobody asks said by name, the
/// breaker, in the same run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn held_to_the_trace(at: &Path, machine: &str, profiles: &[String], said: &str) {
    let journal = std::fs::read(at.join(atomos_testkit::qemu::JOURNAL)).expect("the journal");
    let journal = atomos_journal_export::forwarded(&journal);
    // What the daemon said as it loaded the profiles, from the journal: on
    // the console, the kernel's lines run into it. What compiling and
    // loading them took on the guest (the review of apparmor1, finding 4).
    let told: Vec<&str> = journal
        .iter()
        .filter(|entry| entry.text("_SYSTEMD_UNIT") == Some(LOADER))
        .filter_map(|entry| entry.text("MESSAGE"))
        .filter(|message| message.starts_with("APPARMOR "))
        .collect();
    for line in &told {
        eprintln!("apparmor: {line}");
    }
    let loaded = told
        .iter()
        .find_map(|line| line.strip_prefix("APPARMOR loaded "))
        .unwrap_or_else(|| panic!("the profiles were not loaded:\n{}", tail(said)));
    let named: BTreeSet<&str> = loaded
        .split_once(": ")
        .map_or("", |(_, names)| names)
        .split(' ')
        .collect();
    let laid: BTreeSet<&str> = profiles.iter().map(String::as_str).collect();
    assert_eq!(named, laid, "{loaded}");
    held_with(
        machine,
        &rows_the_journal_says(&journal, &laid, machine),
        &ran_to_their_end(&journal, &laid),
        recording_unproven(&journal),
    );
}

/// The record of observed reach held to what a trace on the machine the
/// record names `machine` saw, `seen` -- each row with the kernel's record
/// that said it --, the programs whose units ran to their end `ran`, each
/// said of its kind, and why the kernel's recording of its start cannot be
/// taken as whole, `unproven`, if it cannot: the machine's rows of the
/// record exactly what its services did beyond their manifests
/// (`reach::traced`) -- a new row, a row no longer seen, and a row kept by
/// hand that was seen each said and failing the test (`ATOMOS_BLESS=1`
/// writes the machine's rows as seen), and a program of the record's of
/// which nothing was seen failing it whether or not it blesses; a row put
/// in by hand that nobody asks said by name, the breaker, in the same run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn held_with(
    machine: &str,
    seen: &BTreeMap<Row, String>,
    ran: &BTreeSet<String>,
    unproven: Option<String>,
) {
    let checked_in = Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORD);
    let held = std::fs::read_to_string(&checked_in).expect("the record checked in");
    // Read and written by the one form, its writer's and the unit
    // builder's (coretech-r93 A93-1).
    let rows: Vec<Row> = seen.keys().cloned().collect();
    // A program that ran to its end and was seen to ask nothing beyond its
    // manifest has its rows written away -- only where the recording is
    // shown whole; where it is not, no run, blessing or not, writes any
    // row away. That no access was recorded at all leaves the recording
    // unshown only where the record holds rows of the machine to write
    // away.
    let holds_the_machine_s = reach::read(&held)
        .unwrap_or_else(|unread| {
            panic!("{}: {}", checked_in.display(), atomos_error::said(&unread))
        })
        .iter()
        .any(|row| row.machine == machine);
    let unproven = match (unproven, rows.is_empty() && holds_the_machine_s) {
        (unproven, false) => unproven,
        (None, true) => Some(NOTHING_RECORDED.to_owned()),
        (Some(why), true) => Some(format!("{why}; {NOTHING_RECORDED}")),
    };
    if let Some(why) = unproven {
        panic!(
            "the kernel's recording of the {machine}'s start is not shown whole, so no row of the \
             record can be judged unasked: {why}"
        );
    }
    let made = |record: &str| {
        reach::traced(record, reach::KEPT, machine, &rows, ran).unwrap_or_else(|unadded| {
            panic!("{}: {}", checked_in.display(), atomos_error::said(&unadded))
        })
    };
    let tracing = made(&held);
    let lines = |rows: &[Row]| -> Vec<String> {
        rows.iter()
            .map(|row| {
                row.line()
                    .unwrap_or_else(|unfit| panic!("{}", atomos_error::said(&unfit)))
            })
            .collect()
    };
    for row in &tracing.new {
        let record = seen.get(row).map_or("", String::as_str);
        eprintln!(
            "apparmor: a new row of the record: {}\n  the kernel's record: {record}",
            lines(std::slice::from_ref(row)).concat()
        );
    }
    let red = red(&tracing, &lines);
    // The fault is said before anything else: in the test's log, and first
    // in what differs. A run that blesses writes the machine's rows as the
    // kernel recorded them, as the one compare-or-bless does.
    if let Some(red) = &red {
        eprintln!("apparmor: {red}");
    }
    atomos_testkit::golden::held_by(&checked_in, &tracing.text, |golden| {
        red.as_ref().map(|red| {
            atomos_testkit::golden::Judged::Differs(format!(
                "{red}\n{}",
                atomos_testkit::golden::difference(&checked_in, golden, tracing.text.as_bytes())
            ))
        })
    });
    // A program the trace saw nothing of fails whether or not the run
    // blesses, its rows kept as they were: a run that did not see it run
    // says nothing of what it asks.
    assert!(
        tracing.silent.is_empty(),
        "the trace saw nothing of {} on the {machine}, of which the record holds rows: a program \
         that did not run, or whose records were lost -- never a reason to write its rows away",
        tracing.silent.join(", ")
    );
    // A row kept by hand that the trace saw is the record's now, written
    // in by a run that blesses: it fails until it goes from the reach kept
    // by hand, so that the list only shrinks by itself.
    assert!(
        tracing.kept_seen.is_empty(),
        "the trace saw {} row(s) kept by hand (crates/atomos-modules/data/observed-reach-kept.tsv), \
         which the record holds now: take each out of the reach kept by hand:\n{:#?}",
        tracing.kept_seen.len(),
        tracing.kept_seen
    );
    // The breaker, in the same run (the coordinator, 2027-01-01): the
    // record written with a row of a program the trace saw, or saw run to
    // its end, which nobody asks, put in by hand, is said untraced by that
    // row's name.
    let asked = rows
        .first()
        .map(|row| row.program.as_str())
        .or_else(|| ran.first().map(String::as_str))
        .expect("the trace saw its programs, or saw them run");
    let planted = Row {
        program: asked.to_owned(),
        access: Access::Execute,
        reached: "/usr/bin/atomos-planted-by-hand".to_owned(),
        trace: Trace::ComplainMode,
        machine: machine.to_owned(),
    };
    let with_it = reach::written(
        &reach::read(&tracing.text)
            .expect("the record it writes reads")
            .into_iter()
            .chain([planted.clone()])
            .collect::<Vec<_>>(),
    )
    .expect("rows it holds");
    assert_eq!(made(&with_it).untraced, [planted], "the breaker");
}

/// What a red of the record says (the coordinator, 2026-12-30 and
/// 2027-01-01): a fault of the product first and apart ([`fault`]), then
/// the guest's rows the trace no longer sees ([`untraced_said`]); none where
/// there is neither. `lines` says each row as the record's line.
fn red(tracing: &Tracing, lines: &dyn Fn(&[Row]) -> Vec<String>) -> Option<String> {
    match (
        fault(&lines(&tracing.new)),
        untraced_said(&lines(&tracing.untraced)),
    ) {
        (Some(fault), Some(untraced)) => Some(format!("{fault}\n{untraced}")),
        (fault, untraced) => fault.or(untraced),
    }
}

/// What the rows of the record the trace no longer sees on its guest --
/// `untraced`, each the record's line -- mean (the coordinator,
/// 2027-01-01): each goes, or stands only with its reason, kept by hand;
/// none where there is none.
fn untraced_said(untraced: &[String]) -> Option<String> {
    (!untraced.is_empty()).then(|| {
        format!(
            "the record holds {} row(s) of this guest that no service asked of its trace: each \
             goes -- ATOMOS_BLESS=1 writes the record without it, and a row of an enforced \
             program goes only with its program's enforced:: test green after --, or, where its \
             service needs it at a fault, on hardware or in a state this guest does not have, \
             into crates/atomos-modules/data/observed-reach-kept.tsv with why:\n{}",
            untraced.len(),
            rows_indented(untraced)
        )
    })
}

/// What the rows a run found that the record checked in does not hold --
/// `new`, each the record's line -- mean (the coordinator, 2026-12-30): the
/// image lays and the trace loads only enforced profiles, so each is what an
/// enforced profile refuses on every machine but this test's, which loads it
/// in complain mode -- a fault of the product; none where there is none.
fn fault(new: &[String]) -> Option<String> {
    (!new.is_empty()).then(|| {
        format!(
            "a fault of the product: {} access(es) of a service whose AppArmor profile is \
             enforced, beyond that profile -- every machine refuses the service this, which the \
             test's complain mode let pass. Mend the service, or, only where it should do this, \
             write the row in with ATOMOS_BLESS=1, a wider enforced profile:\n{}",
            new.len(),
            rows_indented(new)
        )
    })
}

/// `rows`, a line each, indented.
fn rows_indented(rows: &[String]) -> String {
    rows.iter().fold(String::new(), |mut text, row| {
        text.push_str("  ");
        text.push_str(row);
        text.push('\n');
        text
    })
}

/// The names of the files directly in `directory` of the system the build
/// in `at` wrote, read out of its squashfs by squashfs-tools.
fn listed_in_the_system(at: &Path, directory: &str) -> Vec<String> {
    let out = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-lc"])
        .arg(output(at, "root.raw"))
        .arg(directory)
        .output()
        .expect("unsquashfs runs");
    assert!(
        out.status.success(),
        "{directory}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let beneath = format!("squashfs-root/{directory}/");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix(&beneath))
        .filter(|name| !name.contains('/'))
        .map(str::to_owned)
        .collect()
}

/// The file at `path` of the system the build in `at` wrote, read out of
/// its squashfs by squashfs-tools.
fn in_the_system(at: &Path, path: &str) -> Vec<u8> {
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

/// `profile`, a profile's text as the unit builder writes it, without the
/// rules its record of observed reach and the reach kept by hand give it:
/// the line that says why it has them
/// (`atomos_program_manifest::OBSERVED_BECAUSE`) and every rule beneath it,
/// to the next group's line or the profile's end -- so that a trace sees
/// again every access they grant, and a row no service asks any more is
/// seen to be none (the coordinator, 2027-01-01, finding tracereds-1).
fn untraced(profile: &str) -> String {
    let because = format!("  # {}", atomos_program_manifest::OBSERVED_BECAUSE);
    let mut text = String::new();
    let mut beneath = false;
    for line in profile.split_inclusive('\n') {
        let said = line.trim_end_matches('\n');
        if said == because {
            beneath = true;
            continue;
        }
        if beneath && (said.starts_with("  # ") || said == "}") {
            beneath = false;
        }
        if !beneath {
            text.push_str(line);
        }
    }
    text
}

/// What the test lays over the image's root for the trace: the pinned
/// parser and the ABI its profiles name, out of the pinned environment
/// (`atomos_testkit::oracle::path`); the unit that has the daemon load
/// every profile in complain mode before `sysinit.target`, into the journal
/// alone -- a unit of the test's own, in the test's slice, which the claims
/// of every unit's ceiling pass over, declaring why it runs in the
/// machine's PID namespace, which the claim of root's PID namespace reads;
/// for each of `profiles`, its profile as the build in `at` wrote it
/// without the rules its record gives it ([`untraced`]), and a drop-in that
/// attaches the unit of its name to it, after the load; and one that orders
/// the image's one loader, which loads every one of them enforced, before
/// the test's.
fn laid_for_the_trace(at: &Path, profiles: &[String]) -> Vec<Laid> {
    let read = |path: &str| {
        let laid = atomos_testkit::oracle::path(path);
        std::fs::read(&laid).unwrap_or_else(|why| panic!("{}: {why}", laid.display()))
    };
    let testd = atomos_config::expectations::reading::TESTD;
    let loader = format!(
        "[Unit]\n\
         Description=Load the system services' AppArmor profiles in complain mode, for their \
         trace\n\
         DefaultDependencies=no\n\
         Before=sysinit.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         Slice={TEST_SLICE}\n\
         {MACHINE_PIDS}=the test's loader of the profiles, which reads no other process, \
         and whose end the traced services wait on: systemd 257 may count a start in a PID \
         namespace of its own done while it runs (M24.79)\n\
         StandardOutput=journal\n\
         StandardError=journal\n\
         ExecStart={testd} load-profiles {PROFILES} {PARSER}\n"
    );
    let mut laid = vec![
        Laid::file(PARSER, 0o755, read(PARSER)).expect("a place"),
        Laid::file(ABI, 0o644, read(ABI)).expect("a place"),
        Laid::file(&format!("{UNITS}/{LOADER}"), 0o644, loader.into_bytes()).expect("a place"),
        Laid::link(
            &format!("{UNITS}/sysinit.target.wants/{LOADER}"),
            &format!("{UNITS}/{LOADER}"),
        )
        .expect("a place"),
    ];
    for profile in profiles {
        let path = format!("{PROFILES}/{profile}");
        let text = String::from_utf8(in_the_system(at, &path)).expect("a profile's text");
        laid.push(Laid::file(&path, 0o644, untraced(&text).into_bytes()).expect("a place"));
        laid.push(
            Laid::file(
                &format!("{UNITS}/{profile}.service.d/50-atomos-test-apparmor.conf"),
                0o644,
                format!(
                    "[Unit]\n\
                     Wants={LOADER}\n\
                     After={LOADER}\n\
                     \n\
                     [Service]\n\
                     AppArmorProfile={profile}\n"
                )
                .into_bytes(),
            )
            .expect("a place"),
        );
    }
    // The profiles the image lays, every one enforced, are loaded by its
    // one loader first, and then again by the test's in complain mode:
    // what their services do beyond them is traced, not refused.
    let loader = atomos_config::expectations::profiles_loader_unit();
    laid.push(
        Laid::file(
            &format!("{UNITS}/{loader}.d/50-atomos-test-apparmor.conf"),
            0o644,
            format!("[Unit]\nBefore={LOADER}\n").into_bytes(),
        )
        .expect("a place"),
    );
    laid
}

/// The kernel's audit records of `journal` -- the machine's entries, as
/// journald exports them --, each once however many of the journal's
/// transports carried it; and the kernel's lines that say it lost records
/// (`atomos_test_world::refusal::lost`).
fn the_kernel_s_records(
    journal: &[atomos_journal_export::Exported],
) -> (BTreeSet<Record>, Vec<String>) {
    let mut records = BTreeSet::new();
    let mut losses = Vec::new();
    for entry in journal {
        let field = |name: &str| entry.text(name);
        let Some(message) = field("MESSAGE") else {
            continue;
        };
        let record = match field("_TRANSPORT") {
            Some("audit") => Some(Record::journalled(
                field("_AUDIT_TYPE").unwrap_or_default(),
                field("_AUDIT_ID").unwrap_or_default(),
                field("_SOURCE_REALTIME_TIMESTAMP").unwrap_or_default(),
                message,
            )),
            Some("kernel") => {
                if atomos_test_world::refusal::lost(message) {
                    losses.push(message.to_owned());
                }
                Record::printed(message)
            }
            _ => None,
        };
        if let Some(record) = record {
            records.insert(record.unwrap_or_else(|why| panic!("{message}: {why}")));
        }
    }
    (records, losses)
}

/// Why the kernel's recording of the boot `journal` holds cannot be taken
/// as whole, if it cannot: no record of its audit read, a serial missing
/// between the first and the highest, or a line of the kernel's that says
/// it lost records -- so that the recording itself is not shown to work;
/// [`held_with`] adds no access of any profile recorded
/// ([`NOTHING_RECORDED`]). A run whose recording is not whole writes no
/// row away (the coordinator, 2027-01-01).
fn recording_unproven(journal: &[atomos_journal_export::Exported]) -> Option<String> {
    let (records, losses) = the_kernel_s_records(journal);
    let serials: BTreeSet<u64> = records.iter().map(|record| record.stamp.serial).collect();
    let missing = atomos_test_world::refusal::missing(&serials);
    let mut why = Vec::new();
    if serials.is_empty() {
        why.push("no audit record of the kernel's was read".to_owned());
    }
    if !missing.is_empty() {
        why.push(format!(
            "the kernel's audit records {missing:?} are in no entry"
        ));
    }
    why.extend(losses);
    (!why.is_empty()).then(|| why.join("; "))
}

/// Why a recording in which no access beyond a profile was recorded at all
/// is not shown to work, where the record holds rows of its machine.
const NOTHING_RECORDED: &str = "no access beyond a profile was recorded at all";

/// The programs of `profiles`, each said of its kind
/// (`reach::said_of_its_kind`), whose units `journal` says systemd started
/// and saw to their end: its start job done (`JOB_TYPE=start`,
/// `JOB_RESULT=done`), the unit named as the profile is.
fn ran_to_their_end(
    journal: &[atomos_journal_export::Exported],
    profiles: &BTreeSet<&str>,
) -> BTreeSet<String> {
    profiles
        .iter()
        .filter(|profile| {
            let unit = format!("{profile}.service");
            journal.iter().any(|entry| {
                entry.text("UNIT") == Some(unit.as_str())
                    && entry.text("JOB_TYPE") == Some("start")
                    && entry.text("JOB_RESULT") == Some("done")
            })
        })
        .map(|profile| reach::said_of_its_kind(profile, "").0)
        .collect()
}

/// The record's rows the kernel's records of `journal` -- the entries of
/// the machine the record names `machine`, as journald exports them -- say
/// ([`record_rows_of`]), each record once however many of the journal's
/// transports carried it.
fn rows_the_journal_says(
    journal: &[atomos_journal_export::Exported],
    profiles: &BTreeSet<&str>,
    machine: &str,
) -> BTreeMap<Row, String> {
    record_rows_of(&the_kernel_s_records(journal).0, profiles, machine)
}

/// The record's rows `records` -- the kernel's audit records of the
/// machine the record names `machine`, as a journal or a console showed
/// them -- say: every access a profile of `profiles` in complain mode
/// allowed beyond itself, said of its program's kind
/// (`reach::said_of_its_kind`); each row with the first record that said
/// it.
fn record_rows_of(
    records: &BTreeSet<Record>,
    profiles: &BTreeSet<&str>,
    machine: &str,
) -> BTreeMap<Row, String> {
    let mut rows = BTreeMap::new();
    for record in records.iter().filter(|record| record.of_apparmor_s_type()) {
        let fields =
            Fields::read(&record.body).unwrap_or_else(|why| panic!("{}: {why}", record.body));
        if fields.first_named("apparmor") != Some("ALLOWED") {
            continue;
        }
        let (profile, access, reached) = row(&fields);
        // A file the test lays (`atomos-test...`) is none an image
        // carries.
        if !profiles.contains(profile.as_str()) || reached.contains("atomos-test") {
            continue;
        }
        let reached = unpersonal(&reached);
        let reached = if access == Access::Read {
            rooted(&reached)
        } else {
            reached
        };
        let row = Row::seen(&profile, access, &reached, Trace::ComplainMode, machine);
        if let Err(unfit) = row.line() {
            panic!(
                "{}; the kernel's record: {}",
                atomos_error::said(&unfit),
                record.body
            );
        }
        rows.entry(row).or_insert_with(|| record.body.clone());
    }
    rows
}

/// The directories of the trust store's roots, where the hashed links of
/// `/etc/ssl/certs` lead: the distribution's and the machine's own, as the
/// trust module lays them.
const ROOTS: [&str; 2] = [
    atomos_modules::trust::bundle::DISTRIBUTED,
    atomos_modules::trust::bundle::LOCAL,
];

/// `path`, a file read, with all of it beneath a directory of [`ROOTS`]
/// said by the token `%R`, which the unit builder compiles to everything
/// beneath the directory (`atomos_program_manifest::TRACED_STEPS`). Which
/// root a service opens is the one its server's chain ends in, or, for the
/// check of its store, the first hashed root `/etc/ssl/certs` lists
/// (`atomos_cryptography`'s `tls::trust::hashed`) -- which a change of the
/// distribution's list moves: never one a profile can name, nor one a
/// trace can hold from run to run.
fn rooted(path: &str) -> String {
    ROOTS
        .iter()
        .find_map(|directory| {
            path.strip_prefix(directory)?
                .strip_prefix('/')
                .filter(|rest| !rest.is_empty())
                .map(|_| format!("{directory}/%R"))
        })
        .unwrap_or_else(|| path.to_owned())
}

/// The row a record's `fields` say: the profile -- a child's learning
/// profile counted as its own (`<profile>//null-...`) --, the access, and
/// what it reached.
fn row(fields: &Fields) -> (String, Access, String) {
    let field = |name: &str| fields.first_named(name).unwrap_or_default();
    let profile = field("profile")
        .split("//")
        .next()
        .unwrap_or_default()
        .to_owned();
    let operation = field("operation");
    let mask = field("requested_mask");
    let name = fields.first_named("name");
    let (access, reached) = match (operation, name) {
        ("capable", _) => (Access::Capability, field("capname").to_owned()),
        ("signal", _) => (
            Access::Signal,
            format!("{} {}", field("signal"), field("peer")),
        ),
        ("ptrace", _) => (Access::Ptrace, format!("{mask} {}", field("peer"))),
        ("mount" | "umount" | "remount" | "pivotroot", _) => (
            Access::Mount,
            format!("{operation} {}", name.unwrap_or_default()),
        ),
        _ if fields.first_named("family").is_some() => (
            Access::Network,
            format!("{} {} {operation}", field("family"), field("sock_type")),
        ),
        // A path the kernel could not name -- one outside the process's
        // view, `info` says why -- is no path a profile can say.
        (_, Some("")) => (Access::Other, format!("{operation} {}", field("info"))),
        ("exec", Some(name)) => (Access::Execute, name.to_owned()),
        ("connect", Some(name)) => (Access::Connect, name.to_owned()),
        // A read alone: a mapping (`m`) is none a row grants.
        (_, Some(name)) if !mask.is_empty() && mask.chars().all(|c| c == 'r') => {
            (Access::Read, name.to_owned())
        }
        (_, Some(name)) => (Access::File, format!("{} {mask}", unnumbered(name))),
        (_, None) => (Access::Other, operation.to_owned()),
    };
    (profile, access, reached)
}

/// `path` with each step that names a person or a login session said by its
/// token, which the unit builder compiles to a pattern
/// (`atomos_program_manifest::apparmor`'s traced steps): a person's user ID as
/// `%U` -- `user-<uid>.slice`, `user@<uid>.service`, their session slice
/// `user-<uid>-session.slice` and a service's instance of theirs in it,
/// `<name>@<uid>.service` (decision 0220), or in its template's slice of the
/// system's, `system-<name>.slice` (a person's credentials store), the step
/// after `/run/systemd/users/` and after `/run/user/` -- and a session's ID as
/// `%L` -- `session-<id>.scope` and the step after `/run/systemd/sessions/`.
/// The test guest's person and session are no machine's: a profile that named
/// them would refuse everyone else (archreview-r144-9 (b)).
fn unpersonal(path: &str) -> String {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    // logind's session IDs: a number, or `c` and a number for one it made
    // itself (sd-login(3)).
    let session = |text: &str| number(text.strip_prefix('c').unwrap_or(text));
    let between = |step: &str, before: &str, after: &str| {
        step.strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after))
            .map(str::to_owned)
    };
    let mut said: Vec<String> = Vec::new();
    for step in path.split('/') {
        let parent = said.join("/");
        let step = if between(step, "user-", ".slice").is_some_and(|uid| number(&uid)) {
            "user-%U.slice".to_owned()
        } else if between(step, "user-", "-session.slice").is_some_and(|uid| number(&uid)) {
            "user-%U-session.slice".to_owned()
        } else if let Some((stem, _)) = step
            .strip_suffix(".service")
            .and_then(|name| name.rsplit_once('@'))
            .filter(|(stem, uid)| {
                number(uid)
                    && (parent.ends_with("-session.slice")
                        || parent
                            .ends_with(&format!("/system-{}.slice", stem.replace('-', "\\x2d"))))
            })
        {
            format!("{stem}@%U.service")
        } else if between(step, "user@", ".service").is_some_and(|uid| number(&uid)) {
            "user@%U.service".to_owned()
        } else if between(step, "session-", ".scope").is_some_and(|id| session(&id)) {
            "session-%L.scope".to_owned()
        } else if number(step) && (parent == "/run/user" || parent == "/run/systemd/users") {
            "%U".to_owned()
        } else if session(step) && parent == "/run/systemd/sessions" {
            "%L".to_owned()
        } else {
            step.to_owned()
        };
        said.push(step);
    }
    said.join("/")
}

/// `path` with each name made anew at every run said by its pattern, so
/// that the trace is one between runs: a replacement's temporary name
/// (`.replacing-<hexadecimal>`, atomos-syscall-process's `replacement`) and
/// an unnamed file's number (`#<inode>`, `O_TMPFILE`).
fn unnumbered(path: &str) -> String {
    path.split('/')
        .map(|step| {
            let made = step.strip_prefix(".replacing-").is_some_and(|rest| {
                !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit())
            });
            let unnamed = step
                .strip_prefix('#')
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
            if made {
                ".replacing-*"
            } else if unnamed {
                "#*"
            } else {
                step
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    //! What a red of the record says, how a root of the trust store is said
    //! in it, and how a profile is laid without the rules its record gives
    //! it, judged without a machine.

    use super::{fault, rooted, unpersonal, untraced, untraced_said};

    /// Verifies: STD-SEC-38, M4.9. Technique: partition over the rows a
    /// run found: none, one, more. Oracle: specification (the coordinator,
    /// 2026-12-30: an enforced unit reaching past its profile is a fault of
    /// the product, each row said).
    #[test]
    fn a_new_row_is_an_enforced_profile_s_fault_each_said() {
        assert_eq!(fault(&[]), None);
        let one = fault(&["atomos-zfs-arc\tread\t/etc/hostid\tapparmor\trouter".to_owned()])
            .expect("a fault");
        assert!(
            one.starts_with("a fault of the product: 1 access(es)"),
            "{one}"
        );
        let rows = [
            "atomos-zfs-arc\tread\t/etc/hostid\tapparmor\trouter".to_owned(),
            "atomos-scrub-%Z\tread\t/proc/spl/kstat/zfs/%Z/state\tapparmor\trouter".to_owned(),
        ];
        let two = fault(&rows).expect("a fault");
        assert!(
            two.starts_with("a fault of the product: 2 access(es)"),
            "{two}"
        );
        assert!(
            two.ends_with(
                "\n  atomos-zfs-arc\tread\t/etc/hostid\tapparmor\trouter\n  \
                 atomos-scrub-%Z\tread\t/proc/spl/kstat/zfs/%Z/state\tapparmor\trouter\n"
            ),
            "{two}"
        );
    }

    /// Verifies: STD-SEC-38, M4.9 (archreview-r144-9 (b)). Technique:
    /// partition over where a service's instance named by a user ID stands:
    /// in a person's session slice, in its own template's slice of the
    /// system's, in another template's, and an instance named otherwise.
    /// Oracle: specification (systemd.unit(5): a template's instances
    /// stand in `system-<escaped name>.slice`; decision 0220).
    #[test]
    fn a_person_s_instance_is_said_by_its_token_in_its_template_s_slice_alone() {
        let store = "atomos-credentials-store";
        let escaped = "system-atomos\\x2dcredentials\\x2dstore.slice";
        let system = "/sys/fs/cgroup/system.slice";
        let session = "/sys/fs/cgroup/user.slice/user-1000.slice/user-1000-session.slice";
        for (path, said) in [
            (
                format!("{session}/a@1000.service"),
                "/sys/fs/cgroup/user.slice/user-%U.slice/user-%U-session.slice/a@%U.service"
                    .to_owned(),
            ),
            (
                format!("{system}/{escaped}/{store}@36398.service/cgroup.procs"),
                format!("{system}/{escaped}/{store}@%U.service/cgroup.procs"),
            ),
            (
                format!("{system}/system-getty.slice/{store}@36398.service"),
                format!("{system}/system-getty.slice/{store}@36398.service"),
            ),
            (
                format!("{system}/{escaped}/{store}@tty1.service"),
                format!("{system}/{escaped}/{store}@tty1.service"),
            ),
        ] {
            assert_eq!(unpersonal(&path), said, "{path}");
        }
    }

    /// Verifies: STD-SEC-38, M4.9 (the coordinator, 2027-01-01, finding
    /// tracereds-1). Technique: partition over the rows a run no longer
    /// saw: none, one. Oracle: specification.
    #[test]
    fn a_row_the_trace_no_longer_sees_is_said_by_name() {
        assert_eq!(untraced_said(&[]), None);
        let row = "atomos-zfs-arc\texecute\t/usr/bin/planted\tapparmor\trouter".to_owned();
        let said = untraced_said(std::slice::from_ref(&row)).expect("a row said");
        assert!(
            said.starts_with("the record holds 1 row(s) of this guest that no service asked"),
            "{said}"
        );
        assert!(said.ends_with(&format!("\n  {row}\n")), "{said}");
    }

    /// Verifies: STD-SEC-38, M4.9 (the coordinator, 2027-01-01, finding
    /// tracereds-1). Technique: partition over where the rules of the
    /// record lie in a profile: among others, last, nowhere. Oracle:
    /// specification (`atomos_program_manifest::Profile::text`: each group
    /// of rules under its reason).
    ///
    /// A profile is laid without the rules its record gives it and with
    /// every other rule and line as it was.
    #[test]
    fn a_profile_is_laid_without_the_rules_its_record_gives_it_alone() {
        let because = atomos_program_manifest::OBSERVED_BECAUSE;
        let head = "# The profile of the thing service.\nabi <abi/4.0>,\n\nprofile \"thing\" {\n";
        let manifest = "  # Its manifest's reads.\n  /etc/thing r,\n";
        let traced = format!("  # {because}\n  /etc/hostid r,\n  /usr/sbin/zpool ix,\n");
        let after = "  # Its capabilities.\n  capability chown,\n";
        assert_eq!(
            untraced(&format!("{head}{manifest}{traced}{after}}}\n")),
            format!("{head}{manifest}{after}}}\n")
        );
        assert_eq!(
            untraced(&format!("{head}{manifest}{traced}}}\n")),
            format!("{head}{manifest}}}\n")
        );
        let none = format!("{head}{manifest}{after}}}\n");
        assert_eq!(untraced(&none), none);
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition over where a path
    /// lies: beneath either directory of roots, at the directory itself,
    /// beside it under a longer name, elsewhere. Oracle: specification
    /// (update-ca-certificates(8): the hashed links of `/etc/ssl/certs` lead
    /// to the roots beneath the two directories).
    #[test]
    fn a_root_of_the_trust_store_is_said_by_its_directory_and_nothing_else_is() {
        for (path, said) in [
            (
                "/usr/share/ca-certificates/mozilla/GlobalSign_Root_R46.crt",
                "/usr/share/ca-certificates/%R",
            ),
            (
                "/usr/local/share/ca-certificates/atomos-instance.crt",
                "/usr/local/share/ca-certificates/%R",
            ),
            ("/usr/share/ca-certificates/", "/usr/share/ca-certificates/"),
            ("/usr/share/ca-certificates", "/usr/share/ca-certificates"),
            (
                "/usr/share/ca-certificates-other/a.crt",
                "/usr/share/ca-certificates-other/a.crt",
            ),
            (
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/ssl/certs/ca-certificates.crt",
            ),
        ] {
            assert_eq!(rooted(path), said, "{path}");
        }
    }
}
