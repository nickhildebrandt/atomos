// SPDX-License-Identifier: Apache-2.0

//! The regulatory domain and the radios' soft blocks as the Network
//! Manager's reconciler writes them (research atomos-network-manager,
//! section 4.5; roadmap M21.3), on a kernel that has radios -- a build
//! machine's cloud kernel has none. A guest of Debian's kernel loads the
//! simulated radios (`mac80211_hwsim`, two of them) beside the released
//! regulatory database, and the reconciler passes over its devices -- read
//! and written by the service's own families -- towards an intended state
//! of Germany's domain and the Wi-Fi radios blocked, waiting on the
//! kernel's announcements between passes until it holds both; that is held
//! to `iw reg get` -- the pinned `iw` (decision 0077) -- and to the
//! switches' own files in sysfs. Then another lets the radios go, as
//! `rfkill unblock wlan` does: a departure, said once and left.
//!
//! The guest's first process is this very test, run again there, as in
//! [`super::radios`].

use std::os::fd::BorrowedFd;
use std::path::Path;
use std::time::Instant;

use atomos_error::said;
use atomos_netlink::route::Observed;
use atomos_network_manager::intended::{Intended, IntendedRadio};
use atomos_network_manager::kernel::{Action, Devices, Kernel};
use atomos_network_manager::netlink::Error;
use atomos_network_manager::netlink::devices::DeviceFamilies;
use atomos_network_manager::reconciler::{Pass, Reconciler};
use atomos_network_manager::wifi::rfkill::{self, Kind, Switches};
use atomos_network_plan::Country;
use atomos_qemu::machine;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::mount::{MountFlags, mount};
use atomos_testkit::qemu::{Machines, declared, workspace};
use atomos_testkit::timeout::Timeout;

use super::radios::{IW, environment, global, guest, guest_image, output_of, verdict_of};
use super::{Debian, GUEST_MEMORY, Parts, kept_in};

/// Set in the guest's environment, by the kernel's command line: the test
/// runs there as the guest's part.
const GUEST: &str = "ATOMOS_TESTKIT_RECONCILED_GUEST";

/// What the guest's verdict follows on its console.
const SAID: &str = "@@reconciled ";

/// The test, as the guest's first process is asked to run it.
const NAME: &str = "reconciled::the_reconciler_s_country_and_blocks_are_what_the_kernel_holds";

/// Debian's package of the regulatory database, and the released
/// database and its signature in it, each by the name the kernel asks the
/// firmware loader for (the kernel's own keys verify the release's).
const DATABASE: (&str, [(&str, &str); 2]) = (
    "wireless-regdb",
    [
        ("regulatory.db", "usr/lib/firmware/regulatory.db-upstream"),
        (
            "regulatory.db.p7s",
            "usr/lib/firmware/regulatory.db.p7s-upstream",
        ),
    ],
);

/// The country the guest's intended state names.
const COUNTRY: &str = "DE";

/// How many radios `mac80211_hwsim` is loaded with
/// ([`super::radios::FOR_RADIOS`]).
const RADIOS: usize = 2;

/// Verifies: REQ-NET-666 (research atomos-network-manager, section 4.5:
/// the regulatory domain from the machine's country, the radios' soft
/// blocks the reconciler's alone). Technique: scenario. Oracle:
/// reference.
/// Two simulated radios, the world's domain: the reconciler asks for
/// Germany's domain and the Wi-Fi radios blocked, nothing else, before
/// any other write; the kernel holds both -- as `iw reg get` and each
/// switch's `soft` file say -- and a pass then writes and finds nothing.
/// The radios let go by another are a departure, said once, and left.
#[test]
fn the_reconciler_s_country_and_blocks_are_what_the_kernel_holds() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, reconciled_in_the_guest);
    }
    let environment = environment();
    let at = workspace();
    let parts = Parts::fetched();
    let image = guest_image(&parts, &environment, (GUEST, NAME), regulatory_database());
    let verdict = verdict_of(&at, &image, SAID);
    assert!(verdict.starts_with("agreed"), "{verdict}");
}

/// The released regulatory database and its signature out of Debian's
/// package, kept beside the other parts, each at the path the kernel's
/// firmware loader reads it from.
fn regulatory_database() -> Vec<(String, Vec<u8>)> {
    let root = kept_in();
    std::fs::create_dir_all(&root).expect("a place for the parts");
    let lock = std::fs::File::create(root.join("lock")).expect("the parts' lock");
    let _alone =
        atomos_syscall_process::locked::Locked::exclusive(lock).expect("the parts, to themselves");
    let (package, files) = DATABASE;
    let wanted: Vec<(String, String)> = files
        .iter()
        .map(|(name, path)| ((*name).to_owned(), (*path).to_owned()))
        .collect();
    let mut taken = Debian::asked(&root).files(&root, package, package, &wanted);
    files
        .iter()
        .map(|(name, path)| {
            let bytes = taken
                .remove(*name)
                .unwrap_or_else(|| panic!("{package} has no {path}"));
            (format!("usr/lib/firmware/{name}"), bytes)
        })
        .collect()
}

/// The guest's kernel as the reconciler sees it: no link -- the intended
/// state names none --, its devices as the service's families read them,
/// each write made as the service makes it.
struct Radios(DeviceFamilies);

impl Kernel for Radios {
    fn observe(&mut self) -> Result<Observed, Error> {
        Ok(Observed::default())
    }

    fn apply(&mut self, action: &Action) -> Result<(), Error> {
        if self.0.written(action)? {
            Ok(())
        } else {
            Err(Error::Undecodable)
        }
    }

    fn devices(&mut self, _: &Observed) -> Result<Devices, Error> {
        self.0.read()
    }

    fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        self.0.watched()
    }

    fn heard(&mut self) -> Result<bool, Error> {
        self.0.heard()
    }
}

/// What the guest found: the radios loaded, the reconciler's passes made
/// until the kernel holds what they wrote, held to `iw` and sysfs, and
/// another's change said; what agreed, or the first thing that did not.
fn reconciled_in_the_guest() -> Result<String, String> {
    super::radios::radios_loaded()?;
    std::fs::create_dir_all("/sys").map_err(|error| format!("/sys: {}", said(&error)))?;
    mount("sysfs", "/sys", "sysfs", MountFlags::empty(), "")
        .map_err(|error| format!("/sys not mounted: {}", said(&error)))?;
    let country = Country::try_from(COUNTRY.to_owned()).map_err(|error| said(&error))?;
    let intended = Intended {
        country: Some(country),
        radios: vec![IntendedRadio {
            kind: Kind::Wlan,
            blocked: true,
            apart: Vec::new(),
        }],
        ..Intended::default()
    };
    let mut kernel = Radios(
        DeviceFamilies::new(Path::new(rfkill::DEVICE))
            .map_err(|error| format!("the device families: {}", said(&error)))?,
    );
    let before = kernel
        .devices(&Observed::default())
        .map_err(|error| format!("the devices: {}", said(&error)))?;
    let world = before
        .regulatory
        .as_ref()
        .map(|regulatory| regulatory.country.clone());
    if world.as_deref() != Some("00") {
        return Err(format!("the kernel holds {world:?} before it is asked"));
    }
    if before.radios.softly(Kind::Wlan, false, &[]) != Some(true) || blocked_in_sysfs()? != 0 {
        return Err(format!("the radios before: {:?}", before.radios));
    }
    let mut reconciler = Reconciler::new();
    let first = passed(&mut reconciler, &mut kernel, &intended)?;
    let asked = [
        Action::Country(country),
        Action::Radios {
            kind: Kind::Wlan,
            blocked: true,
        },
    ];
    if first.applied != asked {
        return Err(format!("the first pass wrote {:?}", first.applied));
    }
    // The regulatory core takes the country in its own time: a finding of
    // the passes until it is held, then nothing to write or find.
    until(&mut kernel, |kernel| {
        let pass = passed(&mut reconciler, kernel, &intended)?;
        if !pass.applied.is_empty() || !pass.begun.is_empty() {
            return Err(format!("a pass while the kernel takes it: {pass:?}"));
        }
        Ok(pass.findings.is_empty())
    })?;
    let (theirs, _) = global(&output_of(&format!("/{IW}"), &["reg", "get"])?)?;
    if theirs != COUNTRY {
        return Err(format!("iw reg get says {theirs}"));
    }
    let blocked = blocked_in_sysfs()?;
    if blocked != RADIOS {
        return Err(format!("sysfs says {blocked} Wi-Fi radios blocked"));
    }
    // Another lets the Wi-Fi radios go, as `rfkill unblock wlan` does.
    Switches::open(Path::new(rfkill::DEVICE))
        .and_then(|mut theirs| theirs.write(&rfkill::switch_all(Kind::Wlan, false)))
        .map_err(|error| format!("another's switches: {}", said(&error)))?;
    let mut said_once = Vec::new();
    until(&mut kernel, |kernel| {
        let pass = passed(&mut reconciler, kernel, &intended)?;
        if !pass.applied.is_empty() {
            return Err(format!("written after another's change: {pass:?}"));
        }
        said_once.extend(
            pass.begun
                .iter()
                .flat_map(|departure| &departure.departed)
                .map(ToString::to_string),
        );
        Ok(!said_once.is_empty())
    })?;
    let after = passed(&mut reconciler, &mut kernel, &intended)?;
    let departure = "the soft block of the Wi-Fi radios is to be on, and is off";
    if said_once != [departure] || !after.begun.is_empty() || !after.applied.is_empty() {
        return Err(format!("said {said_once:?}, then {after:?}"));
    }
    if blocked_in_sysfs()? != 0 {
        return Err("the radios another let go were blocked again".to_owned());
    }
    Ok(format!(
        "the kernel holds {COUNTRY}, as iw says; {blocked} Wi-Fi radios blocked, as sysfs says; \
         let go by another, said once and left"
    ))
}

/// A pass of `reconciler` on `kernel` towards `intended`, converged.
fn passed(
    reconciler: &mut Reconciler,
    kernel: &mut Radios,
    intended: &Intended,
) -> Result<Pass, String> {
    let pass = reconciler
        .pass(kernel, intended)
        .map_err(|error| format!("a pass: {}", said(&error)))?;
    if pass.converged {
        Ok(pass)
    } else {
        Err(format!("a pass that did not converge: {pass:?}"))
    }
}

/// `done` asked until it says so, the kernel's announcements waited on in
/// between -- the regulatory core takes a country in its own time --, a
/// [`Timeout::Answer`] at most.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn until(
    kernel: &mut Radios,
    mut done: impl FnMut(&mut Radios) -> Result<bool, String>,
) -> Result<(), String> {
    let settling = Timeout::Answer.duration();
    let deadline = Instant::now() + settling;
    while !done(kernel)? {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("not so in {settling:?}"))?;
        let watched = kernel.watched();
        let mut polled: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events))
            .collect();
        let left = atomos_syscall::time::Timespec::from(left);
        atomos_syscall::io::retry_on_intr(|| poll(&mut polled, Some(&left)))
            .map_err(|error| format!("the announcements: {}", said(&error)))?;
    }
    Ok(())
}

/// How many Wi-Fi radios sysfs says are blocked by software
/// (`/sys/class/rfkill/*/type` and `soft`).
fn blocked_in_sysfs() -> Result<usize, String> {
    let switches = std::fs::read_dir("/sys/class/rfkill")
        .map_err(|error| format!("/sys/class/rfkill: {}", said(&error)))?;
    let mut blocked = 0;
    for switch in switches {
        let at = switch
            .map_err(|error| format!("/sys/class/rfkill: {}", said(&error)))?
            .path();
        let file = |name: &str| {
            std::fs::read_to_string(at.join(name))
                .map(|text| text.trim_end().to_owned())
                .map_err(|error| format!("{}/{name}: {}", at.display(), said(&error)))
        };
        if file("type")? == "wlan" && file("soft")? == "1" {
            blocked += 1;
        }
    }
    Ok(blocked)
}
