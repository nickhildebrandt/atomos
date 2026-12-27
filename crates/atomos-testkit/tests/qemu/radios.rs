// SPDX-License-Identifier: Apache-2.0

//! nl80211 as a kernel says it, read as the Network Manager reads it and
//! held to `iw`, nl80211's own client (decision 0360, REQ-NETLINK-24): what
//! only a machine whose kernel has cfg80211 can show -- a build machine's
//! cloud kernel has none. A guest of Debian's kernel loads the simulated
//! radios (`mac80211_hwsim`, two of them) with what they need, reads the
//! wiphys, their interfaces and the world's regulatory domain over generic
//! netlink by the one reader of nl80211 the Network Manager reads them by
//! (`atomos_netlink::nl80211`), on a socket of the test kit's own
//! (`atomos_testkit::netlink`, decision 0312), asks `iw` -- the pinned one
//! (decision 0077: `ci/oracles/packages`) -- the same, and says on its
//! console what agreed, or the first thing that did not.
//!
//! The guest's first process is this very test, run again there with the
//! libraries it needs, `iw` beside it with the environment's: the kernel
//! starts it with the test named and the guest's variable set, and the
//! guest restarts once it has said its verdict, which ends its QEMU
//! ([`machine::Reboot::Ends`]).

use std::collections::BTreeSet;
use std::ffi::CString;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_netlink::generic::{Family as _, Generic};
use atomos_netlink::nl80211::{
    self, Combination, ExtendedFeature, Interface, InterfaceType, Nl80211, Wiphy,
};
use atomos_qemu::machine;
use atomos_syscall::mount::{MountFlags, mount};
use atomos_syscall::net::netlink::GENERIC;
use atomos_syscall::system::{ModuleFlags, RebootCommand, finit_module, reboot};
use atomos_testkit::elf::with_their_libraries;
use atomos_testkit::netlink::Netlink;
use atomos_testkit::oracle::ENVIRONMENT;
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::run::command;
use atomos_testkit::timeout::Timeout;

use super::drivers::measured_script;
use super::{Parts, firmware, uki_of, vm_disk};

/// The simulated radios' modules, below the kernel's `kernel/` directory,
/// in the order each needs the ones before (Debian 13's `modules.dep`):
/// the switch every radio has, cfg80211, the cipher mac80211 links,
/// mac80211 and the simulated radios; each by its name in the guest and
/// what it is loaded with.
pub(super) const FOR_RADIOS: [(&str, &str); 5] = [
    ("net/rfkill/rfkill.ko.xz", ""),
    ("net/wireless/cfg80211.ko.xz", ""),
    ("lib/crypto/libarc4.ko.xz", ""),
    ("net/mac80211/mac80211.ko.xz", ""),
    (
        "drivers/net/wireless/virtual/mac80211_hwsim.ko.xz",
        "radios=2",
    ),
];

/// Set in the guest's environment, by the kernel's command line: the test
/// runs there as the guest's part.
const GUEST: &str = "ATOMOS_TESTKIT_RADIOS_GUEST";

/// What the guest's verdict follows on its console.
const SAID: &str = "@@radios ";

/// The test, as the guest's first process is asked to run it.
const NAME: &str = "radios::the_kernel_s_simulated_radios_are_read_as_iw_reads_them";

/// Where the guest keeps the modules, and `iw`.
const MODULES: &str = "modules";
pub(super) const IW: &str = "usr/sbin/iw";

/// Verifies: REQ-NETLINK-24. Technique: scenario. Oracle: reference.
/// Two simulated radios: each wiphy's interface types, those it can
/// always add, its combinations, its host SME and connect commands and
/// the three protections of the extended features; each interface's
/// wiphy, index, name and type; and the world's regulatory domain and its
/// rules -- each as `iw list`, `iw dev` and `iw reg get` say them.
#[test]
fn the_kernel_s_simulated_radios_are_read_as_iw_reads_them() {
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, found_in_the_guest);
    }
    let environment = environment();
    let at = workspace();
    let parts = Parts::fetched();
    let image = guest_image(&parts, &environment, (GUEST, NAME), Vec::new());
    let verdict = verdict_of(&at, &image, SAID);
    assert!(verdict.starts_with("agreed"), "{verdict}");
}

/// What the guest booted from `image`, in the workspace `at`, said after
/// `said` on its console -- with its console where it did not agree.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(super) fn verdict_of(at: &Path, image: &[u8], said: &str) -> String {
    let disk = vm_disk(at, image, Vec::new());
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            reboot: machine::Reboot::Ends,
            disks: vec![booted_from(&disk)],
            ..described(at)
        },
    );
    let console = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    let verdict = console
        .lines()
        .find_map(|line| line.split_once(said).map(|(_, verdict)| verdict.to_owned()))
        .unwrap_or_else(|| panic!("the guest said no verdict:\n{console}"));
    println!("the guest: {verdict}");
    if verdict.starts_with("agreed") {
        verdict
    } else {
        format!("{verdict}\n{console}")
    }
}

/// The oracles' environment, where the pinned `iw` is.
pub(super) fn environment() -> PathBuf {
    std::env::var_os(ENVIRONMENT)
        .filter(|named| !named.is_empty())
        .map_or_else(
            || {
                panic!(
                    "iw is pinned (ci/oracles/packages): lay the environment out with \
                     `cargo xtask oracles lay` and name its directory in {ENVIRONMENT}"
                )
            },
            PathBuf::from,
        )
}

/// A guest's UKI: the test as its first process with the libraries it
/// needs, the radios' modules, the environment's `iw` with the libraries
/// the test's left out, and the files of `more`, each at its path. Its
/// line names the test, `guest.1`, which the kernel hands the first
/// process as its arguments, and sets the variable `guest.0` in its
/// environment.
pub(super) fn guest_image(
    parts: &Parts,
    environment: &Path,
    (variable, test): (&str, &str),
    more: Vec<(String, Vec<u8>)>,
) -> Vec<u8> {
    let me = std::fs::read(std::env::current_exe().expect("the test's own binary"))
        .expect("the test's own binary is readable");
    let iw = std::fs::read(environment.join(IW))
        .unwrap_or_else(|why| panic!("{}: {why}", environment.join(IW).display()));
    let mut files = with_their_libraries(Path::new("/"), vec![("init", me)]);
    // The environment's `iw` with the libraries the test's left out: a path
    // the test's tree already gave is the build machine's.
    let mut added: BTreeSet<String> = files.iter().map(|(path, _)| path.clone()).collect();
    files.extend(
        with_their_libraries(environment, vec![(IW, iw)])
            .into_iter()
            .filter(|(path, _)| added.insert(path.clone())),
    );
    let mut fs = Initramfs::new();
    for (path, bytes) in files {
        fs.add(&path, 0o755, Entry::File(bytes)).unwrap();
    }
    for (path, bytes) in more {
        fs.add(&path, 0o644, Entry::File(bytes)).unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
    for (module, _) in FOR_RADIOS {
        fs.add(
            &format!("{MODULES}/{}", name_of(module)),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    // A name without `=` the kernel does not know is the first process's
    // argument, one with it a variable of its environment.
    let line = measured_script(
        parts,
        &mut fs,
        &format!(
            "console=ttyS0 panic=1 {variable}=1 RUST_TEST_THREADS=1 --exact {test} --nocapture"
        ),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// A module's file's name, out of its path.
pub(super) fn name_of(module: &str) -> &str {
    module.rsplit('/').next().unwrap_or(module)
}

/// The guest's part, as its first process: what `found` found, its
/// verdict, on the console after `said`, then the machine restarted, which
/// ends its QEMU. Never returns.
#[expect(
    clippy::print_stdout,
    reason = "the guest's verdict, on the console the kernel gave its first process, which the test outside reads: no tool's output (CONTRIBUTING.md §6b)"
)]
pub(super) fn guest(said: &str, found: fn() -> Result<String, String>) -> ! {
    let verdict = match found() {
        Ok(agreed) => format!("agreed: {agreed}"),
        Err(why) => format!("disagreed: {why}"),
    };
    // A line of its own: the kernel's may have left one unended.
    println!("\n{said}{verdict}");
    atomos_syscall::system::sync();
    let refused = reboot(RebootCommand::Restart);
    panic!("the guest was not restarted: {refused}");
}

/// The kernel's devices mounted -- `/dev/null` among them, which a
/// program asked is started with as its input -- and the radios' modules
/// loaded, in a guest.
pub(super) fn radios_loaded() -> Result<(), String> {
    mount("devtmpfs", "/dev", "devtmpfs", MountFlags::empty(), "")
        .map_err(|error| format!("/dev not mounted: {}", said(&error)))?;
    for (module, parameters) in FOR_RADIOS {
        let name = name_of(module);
        let file = std::fs::File::open(Path::new("/").join(MODULES).join(name))
            .map_err(|error| format!("{name}: {}", said(&error)))?;
        let parameters = CString::new(parameters).map_err(|error| said(&error))?;
        finit_module(&file, &parameters, ModuleFlags::COMPRESSED_FILE)
            .map_err(|error| format!("{name} not loaded: {}", said(&error)))?;
    }
    Ok(())
}

/// What the guest found: the radios loaded, nl80211 read and `iw` asked;
/// what agreed, or the first thing that did not.
fn found_in_the_guest() -> Result<String, String> {
    radios_loaded()?;

    let mut kernel =
        Netlink::new(GENERIC).map_err(|error| format!("generic netlink: {}", said(&error)))?;
    let number = kernel
        .family(Nl80211::NAME)
        .map_err(|error| format!("nl80211's number: {}", said(&error)))?;
    let parts: Vec<Generic<Nl80211>> = kernel
        .dumped(&nl80211::wiphys().map_err(|error| said(&error))?.to(number))
        .map_err(|error| format!("the wiphys: {}", said(&error)))?;
    let wiphys = nl80211::merged(parts.into_iter().filter_map(|part| match part.message {
        Nl80211::Wiphy(wiphy) => Some(wiphy),
        _ => None,
    }));
    let listed: Vec<Generic<Nl80211>> = kernel
        .dumped(
            &nl80211::interfaces()
                .map_err(|error| said(&error))?
                .to(number),
        )
        .map_err(|error| format!("the interfaces: {}", said(&error)))?;
    let interfaces: Vec<Interface> = listed
        .into_iter()
        .filter_map(|part| match part.message {
            Nl80211::Interface(interface) => Some(interface),
            _ => None,
        })
        .collect();
    let mut regulatory = Vec::new();
    kernel
        .asked(
            nl80211::regulatory_domain()
                .map_err(|error| said(&error))?
                .to(number),
            0,
            |answer: Generic<Nl80211>| regulatory.push(answer.message),
        )
        .map_err(|error| format!("the regulatory domain: {}", said(&error)))?;

    if wiphys.len() != 2 {
        return Err(format!("{} wiphys read, of two radios", wiphys.len()));
    }
    let iw = format!("/{IW}");
    let listed = sections(&output_of(&iw, &["list"])?, "Wiphy ");
    let mut held = Vec::new();
    for wiphy in &wiphys {
        let said = listed
            .iter()
            .find(|(name, _)| *name == wiphy.name)
            .ok_or_else(|| format!("iw lists no {}", wiphy.name))?;
        held.push(held_to(wiphy, &said.1)?);
    }
    if listed.len() != wiphys.len() {
        return Err(format!("iw lists {} wiphys", listed.len()));
    }
    let devices = devices(&output_of(&iw, &["dev"])?);
    let ours: BTreeSet<(u32, u32, String, String)> = interfaces
        .iter()
        .filter_map(|interface| {
            let (index, name) = interface.netdev.clone()?;
            Some((interface.wiphy, index, name, mode(interface.kind?)))
        })
        .collect();
    if ours != devices || ours.is_empty() {
        return Err(format!("interfaces: ours {ours:?}, iw's {devices:?}"));
    }
    let world = world(&regulatory, &output_of(&iw, &["reg", "get"])?)?;
    Ok(format!(
        "{}; {} interfaces; {world}",
        held.join("; "),
        ours.len()
    ))
}

/// The world's regulatory domain, of what was read (`regulatory`), held
/// to what `iw reg get` says of it (`theirs`): its country and its rules'
/// frequencies and bandwidths.
fn world(regulatory: &[Nl80211], theirs: &str) -> Result<String, String> {
    let world = regulatory
        .iter()
        .find_map(|message| match message {
            Nl80211::Regulatory(domain) if domain.wiphy.is_none() => Some(domain),
            _ => None,
        })
        .ok_or("no global regulatory domain read")?;
    let rules: Vec<String> = world
        .rules
        .iter()
        .map(|rule| {
            format!(
                "({} - {} @ {})",
                rule.start / 1000,
                rule.end / 1000,
                rule.bandwidth / 1000
            )
        })
        .collect();
    let (country, their_rules) = global(theirs)?;
    if world.country != country || rules != their_rules {
        return Err(format!(
            "the regulatory domain: ours {} {rules:?}, iw's {country} {their_rules:?}",
            world.country
        ));
    }
    Ok(format!("country {country} with {} rules", rules.len()))
}

/// `program` with `arguments`, which has to succeed; what it wrote.
pub(super) fn output_of(program: &str, arguments: &[&str]) -> Result<String, String> {
    let out = command(program)
        .args(arguments)
        .output()
        .map_err(|error| format!("{program} not started: {}", said(&error)))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {arguments:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `wiphy` held to what `iw list` says of it, `said`.
fn held_to(wiphy: &Wiphy, said: &[String]) -> Result<String, String> {
    let name = &wiphy.name;
    let differs = |what: &str,
                   ours: &dyn std::fmt::Debug,
                   theirs: &dyn std::fmt::Debug|
     -> Result<String, String> {
        Err(format!("{name}'s {what}: ours {ours:?}, iw's {theirs:?}"))
    };
    let index = format!("wiphy index: {}", wiphy.index);
    if !said.iter().any(|line| line.trim() == index) {
        return differs("index", &wiphy.index, &said);
    }
    let modes = |types: &BTreeSet<InterfaceType>| -> BTreeSet<String> {
        types.iter().map(|kind| mode(*kind)).collect()
    };
    let supported = items(said, "Supported interface modes:");
    if modes(&wiphy.interface_types) != supported {
        return differs("interface types", &wiphy.interface_types, &supported);
    }
    let software = items(said, "software interface modes (can always be added):");
    if modes(&wiphy.software_interface_types) != software {
        return differs(
            "software interface types",
            &wiphy.software_interface_types,
            &software,
        );
    }
    let combinations = combinations(said);
    let ours: Vec<String> = wiphy.combinations.iter().map(combination).collect();
    let agree = ours.len() == combinations.len()
        && ours
            .iter()
            .zip(&combinations)
            .all(|(ours, theirs)| theirs == ours || theirs.starts_with(&format!("{ours},")));
    if !agree || ours.is_empty() {
        return differs("combinations", &ours, &combinations);
    }
    let commands = items(said, "Supported commands:");
    let host_sme = commands.contains("authenticate");
    if wiphy.host_sme() != host_sme || wiphy.commands.contains(&46) != commands.contains("connect")
    {
        return differs("commands", &wiphy.commands, &commands);
    }
    let mut protections = Vec::new();
    for (feature, words) in [
        (ExtendedFeature::BeaconProtection, "[ BEACON_PROTECTION ]"),
        (
            ExtendedFeature::BeaconProtectionClient,
            "[ BEACON_PROTECTION_CLIENT ]",
        ),
        (
            ExtendedFeature::OperatingChannelValidation,
            "[ OPERATING_CHANNEL_VALIDATION ]",
        ),
    ] {
        // `\t\t* [ NAME ]: what it is`, as iw's `ext_feat_print` writes it.
        let theirs = said.iter().any(|line| {
            line.trim()
                .strip_prefix("* ")
                .is_some_and(|feature| feature.starts_with(words))
        });
        if wiphy.has(feature) != theirs {
            return differs(words, &wiphy.has(feature), &theirs);
        }
        if theirs {
            protections.push(words);
        }
    }
    if !wiphy.access_point_beside_station() {
        return Err(format!(
            "{name} runs no access point beside a station, which mac80211_hwsim does"
        ));
    }
    Ok(format!(
        "{name}: {} types, {} combinations, host SME {host_sme}, {}",
        supported.len(),
        ours.len(),
        protections.join(" ")
    ))
}

/// The name `iw` gives an interface type (`iftype_name` of its
/// `util.c`).
fn mode(kind: InterfaceType) -> String {
    match kind {
        InterfaceType::Adhoc => "IBSS".to_owned(),
        InterfaceType::Station => "managed".to_owned(),
        InterfaceType::AccessPoint => "AP".to_owned(),
        InterfaceType::AccessPointVlan => "AP/VLAN".to_owned(),
        InterfaceType::Distribution => "WDS".to_owned(),
        InterfaceType::Monitor => "monitor".to_owned(),
        InterfaceType::MeshPoint => "mesh point".to_owned(),
        InterfaceType::DirectClient => "P2P-client".to_owned(),
        InterfaceType::DirectOwner => "P2P-GO".to_owned(),
        InterfaceType::DirectDevice => "P2P-device".to_owned(),
        InterfaceType::OutsideContext => "outside context of a BSS".to_owned(),
        InterfaceType::NeighbourAwareness => "NAN".to_owned(),
        InterfaceType::Other(number) => format!("Unknown mode ({number})"),
    }
}

/// A combination as `iw` writes it (`print_iface_combinations` of its
/// `info.c`), up to what is read of it.
fn combination(combination: &Combination) -> String {
    let limits: Vec<String> = combination
        .limits
        .iter()
        .map(|limit| {
            let types: Vec<String> = limit.types.iter().map(|kind| mode(*kind)).collect();
            format!("#{{ {} }} <= {}", types.join(", "), limit.most)
        })
        .collect();
    format!(
        "{}, total <= {}, #channels <= {}{}",
        limits.join(", "),
        combination.most,
        combination.channels,
        if combination.beacons_match {
            ", STA/AP BI must match"
        } else {
            ""
        }
    )
}

/// The sections of `text` that start with a line beginning `heading`,
/// each named by what follows the heading.
fn sections(text: &str, heading: &str) -> Vec<(String, Vec<String>)> {
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix(heading) {
            sections.push((name.trim().to_owned(), Vec::new()));
        } else if let Some((_, lines)) = sections.last_mut() {
            lines.push(line.to_owned());
        }
    }
    sections
}

/// The items `iw` lists under `title` -- each line ` * item` below it,
/// up to the next line indented as the title is.
fn items(said: &[String], title: &str) -> BTreeSet<String> {
    lines_under(said, title)
        .iter()
        .filter_map(|line| line.trim().strip_prefix("* ").map(str::to_owned))
        .collect()
}

/// The lines below `title` up to the next line indented as it is.
fn lines_under(said: &[String], title: &str) -> Vec<String> {
    let Some(at) = said.iter().position(|line| line.trim() == title) else {
        return Vec::new();
    };
    let depth = said.get(at).map_or(0, |line| indent(line));
    said.iter()
        .skip(at + 1)
        .take_while(|line| indent(line) > depth)
        .cloned()
        .collect()
}

/// How deep `line` is indented: its leading tabs and spaces, a tab as
/// eight.
fn indent(line: &str) -> usize {
    line.chars()
        .take_while(|c| *c == '\t' || *c == ' ')
        .map(|c| if c == '\t' { 8 } else { 1 })
        .sum()
}

/// The combinations `iw list` says, each its lines joined and its spaces
/// made one.
fn combinations(said: &[String]) -> Vec<String> {
    let mut combinations: Vec<String> = Vec::new();
    for line in lines_under(said, "valid interface combinations:") {
        let words = line.split_whitespace().collect::<Vec<_>>().join(" ");
        match words.strip_prefix("* ") {
            Some(first) => combinations.push(first.to_owned()),
            None => {
                if let Some(last) = combinations.last_mut() {
                    last.push(' ');
                    last.push_str(&words);
                }
            }
        }
    }
    combinations
}

/// What `iw dev` says of each interface: its wiphy, index, name and type.
fn devices(text: &str) -> BTreeSet<(u32, u32, String, String)> {
    let mut devices = BTreeSet::new();
    for (wiphy, lines) in sections(text, "phy#") {
        let Ok(wiphy) = wiphy.parse::<u32>() else {
            continue;
        };
        for (name, said) in sections(&lines.join("\n"), "\tInterface ") {
            let field = |key: &str| {
                said.iter()
                    .find_map(|line| line.trim().strip_prefix(key).map(str::to_owned))
            };
            if let (Some(index), Some(kind)) = (field("ifindex "), field("type "))
                && let Ok(index) = index.parse::<u32>()
            {
                devices.insert((wiphy, index, name, kind));
            }
        }
    }
    devices
}

/// The global regulatory domain `iw reg get` says: its country and its
/// rules' frequencies and bandwidths, `(start - end @ bandwidth)`.
pub(super) fn global(text: &str) -> Result<(String, Vec<String>), String> {
    let mut lines = text
        .lines()
        .skip_while(|line| line.trim() != "global")
        .skip(1);
    let country = lines
        .next()
        .and_then(|line| line.strip_prefix("country "))
        .and_then(|rest| rest.split(':').next())
        .ok_or_else(|| format!("iw reg get says no global country:\n{text}"))?
        .to_owned();
    let rules = lines
        .take_while(|line| line.starts_with('\t'))
        .filter_map(|line| {
            line.trim()
                .split_once("),")
                .map(|(range, _)| format!("{range})"))
        })
        .collect();
    Ok((country, rules))
}
