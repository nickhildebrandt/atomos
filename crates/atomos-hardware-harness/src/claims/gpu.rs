// SPDX-License-Identifier: Apache-2.0

//! `gpu`: the session's compositor draws on the GPU (the rulebook's R22.57,
//! the compositor's suites on a real GPU; roadmap M22.33). The test laptop
//! drew every frame in software once -- the compositor's sandbox held no
//! node Mesa could name a driver by, and Mesa fell back to softpipe, about
//! three frames a second -- and this is the claim that it does not again.
//!
//! The kernel counts each DRM client's time on each of its GPU's engines
//! (`drm-usage-stats`, Documentation/gpu/drm-usage-stats.rst):
//! `/proc/<pid>/fdinfo/<fd>` of a DRM node's descriptor says the driver,
//! the client's id -- shared by the descriptors of one open, so that a
//! client is counted once -- and each engine's work: `drm-engine-<name>`
//! in nanoseconds, or `drm-cycles-<name>` in its clock's cycles (Intel's
//! `xe`). Which engine draws is the driver's to name: [`RENDER_ENGINES`]
//! holds those the claim knows. The claim reads the compositor's clients,
//! moves the virtual pointer [`MOTIONS`] times [`GAP`] apart, which redraws
//! the screen, reads them again, and holds where the render engine's work
//! grew on a driver of a GPU. A compositor that draws in software holds no
//! client of a GPU's driver, or its render engine stands still; a driver
//! whose render engine the claim does not know leaves it unmet, never
//! failed. And every DRM node the compositor holds is a card's primary
//! node: it draws on the card logind hands it, the one path for every GPU
//! (decision 0293's amendment of 2026-12-28), never on a render node
//! beside it.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::command::Settings;
use crate::injection::{self, Hardware, Pointing};
use crate::machine::Machine;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The requirements the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["R22.57", "M22.33", "0263", "0293"];

/// The pointer's motions made between the two readings, where the run
/// names no other number of samples.
pub const MOTIONS: u32 = 60;

/// The time between two motions: a refresh at 60 Hz.
pub const GAP: Duration = Duration::from_micros(16_667);

/// The time after the last motion for its frame to be drawn.
pub const SETTLING: Duration = Duration::from_millis(200);

/// The drivers of DRM devices that are no GPU: a render engine's time on
/// one would be a CPU's.
pub const SOFTWARE_DRIVERS: [&str; 4] = ["simpledrm", "vgem", "vkms", "virtio_gpu_no_virgl"];

/// How a driver counts its render engine's work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// `drm-engine-<name>`: nanoseconds busy.
    Time(&'static str),
    /// `drm-cycles-<name>`: its clock's cycles busy.
    Cycles(&'static str),
}

/// The engine each driver draws on, as `drm-usage-stats` and the driver's
/// own documentation name it: i915's `render`, amdgpu's `gfx`, xe's
/// render command streamer `rcs` in cycles, msm's `gpu`, panfrost's
/// `fragment`, v3d's `render`.
pub const RENDER_ENGINES: [(&str, Counter); 6] = [
    ("i915", Counter::Time("render")),
    ("amdgpu", Counter::Time("gfx")),
    ("xe", Counter::Cycles("rcs")),
    ("msm", Counter::Time("gpu")),
    ("panfrost", Counter::Time("fragment")),
    ("v3d", Counter::Time("render")),
];

atomos_error::error! {
    /// Why a descriptor's fdinfo is no DRM client's usage.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It names no driver: no DRM device, or a driver that keeps no
        /// statistics.
        #[error("the fdinfo names no drm-driver")]
        NoDriver,
        /// It names a driver and no client id.
        #[error("the fdinfo names no drm-client-id")]
        NoClient,
        /// A key the format gives a number has none.
        #[error("line {line}: {key} holds no number of the kind the format gives it")]
        Malformed {
            /// The line, counting from one.
            line: usize,
            /// Its key.
            key: String,
        },
    }
}

/// One DRM client's usage, as its fdinfo says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// `drm-driver`.
    pub driver: String,
    /// `drm-client-id`: one per open of the device.
    pub id: u64,
    /// `drm-pdev`: the PCI device, where it says one.
    pub device: Option<String>,
    /// `drm-engine-<name>`, nanoseconds busy, by the engine's name.
    pub engines: BTreeMap<String, u64>,
    /// `drm-cycles-<name>`, cycles busy, by the engine's name.
    pub cycles: BTreeMap<String, u64>,
    /// `drm-shared-<region>`, in bytes, by the memory region's name: the
    /// client's buffers shared with another file -- held by a second
    /// handle, or exported as a DMA-BUF (the kernel's
    /// `drm_gem_object_is_shared_for_memory_stats`).
    pub shared: BTreeMap<String, u64>,
}

/// A size as `drm-usage-stats` writes one: bytes, or a number of KiB or
/// MiB (`drm_print_memory_stats`).
fn size(value: &str) -> Option<u64> {
    let (number, unit) = value.split_once(' ').unwrap_or((value, ""));
    let unit = match unit {
        "" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(unit)
}

/// A DRM descriptor's fdinfo read: its client's usage.
///
/// # Errors
///
/// [`Error`] where it is no DRM client's, or a number does not read.
pub fn read(text: &str) -> Result<Client, Error> {
    let mut driver = None;
    let mut id = None;
    let mut device = None;
    let mut engines = BTreeMap::new();
    let mut cycles = BTreeMap::new();
    let mut shared = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let malformed = || Error::Malformed {
            line: index + 1,
            key: key.to_owned(),
        };
        match key {
            "drm-driver" => driver = Some(value.to_owned()),
            "drm-client-id" => id = Some(value.parse::<u64>().map_err(|_| malformed())?),
            "drm-pdev" => device = Some(value.to_owned()),
            _ => {
                if let Some(engine) = key.strip_prefix("drm-cycles-") {
                    cycles.insert(
                        engine.to_owned(),
                        value.parse::<u64>().map_err(|_| malformed())?,
                    );
                    continue;
                }
                if let Some(region) = key.strip_prefix("drm-shared-") {
                    shared.insert(region.to_owned(), size(value).ok_or_else(malformed)?);
                    continue;
                }
                let Some(engine) = key.strip_prefix("drm-engine-") else {
                    continue;
                };
                if engine.starts_with("capacity-") {
                    continue;
                }
                let busy = value
                    .strip_suffix(" ns")
                    .and_then(|number| number.parse::<u64>().ok())
                    .ok_or_else(malformed)?;
                engines.insert(engine.to_owned(), busy);
            }
        }
    }
    Ok(Client {
        driver: driver.ok_or(Error::NoDriver)?,
        id: id.ok_or(Error::NoClient)?,
        device,
        engines,
        cycles,
        shared,
    })
}

/// The DRM clients of the processes `pids`, each once by its id, and the
/// DRM nodes their descriptors name, sorted.
#[must_use]
pub fn clients(machine: &Machine, pids: &[u32]) -> (BTreeMap<u64, Client>, Vec<String>) {
    let mut clients = BTreeMap::new();
    let mut nodes = Vec::new();
    for pid in pids {
        let descriptors = format!("/proc/{pid}/fd");
        for descriptor in machine.names(&descriptors) {
            let Ok(target) =
                std::fs::read_link(machine.path(&format!("{descriptors}/{descriptor}")))
            else {
                continue;
            };
            let target = target.to_string_lossy().into_owned();
            if !target.starts_with("/dev/dri/") {
                continue;
            }
            if !nodes.contains(&target) {
                nodes.push(target);
            }
            if let Ok(client) = machine
                .text(&format!("/proc/{pid}/fdinfo/{descriptor}"))
                .map_err(|_| Error::NoDriver)
                .and_then(|text| read(&text))
            {
                clients.insert(client.id, client);
            }
        }
    }
    nodes.sort();
    (clients, nodes)
}

/// What `client`'s render engine has done, in its counter's unit; none
/// where the claim does not know its driver's render engine, or the client
/// says nothing of it.
#[must_use]
pub fn render(client: &Client) -> Option<(Unit, u64)> {
    let (_, counter) = RENDER_ENGINES
        .iter()
        .find(|(driver, _)| *driver == client.driver)?;
    match counter {
        Counter::Time(engine) => client
            .engines
            .get(*engine)
            .map(|busy| (Unit::Nanoseconds, *busy)),
        Counter::Cycles(engine) => client.cycles.get(*engine).map(|busy| (Unit::Count, *busy)),
    }
}

/// How much more the render engines did between two readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Grown {
    /// Of the drivers that count time, in nanoseconds.
    pub nanoseconds: u64,
    /// Of the drivers that count cycles.
    pub cycles: u64,
}

/// How much more the render engines of `after`'s clients did than of the
/// same clients in `before`; a client new since counted whole.
#[must_use]
pub fn grown(before: &BTreeMap<u64, Client>, after: &BTreeMap<u64, Client>) -> Grown {
    let mut grown = Grown::default();
    for (id, client) in after {
        let Some((unit, now)) = render(client) else {
            continue;
        };
        let then = before.get(id).and_then(render).map_or(0, |(_, then)| then);
        let more = now.saturating_sub(then);
        if unit == Unit::Nanoseconds {
            grown.nanoseconds += more;
        } else {
            grown.cycles += more;
        }
    }
    grown
}

/// What one process's own DRM clients say of its drawing, read once: the
/// one reader of whether an app drew on a GPU, for `app-memory` and
/// `dmabuf` alike.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Drawing {
    /// Its clients of a GPU's driver, each once by its id: a software
    /// device's ([`SOFTWARE_DRIVERS`]) is none.
    pub clients: BTreeMap<u64, Client>,
    /// The DRM nodes its descriptors name, sorted.
    pub nodes: Vec<String>,
}

impl Drawing {
    /// The drawing of the process `pid` of `machine`.
    #[must_use]
    pub fn of(machine: &Machine, pid: u32) -> Self {
        let (mut clients, nodes) = clients(machine, &[pid]);
        clients.retain(|_, client| !SOFTWARE_DRIVERS.contains(&client.driver.as_str()));
        Self { clients, nodes }
    }

    /// What its GPUs' render engines ran for it, since its clients were
    /// opened.
    #[must_use]
    pub fn work(&self) -> Grown {
        grown(&BTreeMap::new(), &self.clients)
    }

    /// Whether a GPU's render engine ran any work for it: it drew on the
    /// GPU.
    #[must_use]
    pub fn drew(&self) -> bool {
        self.work() != Grown::default()
    }

    /// The bytes of its GPU buffers it shares with another file, over every
    /// region of every client: on Wayland, the buffers it exported as
    /// DMA-BUFs and its compositor took. Shared memory a `wl_shm` pool
    /// holds is no GPU buffer, and never counted here.
    #[must_use]
    pub fn shared(&self) -> u64 {
        self.clients
            .values()
            .flat_map(|client| client.shared.values())
            .fold(0, |sum, bytes| sum.saturating_add(*bytes))
    }

    /// The PCI devices its GPU clients are of, each once, sorted.
    #[must_use]
    pub fn devices(&self) -> Vec<String> {
        let mut devices: Vec<String> = self
            .clients
            .values()
            .filter_map(|client| client.device.clone())
            .collect();
        devices.sort();
        devices.dedup();
        devices
    }

    /// The nodes it holds, as a sentence says them.
    #[must_use]
    pub fn held(&self) -> String {
        if self.nodes.is_empty() {
            "no DRM node".to_owned()
        } else {
            self.nodes.join(", ")
        }
    }
}

/// The drawing of `machine`'s process `pid`, read every `look` until
/// `until` holds of it or `within` has passed since the first reading, the
/// time `pace`'s: the last reading, and whether `until` held of it. No
/// event says that a process drew, so its count is looked at.
pub fn awaited(
    machine: &Machine,
    pace: &mut impl Pace,
    pid: u32,
    (within, look): (Duration, Duration),
    until: impl Fn(&Drawing) -> bool,
) -> (Drawing, bool) {
    let began = pace.now();
    loop {
        let drawing = Drawing::of(machine, pid);
        if until(&drawing) {
            return (drawing, true);
        }
        if u128::try_from(pace.now().saturating_sub(began)).unwrap_or(0) > within.as_nanos() {
            return (drawing, false);
        }
        pace.pause(look);
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    let motions = settings.samples.unwrap_or(MOTIONS);
    measured(
        machine,
        motions,
        &mut Hardware::new(machine, machine.uinput(), Wall),
    )
}

/// A record of the claim.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: "gpu".to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim measured on `machine` through `drive`, with `motions` of the
/// pointer.
pub fn measured(machine: &Machine, motions: u32, drive: &mut impl Pointing) -> Record {
    let pids = session::compositors(machine);
    if pids.is_empty() {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "no process runs {}: no session to ask",
                session::COMPOSITOR
            )],
        );
    }
    let (before, _) = clients(machine, &pids);
    if let Err((verdict, why)) = injection::pointer_moved(drive, motions, GAP) {
        return record(verdict, Vec::new(), vec![why]);
    }
    drive.pause(SETTLING);
    let (after, nodes) = clients(machine, &pids);
    judged(motions, &pids, &nodes, &before, &after)
}

/// Whether `node` is a card's primary node, `/dev/dri/card<N>`, as DRM
/// names them.
fn is_primary_node(node: &str) -> bool {
    node.strip_prefix("/dev/dri/card")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The claim judged from the compositor's clients `before` and `after`
/// `motions` of the pointer, the compositor running as `pids` and holding
/// `nodes`.
fn judged(
    motions: u32,
    pids: &[u32],
    nodes: &[String],
    before: &BTreeMap<u64, Client>,
    after: &BTreeMap<u64, Client>,
) -> Record {
    let grown = grown(before, after);
    let gpus: Vec<&Client> = after
        .values()
        .filter(|client| !SOFTWARE_DRIVERS.contains(&client.driver.as_str()))
        .collect();
    let said: Vec<String> = gpus
        .iter()
        .map(|client| {
            format!(
                "{} client {} on {}",
                client.driver,
                client.id,
                client.device.as_deref().unwrap_or("no PCI device")
            )
        })
        .collect();
    let mut measures = vec![
        Measure::new("motions", i64::from(motions), Unit::Count),
        Measure::new(
            "gpu-clients",
            i64::try_from(gpus.len()).unwrap_or(i64::MAX),
            Unit::Count,
        ),
    ];
    let counted = |unit| {
        gpus.iter()
            .any(|client| render(client).is_some_and(|(of, _)| of == unit))
    };
    if counted(Unit::Nanoseconds) {
        measures.push(Measure::new(
            "render-engine-grown",
            i64::try_from(grown.nanoseconds).unwrap_or(i64::MAX),
            Unit::Nanoseconds,
        ));
    }
    if counted(Unit::Count) {
        measures.push(Measure::new(
            "render-cycles-grown",
            i64::try_from(grown.cycles).unwrap_or(i64::MAX),
            Unit::Count,
        ));
    }
    let mut evidence = vec![format!(
        "the compositor ({}) holds {}",
        pids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        if nodes.is_empty() {
            "no DRM node".to_owned()
        } else {
            nodes.join(", ")
        }
    )];
    if !nodes.iter().all(|node| is_primary_node(node)) {
        evidence.push(
            "it holds a DRM node that is no card's primary node: its frames are not drawn on the \
             card logind hands it alone"
                .to_owned(),
        );
        return record(Verdict::Failed, measures, evidence);
    }
    if gpus.is_empty() {
        evidence.push(
            "no descriptor of the compositor is a GPU driver's client: it draws in software"
                .to_owned(),
        );
        return record(Verdict::Failed, measures, evidence);
    }
    evidence.push(format!("its GPU clients: {}", said.join("; ")));
    if !gpus.iter().any(|client| render(client).is_some()) {
        evidence.push(
            "this driver's render engine is not known to the claim: what the compositor drew on is not read"
                .to_owned(),
        );
        return record(Verdict::Unmet, measures, evidence);
    }
    if grown == Grown::default() {
        evidence.push(format!(
            "the GPU's render engine stood still while the pointer moved {motions} times: the frames are drawn in software"
        ));
        return record(Verdict::Failed, measures, evidence);
    }
    evidence.push(format!(
        "the GPU's render engine ran {} us and {} cycles more while the pointer moved {motions} times",
        grown.nanoseconds / 1_000,
        grown.cycles
    ));
    record(Verdict::Held, measures, evidence)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        Client, Drawing, Error, Grown, awaited, clients, grown, measured, read, render, run,
    };
    use crate::command::Settings;
    use crate::injection::{self, Device, Drive, Pointing};
    use crate::machine::Machine;
    use crate::record::{Unit, Verdict};
    use crate::session::COMPOSITOR;

    /// The fdinfo of an i915 client, as Linux 6.12 writes it.
    fn i915(id: u64, render_ns: u64) -> String {
        format!(
            "pos:\t0\nflags:\t02104002\nmnt_id:\t431\nino:\t627\ndrm-driver:\ti915\n\
             drm-client-id:\t{id}\ndrm-pdev:\t0000:00:02.0\ndrm-total-system0:\t64676 KiB\n\
             drm-engine-render:\t{render_ns} ns\ndrm-engine-copy:\t0 ns\ndrm-engine-video:\t0 ns\n\
             drm-engine-capacity-video:\t2\ndrm-engine-video-enhance:\t0 ns\n"
        )
    }

    #[test]
    fn an_i915_client_s_usage_reads_with_its_engines() {
        let client = read(&i915(4, 149_041_909_172)).expect("a client");
        assert_eq!(client.driver, "i915");
        assert_eq!(client.id, 4);
        assert_eq!(client.device.as_deref(), Some("0000:00:02.0"));
        assert_eq!(client.engines.get("render"), Some(&149_041_909_172));
        assert_eq!(client.engines.len(), 4, "capacity is no engine's time");
    }

    #[test]
    fn what_is_no_client_s_usage_is_refused() {
        assert_eq!(read("pos:\t0\nflags:\t02\n"), Err(Error::NoDriver));
        // A line without a key is no line of the format, and passed over.
        assert_eq!(
            read("a line\ndrm-driver:\ti915\ndrm-client-id:\t3\n").map(|client| client.id),
            Ok(3)
        );
        assert_eq!(read("drm-driver:\ti915\n"), Err(Error::NoClient));
        assert_eq!(
            read("drm-driver:\ti915\ndrm-client-id:\tfour\n"),
            Err(Error::Malformed {
                line: 2,
                key: "drm-client-id".to_owned()
            })
        );
        let unitless = read("drm-driver:\ti915\ndrm-client-id:\t1\ndrm-engine-render:\t5\n");
        assert_eq!(
            unitless.map_err(|error| error.to_string()),
            Err(
                "line 3: drm-engine-render holds no number of the kind the format gives it"
                    .to_owned()
            )
        );
        assert_eq!(
            Error::NoClient.to_string(),
            "the fdinfo names no drm-client-id"
        );
    }

    /// A machine whose compositor 2999 holds the card twice -- one client,
    /// 4: logind's open and the renderer's descriptor of it -- and an input
    /// device.
    fn machine(render_ns: u64) -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for place in ["/proc/2999/fd", "/proc/2999/fdinfo"] {
            std::fs::create_dir_all(machine.path(place)).expect("laid out");
        }
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/2999/exe")).expect("linked");
        for (descriptor, target) in [
            ("10", "/dev/input/event3"),
            ("20", "/dev/dri/card0"),
            ("21", "/dev/dri/card0"),
        ] {
            std::os::unix::fs::symlink(
                target,
                machine.path(&format!("/proc/2999/fd/{descriptor}")),
            )
            .expect("linked");
        }
        write(&machine, render_ns);
        (directory, machine)
    }

    fn write(machine: &Machine, render_ns: u64) {
        for descriptor in ["20", "21"] {
            machine
                .write(
                    &format!("/proc/2999/fdinfo/{descriptor}"),
                    &i915(4, render_ns),
                )
                .expect("written");
        }
        machine
            .write("/proc/2999/fdinfo/10", "pos:\t0\n")
            .expect("written");
    }

    /// A drive whose pointer's steps make the GPU render `per_step_ns`
    /// more, as the kernel would count it.
    struct Rendering<'a> {
        machine: &'a Machine,
        render_ns: u64,
        per_step_ns: u64,
        attach: bool,
        steps: u32,
    }

    impl Pointing for Rendering<'_> {
        fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
            assert_eq!(device, Device::Pointer);
            if self.attach {
                Ok("/dev/input/event21".to_owned())
            } else {
                Err(injection::Error::NoNode("input9".to_owned()))
            }
        }

        fn step(&mut self, _index: u32) -> Result<(), injection::Error> {
            self.steps += 1;
            if self.steps > 3 && self.per_step_ns == 1 {
                return Err(injection::Error::Detached);
            }
            if self.per_step_ns > 0 {
                self.render_ns += self.per_step_ns;
                write(self.machine, self.render_ns);
            }
            Ok(())
        }
    }

    impl Drive for Rendering<'_> {
        fn detach(&mut self) -> Result<(), injection::Error> {
            Ok(())
        }

        fn pause(&mut self, _duration: Duration) {}
    }

    fn rendering(machine: &Machine, per_step_ns: u64) -> Rendering<'_> {
        Rendering {
            machine,
            render_ns: 1_000,
            per_step_ns,
            attach: true,
            steps: 0,
        }
    }

    #[test]
    fn a_compositor_whose_render_engine_runs_as_the_pointer_moves_draws_on_the_gpu() {
        let (_directory, machine) = machine(1_000);
        let held = measured(&machine, 10, &mut rendering(&machine, 250_000));
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        let grown = held
            .measures
            .iter()
            .find(|measure| measure.name == "render-engine-grown")
            .expect("grown");
        assert_eq!(grown.value, 2_500_000, "one client, counted once");
        assert_eq!(
            held.evidence[0],
            "the compositor (2999) holds /dev/dri/card0"
        );
        assert_eq!(
            held.evidence[1],
            "its GPU clients: i915 client 4 on 0000:00:02.0"
        );
        assert!(
            held.evidence[2].starts_with("the GPU's render engine ran 2500 us and 0 cycles more")
        );
    }

    #[test]
    fn a_render_engine_that_stands_still_is_software_drawing() {
        let (_directory, machine) = machine(1_000);
        let failed = measured(&machine, 10, &mut rendering(&machine, 0));
        assert_eq!(failed.verdict, Verdict::Failed);
        assert!(failed.evidence[2].contains("stood still"));
    }

    #[test]
    fn a_compositor_with_no_gpu_client_draws_in_software() {
        let (_directory, machine) = machine(1_000);
        for descriptor in ["20", "21"] {
            machine
                .write(
                    &format!("/proc/2999/fdinfo/{descriptor}"),
                    &i915(4, 0).replace("i915", "simpledrm"),
                )
                .expect("written");
        }
        let failed = measured(&machine, 3, &mut rendering(&machine, 0));
        assert_eq!(failed.verdict, Verdict::Failed);
        assert_eq!(
            failed.evidence[1],
            "no descriptor of the compositor is a GPU driver's client: it draws in software"
        );
        // A compositor that holds no DRM node at all.
        for descriptor in ["20", "21"] {
            std::fs::remove_file(machine.path(&format!("/proc/2999/fd/{descriptor}")))
                .expect("removed");
        }
        let failed = measured(&machine, 3, &mut rendering(&machine, 0));
        assert_eq!(
            failed.evidence[0],
            "the compositor (2999) holds no DRM node"
        );
    }

    #[test]
    fn a_session_nobody_runs_or_a_pointer_not_attached_says_why() {
        let directory = tempfile::tempdir().expect("a directory");
        let empty = Machine::under(directory.path());
        let unmet = run(&empty, &Settings::default());
        assert_eq!(unmet.verdict, Verdict::Unmet);
        assert_eq!(unmet.claim, "gpu");
        let (_kept, machine) = machine(1_000);
        let mut unattached = rendering(&machine, 1);
        unattached.attach = false;
        let invalid = measured(&machine, 5, &mut unattached);
        assert_eq!(invalid.verdict, Verdict::Invalid);
        assert!(invalid.evidence[0].starts_with("the virtual pointer was not attached"));
        let refused = measured(&machine, 5, &mut rendering(&machine, 1));
        assert_eq!(refused.verdict, Verdict::Invalid);
        assert!(refused.evidence[0].starts_with("the pointer's motions were not injected"));
        // A machine without uinput: what the claim needs is not there.
        let unmet = run(
            &machine,
            &Settings {
                samples: Some(2),
                ..Settings::default()
            },
        );
        assert_eq!(unmet.verdict, Verdict::Unmet, "{unmet:?}");
        assert!(unmet.evidence[0].starts_with("the virtual pointer was not attached"));
    }

    #[test]
    fn a_client_of_a_driver_that_is_no_gpu_renders_nothing() {
        let mut software = read(&i915(9, 77)).expect("a client");
        software.driver = "vkms".to_owned();
        let gpu = read(&i915(4, 5)).expect("a client");
        assert_eq!(render(&software), None);
        let before: BTreeMap<u64, Client> = [(4, read(&i915(4, 2)).expect("a client"))].into();
        let after: BTreeMap<u64, Client> = [(9, software), (4, gpu)].into_iter().collect();
        assert_eq!(
            grown(&before, &after),
            Grown {
                nanoseconds: 3,
                cycles: 0
            }
        );
        let (_directory, machine) = machine(3);
        // A descriptor that went while the list was read is no link.
        machine.write("/proc/2999/fd/99", "").expect("written");
        let (found, nodes) = clients(&machine, &[2999, 4000]);
        assert_eq!(found.len(), 1);
        assert_eq!(nodes, ["/dev/dri/card0"]);
    }

    /// Requirement: decision 0293's amendment of 2026-12-28, the frames
    /// drawn on the card logind hands the compositor. Technique:
    /// equivalence partitioning of the DRM nodes a compositor holds -- a
    /// render node beside the card, a control node, a name that is no
    /// card's. Oracle: DRM's names of its nodes; any but a card's primary
    /// node fails the claim, however much the GPU drew.
    #[test]
    fn a_compositor_that_holds_a_node_beside_the_card_does_not_draw_on_it_alone() {
        for beside in [
            "/dev/dri/renderD128",
            "/dev/dri/controlD64",
            "/dev/dri/card",
        ] {
            let (_directory, machine) = machine(1_000);
            std::os::unix::fs::symlink(beside, machine.path("/proc/2999/fd/22")).expect("linked");
            let failed = measured(&machine, 10, &mut rendering(&machine, 250_000));
            assert_eq!(failed.verdict, Verdict::Failed, "{beside}: {failed:?}");
            assert_eq!(
                failed.evidence[1],
                "it holds a DRM node that is no card's primary node: its frames are not drawn on \
                 the card logind hands it alone",
                "{beside}"
            );
        }
    }

    #[test]
    fn each_driver_s_render_engine_is_read_as_it_counts_it() {
        let amdgpu = read("drm-driver:\tamdgpu\ndrm-client-id:\t7\ndrm-engine-gfx:\t900 ns\ndrm-engine-compute:\t5 ns\n")
            .expect("a client");
        assert_eq!(render(&amdgpu), Some((Unit::Nanoseconds, 900)));
        let xe = read("drm-driver:\txe\ndrm-client-id:\t3\ndrm-cycles-rcs:\t4000\ndrm-total-cycles-rcs:\t99999\n")
            .expect("a client");
        assert_eq!(xe.cycles.get("rcs"), Some(&4000));
        assert_eq!(render(&xe), Some((Unit::Count, 4000)));
        let before: BTreeMap<u64, Client> = BTreeMap::new();
        let after: BTreeMap<u64, Client> = [(3, xe)].into();
        assert_eq!(
            grown(&before, &after),
            Grown {
                nanoseconds: 0,
                cycles: 4000
            }
        );
        // A driver the claim knows that says nothing of its render engine.
        let silent = read("drm-driver:\ti915\ndrm-client-id:\t1\n").expect("a client");
        assert_eq!(render(&silent), None);
        assert!(read("drm-driver:\txe\ndrm-client-id:\t3\ndrm-cycles-rcs:\tmany\n").is_err());
    }

    /// The fdinfo of an xe client whose render engine ran `cycles`.
    fn xe(id: u64, cycles: u64) -> String {
        format!(
            "drm-driver:\txe\ndrm-client-id:\t{id}\ndrm-pdev:\t0000:00:02.0\ndrm-cycles-rcs:\t{cycles}\n"
        )
    }

    #[test]
    fn a_driver_that_counts_cycles_holds_by_them_and_one_unknown_is_unmet() {
        let (_directory, machine) = machine(1_000);
        for descriptor in ["20", "21"] {
            machine
                .write(&format!("/proc/2999/fdinfo/{descriptor}"), &xe(4, 10))
                .expect("written");
        }
        // The steps rewrite the fdinfo as i915's, whose render engine ran.
        let held = measured(&machine, 2, &mut rendering(&machine, 5));
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert!(
            held.measures
                .iter()
                .any(|measure| measure.name == "render-engine-grown")
        );
        for descriptor in ["20", "21"] {
            machine
                .write(&format!("/proc/2999/fdinfo/{descriptor}"), &xe(4, 10))
                .expect("written");
        }
        let still = measured(&machine, 2, &mut rendering(&machine, 0));
        assert_eq!(still.verdict, Verdict::Failed, "{still:?}");
        assert!(
            still
                .measures
                .iter()
                .any(|measure| measure.name == "render-cycles-grown")
        );
        for descriptor in ["20", "21"] {
            machine
                .write(
                    &format!("/proc/2999/fdinfo/{descriptor}"),
                    "drm-driver:\tvmwgfx\ndrm-client-id:\t4\ndrm-engine-gr:\t5 ns\n",
                )
                .expect("written");
        }
        let unknown = measured(&machine, 2, &mut rendering(&machine, 0));
        assert_eq!(unknown.verdict, Verdict::Unmet, "{unknown:?}");
        assert_eq!(
            unknown.evidence.last().map(String::as_str),
            Some(
                "this driver's render engine is not known to the claim: what the compositor drew on is not read"
            )
        );
    }

    /// Verifies: the buffers a client shares are read in each size the
    /// kernel writes, by region, and a size of no such form is refused.
    /// Technique: partition (bytes, KiB, MiB, another unit, no number).
    /// Oracle: drm-usage-stats.rst's `drm-shared-<region>` and
    /// `drm_print_memory_stats`.
    #[test]
    fn the_buffers_a_client_shares_are_read_in_each_size_the_kernel_writes() {
        let client = read(
            "drm-driver:\tamdgpu\ndrm-client-id:\t2\ndrm-shared-gtt:\t3 KiB\n\
             drm-shared-vram:\t5 MiB\ndrm-shared-cpu:\t0\ndrm-total-vram:\t9 MiB\n",
        )
        .expect("a client");
        assert_eq!(
            client.shared,
            [
                ("cpu".to_owned(), 0),
                ("gtt".to_owned(), 3 << 10),
                ("vram".to_owned(), 5 << 20),
            ]
            .into()
        );
        for size in ["7 GiB", "many", "3 KiB more", "18446744073709551615 KiB"] {
            assert_eq!(
                read(&format!(
                    "drm-driver:\ti915\ndrm-client-id:\t1\ndrm-shared-system0:\t{size}\n"
                )),
                Err(Error::Malformed {
                    line: 3,
                    key: "drm-shared-system0".to_owned()
                }),
                "{size}"
            );
        }
    }

    /// A clock that moves by each pause, and the fdinfo of the client of
    /// the machine's process 2999 written anew at `drawn_at` pauses: its
    /// render engine run and a mebibyte shared.
    struct Lookout<'a> {
        machine: &'a Machine,
        now: i64,
        pauses: u32,
        drawn_at: u32,
    }

    impl crate::pace::Pace for Lookout<'_> {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("a pause");
            self.pauses += 1;
            if self.pauses == self.drawn_at {
                for descriptor in ["20", "21"] {
                    self.machine
                        .write(
                            &format!("/proc/2999/fdinfo/{descriptor}"),
                            &i915(4, 300).replace(
                                "drm-total-system0:\t64676 KiB\n",
                                "drm-total-system0:\t64676 KiB\ndrm-shared-system0:\t1 MiB\n",
                            ),
                        )
                        .expect("written");
                }
            }
        }
    }

    /// Verifies: a process's drawing is read from its own clients of a
    /// GPU's driver -- the work their render engines ran, the buffers they
    /// share, their devices and nodes -- and waited for until it holds or
    /// its time has passed. Technique: state transition (no work, work
    /// unshared, work shared; a software device beside the GPU). Oracle:
    /// drm-usage-stats.rst.
    #[test]
    fn a_process_s_drawing_is_read_from_its_own_gpu_clients_and_waited_for() {
        let (_directory, machine) = machine(0);
        // A software device beside the GPU is none of its drawing.
        std::os::unix::fs::symlink("/dev/dri/card1", machine.path("/proc/2999/fd/22"))
            .expect("linked");
        machine
            .write(
                "/proc/2999/fdinfo/22",
                "drm-driver:\tsimpledrm\ndrm-client-id:\t9\ndrm-shared-system0:\t4 KiB\n",
            )
            .expect("written");
        let still = Drawing::of(&machine, 2999);
        assert_eq!(still.clients.keys().copied().collect::<Vec<_>>(), [4]);
        assert_eq!(still.nodes, ["/dev/dri/card0", "/dev/dri/card1"]);
        assert_eq!(still.held(), "/dev/dri/card0, /dev/dri/card1");
        assert_eq!(still.devices(), ["0000:00:02.0"]);
        assert!(!still.drew());
        assert_eq!(still.shared(), 0);
        assert_eq!(Drawing::default().held(), "no DRM node");
        assert_eq!(Drawing::default().devices(), Vec::<String>::new());
        // Drawn and shared at the third look.
        let mut pace = Lookout {
            machine: &machine,
            now: 0,
            pauses: 0,
            drawn_at: 2,
        };
        let within = (
            crate::claims::app_memory::DRAWN_WITHIN,
            crate::claims::app_memory::LOOK,
        );
        let (drawing, held) = awaited(&machine, &mut pace, 2999, within, |drawing| {
            drawing.drew() && drawing.shared() > 0
        });
        assert!(held);
        assert_eq!(pace.pauses, 2);
        assert_eq!(
            drawing.work(),
            Grown {
                nanoseconds: 300,
                cycles: 0
            }
        );
        assert_eq!(drawing.shared(), 1 << 20);
        // Never within the time: the last reading, which did not hold.
        let mut pace = Lookout {
            machine: &machine,
            now: 0,
            pauses: 0,
            drawn_at: 0,
        };
        let (_, held) = awaited(&machine, &mut pace, 2999, within, |_| false);
        assert!(!held);
        assert_eq!(pace.pauses, 301);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_client_read_from_any_text_names_its_driver(text in "(drm-[a-z-]{1,16}:\t[ -~]{0,12}\n){0,8}") {
            if let Ok(client) = read(&text) {
                prop_assert!(text.contains("drm-driver:"));
                prop_assert!(text.contains(&client.driver));
            }
        }
    }
}
