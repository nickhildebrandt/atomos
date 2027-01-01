// SPDX-License-Identifier: Apache-2.0

//! `dmabuf`: on a machine with a GPU, an app of the kit draws on the GPU's
//! own driver, into buffers it shares with the compositor as DMA-BUFs --
//! never with Mesa's software rasteriser into shared memory, `wl_shm`
//! (roadmap M22.5, the rulebook's R20.1; decision 0263).
//!
//! **What is read**, each from what decides it, never from prose:
//!
//! - **The offer.** The compositor says at its start whether it serves
//!   `zwp_linux_dmabuf_v1` -- `compositor-dmabuf-served` or
//!   `compositor-dmabuf-not-served` --, an entry of the journal's catalogue
//!   (decision 0256), found among its process's entries of this boot by
//!   its identity, as the `renderer` claim finds its entries
//!   ([`super::renderer::read`]). How it draws is the `renderer` claim's
//!   to judge, from the same entries ([`super::renderer::judged`]), and
//!   whether this claim is asked on that renderer and the machine's GPU is
//!   `app-memory`'s one judge's ([`app_memory::refusal`]): only a
//!   compositor whose renderer the renderer claim holds -- a GPU's driver,
//!   on the card logind hands it -- on a GPU the `gpu` claim's reader knows
//!   is asked. The version served follows the device its renderer draws
//!   on: 5, whose feedback names that device as the main device with one
//!   tranche of every format and modifier on it, where the device is
//!   known; 3 where it is not
//!   (`atomos_wayland::linux_dmabuf::DMABUF_VERSION`). A compositor that
//!   serves the protocol and draws on a GPU's driver has a device, so it
//!   serves version 5 with its main tranche: the entry's identity and the
//!   renderer claim's verdict say it, and the version and the device in the
//!   entry's text are quoted, never judged.
//! - **The drawing.** The kit's Calculator ([`APP`]), a GTK app, open in
//!   the person's session -- its main process the one of its unit's group
//!   that runs its program -- and its own process's DRM clients read
//!   ([`gpu::Drawing`], the kernel's `drm-usage-stats`, as `app-memory`
//!   reads them): held where one client's GPU render engine ran work for
//!   it and that client shares GPU buffers with another file
//!   (`drm-shared-<region>`: a buffer exported as a DMA-BUF, or held by a
//!   second handle), on the compositor's own device (`drm-pdev`). The
//!   kernel does not say through which protocol a buffer went: an app on
//!   Wayland hands the buffers it draws its frames into to its compositor,
//!   which takes a GPU's buffer through `zwp_linux_dmabuf_v1` alone, and a
//!   frame drawn into a `wl_shm` pool lies in shared memory, which is no
//!   GPU buffer and is counted nowhere there -- so a shared GPU buffer of
//!   the client that drew is the brief's "buffers it attaches being
//!   dmabuf" as the kernel can tell it. The app is read once that holds,
//!   or once [`app_memory::DRAWN_WITHIN`] has passed. Whether GTK draws
//!   with Vulkan -- its renderer on Wayland since 4.16, R20.1 -- or with
//!   OpenGL is GTK's choice and no concern of the claim's.
//! - **Its environment**, read from its process (`/proc/<pid>/environ`):
//!   which of [`SOFTWARE`]'s variables it sets to their values.
//!
//! **The claim opens nothing.** An app's unit runs it as a `GApplication`
//! service (`--gapplication-service`, decision 0239's consequence):
//! started by its unit alone it shows no window, and draws nothing, until
//! a launcher's `Activate` reaches it on the person's session bus, which
//! the harness, root, does not reach ([`crate::manager`]). The harness
//! could open it as `files-resize` and the at-once claims open theirs --
//! Super, its name and Return through a virtual keyboard -- but that is a
//! claim that acts in the session, held to a quiet seat by lists the
//! controller keeps too, and its breaker would set variables in the
//! person's manager's environment, for every unit it starts meanwhile.
//! This claim chooses to read the app as the person -- QA, on the test
//! laptop -- opened it, and to start and stop nothing.
//!
//! **The breaker** is the same app opened with [`SOFTWARE`] in its
//! environment -- `LIBGL_ALWAYS_SOFTWARE=1`, which puts Mesa's OpenGL on
//! its software rasteriser, with `GSK_RENDERER=ngl` and
//! `GDK_DISABLE=vulkan`, since the first alone leaves GTK's Vulkan on the
//! GPU -- set in the person's manager's environment before its process
//! starts: it is no app as it ships; where its own process read as having
//! run no work on a GPU's render engine the claim is unmet, the reason
//! said; where it ran some, the variables did not take it off the GPU, and
//! the claim is invalid.
//!
//! **Verdicts** ([`offer_of`], [`judged_offer`], [`judged_app`]): held
//! where the compositor serves the protocol on a renderer the renderer
//! claim holds, and the app as it ships drew on the GPU into GPU buffers it
//! shares, on the compositor's own device. Failed where the compositor
//! serves no DMA-BUF on a machine with a GPU, or where the app as it ships
//! ran no work on a GPU's render engine, shared none of the buffers it drew
//! on the GPU, or drew on another device than the compositor's. Unmet where
//! the machine runs no atomos session, runs the sessions of more than one
//! person, has no GPU or one whose render engine the reader does not know,
//! where the app is not open, and where its environment forces software and
//! it ran no work on the GPU. Invalid where the renderer claim does not hold
//! the compositor's renderer -- it draws in software on a machine with a
//! GPU, on another node than its card, or says nothing of it --, the
//! journal holds no entry of the offer, the app was not read, or its
//! environment forces software and it drew on the GPU all the same.

use atomos_journal::message::Message;
use atomos_journal::message::compositor::{COMPOSITOR_DMABUF_NOT_SERVED, COMPOSITOR_DMABUF_SERVED};
use atomos_programs::{CALCULATOR, Program};

use super::app_memory::{self, Gpu};
use super::gpu::{self, Drawing, Grown};
use super::renderer;
use crate::command::Settings;
use crate::journal_reader::{BATCH, BATCHES};
use crate::machine::Machine;
use crate::memory;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;
use crate::starts::{self, App};

/// The claim's word.
pub const CLAIM: &str = "dmabuf";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["M22.5", "R20.1", "0256", "0263"];

/// The app the claim reads: the Calculator, the kit's smallest window,
/// whose first frame the laptop draws in 0.3 s (measurement 0103).
pub const APP: &Program = &CALCULATOR;

/// The variables the breaker opens the app with, each with its value:
/// GTK's OpenGL renderer named and its Vulkan turned off, and Mesa's
/// OpenGL put on its software rasteriser.
pub const SOFTWARE: [(&str, &str); 3] = [
    ("GSK_RENDERER", "ngl"),
    ("GDK_DISABLE", "vulkan"),
    ("LIBGL_ALWAYS_SOFTWARE", "1"),
];

/// What the compositor said of `zwp_linux_dmabuf_v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    /// It serves it: its entry's text.
    Served(String),
    /// It serves none: its entry's text, which says why.
    NotServed(String),
    /// The journal holds no entry of it: what of the journal was not read.
    Unsaid(Vec<String>),
}

/// What the compositor's processes said last of DMA-BUF buffers, among
/// `read`'s entries, by their identities.
#[must_use]
pub fn offered(read: &renderer::Read) -> Offer {
    read.lines
        .iter()
        .rev()
        .find_map(|said| {
            if said.is(&COMPOSITOR_DMABUF_SERVED) {
                Some(Offer::Served(said.text.clone()))
            } else if said.is(&COMPOSITOR_DMABUF_NOT_SERVED) {
                Some(Offer::NotServed(said.text.clone()))
            } else {
                None
            }
        })
        .unwrap_or_else(|| Offer::Unsaid(read.unread.clone()))
}

/// The bound the claim says a machine without a GPU leaves unasked.
const BOUND: &str = "DMA-BUF buffers of an app's drawing are a GPU's";

/// The offer of the compositors `own`, their entries `read`, on a machine
/// whose GPU is `gpu`: read where the renderer claim holds their renderer
/// ([`renderer::judged`], the one judge of how a compositor draws) on a GPU
/// the claim judges ([`app_memory::refusal`], the one judge of which, as
/// `app-memory` asks it).
///
/// # Errors
///
/// The claim's record, where the renderer or the GPU leaves it unasked.
pub fn offer_of(own: &[u32], read: &renderer::Read, gpu: &Gpu) -> Result<Offer, Record> {
    match app_memory::refusal(&renderer::judged(own, read), gpu, BOUND) {
        Some((verdict, why)) => Err(record(verdict, Vec::new(), vec![why])),
        None => Ok(offered(read)),
    }
}

/// What the claim found of the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// Its main process, read once it drew and shared, or once the wait
    /// for both passed.
    Read {
        /// Its main process.
        pid: u32,
        /// What its own process's DRM clients said.
        drawing: Drawing,
        /// The variables of [`SOFTWARE`] its environment sets to their
        /// values, as `NAME=value`, in [`SOFTWARE`]'s order.
        forced: Vec<String>,
    },
    /// It is not open.
    Closed,
    /// It could not be read, as said.
    Unread(String),
}

/// How the app the claim read drew.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Drawn {
    /// On the GPU, into GPU buffers it shares, on the compositor's device.
    OnTheGpu,
    /// No client of its own process ran work on a GPU's render engine.
    InSoftware,
    /// On the GPU, sharing none of its GPU buffers.
    Unshared,
    /// On the GPU, on these devices, none of them the compositor's.
    Elsewhere(Vec<String>),
}

/// How `drawing` drew, the compositor's GPU clients being on `devices`,
/// judged client by client: the clients whose render engine ran work, of
/// them those that share GPU buffers, and their devices, compared where
/// each names one.
fn drawn(drawing: &Drawing, devices: &[String]) -> Drawn {
    let sharing: Vec<&gpu::Client> = drawing
        .clients
        .values()
        .filter(|client| gpu::render(client).is_some_and(|(_, work)| work > 0))
        .collect();
    if sharing.is_empty() {
        return Drawn::InSoftware;
    }
    let sharing: Vec<&gpu::Client> = sharing
        .into_iter()
        .filter(|client| client.shared.values().any(|bytes| *bytes > 0))
        .collect();
    if sharing.is_empty() {
        return Drawn::Unshared;
    }
    let mut own: Vec<String> = sharing
        .iter()
        .filter_map(|client| client.device.clone())
        .collect();
    own.sort();
    own.dedup();
    let elsewhere = !devices.is_empty()
        && sharing.iter().all(|client| {
            client
                .device
                .as_ref()
                .is_some_and(|device| !devices.contains(device))
        });
    if elsewhere {
        Drawn::Elsewhere(own)
    } else {
        Drawn::OnTheGpu
    }
}

/// `drawing` as a sentence says it.
fn told(drawing: &Drawing) -> String {
    let Grown {
        nanoseconds,
        cycles,
    } = drawing.work();
    let devices = drawing.devices();
    format!(
        "its own process's GPU render engine ran {} us and {cycles} cycles, and it shares {} \
         bytes of GPU buffers, on {}, holding {}",
        nanoseconds / 1_000,
        drawing.shared(),
        if devices.is_empty() {
            "no named device".to_owned()
        } else {
            devices.join(", ")
        },
        drawing.held()
    )
}

/// The measures of the shipped start's `drawing`: the GPU buffers it
/// shares, and its render engine's work in the unit its driver counts.
fn measures(drawing: &Drawing) -> Vec<Measure> {
    let work = drawing.work();
    let counted = |unit| {
        drawing
            .clients
            .values()
            .any(|client| gpu::render(client).is_some_and(|(of, _)| of == unit))
    };
    let mut measures = vec![Measure::new(
        "shared-buffers",
        i64::try_from(drawing.shared()).unwrap_or(i64::MAX),
        Unit::Bytes,
    )];
    if counted(Unit::Nanoseconds) {
        measures.push(Measure::new(
            "render-engine-ran",
            i64::try_from(work.nanoseconds).unwrap_or(i64::MAX),
            Unit::Nanoseconds,
        ));
    }
    if counted(Unit::Count) {
        measures.push(Measure::new(
            "render-cycles-ran",
            i64::try_from(work.cycles).unwrap_or(i64::MAX),
            Unit::Count,
        ));
    }
    measures
}

/// The `offer` of a compositor whose renderer the renderer claim holds
/// ([`offer_of`]) judged, its GPU clients on `devices`: the evidence the
/// app's reading follows, where it serves the protocol; else the claim's
/// record, and the app is not read.
///
/// # Errors
///
/// The claim's record, where the offer decides it.
pub fn judged_offer(offer: &Offer, devices: &[String]) -> Result<Vec<String>, Record> {
    let said =
        |message: &Message, text: &str| format!("the compositor said [{}] {text}", message.name);
    match offer {
        Offer::Served(text) => Ok(vec![
            said(&COMPOSITOR_DMABUF_SERVED, text),
            format!(
                "the compositor draws on a GPU ({}), as the renderer claim holds: it serves \
                 version 5, the GPU its feedback's main device and tranche",
                if devices.is_empty() {
                    "no named device".to_owned()
                } else {
                    devices.join(", ")
                }
            ),
        ]),
        Offer::NotServed(text) => Err(record(
            Verdict::Failed,
            Vec::new(),
            vec![
                said(&COMPOSITOR_DMABUF_NOT_SERVED, text),
                "the compositor serves no zwp_linux_dmabuf_v1 on a machine with a GPU: no \
                 app's buffers reach it as DMA-BUFs"
                    .to_owned(),
            ],
        )),
        Offer::Unsaid(unread) => {
            let mut evidence = unread.clone();
            evidence.push(
                "the journal holds no entry of the compositor's of DMA-BUF buffers: whether it \
                 serves them is not read"
                    .to_owned(),
            );
            Err(record(Verdict::Invalid, Vec::new(), evidence))
        }
    }
}

/// The claim judged from what was found of the app, `opened`, after
/// `evidence`, the offer's ([`judged_offer`]), its compositor's GPU clients
/// on `devices`.
#[must_use]
pub fn judged_app(mut evidence: Vec<String>, devices: &[String], opened: &Opened) -> Record {
    let app = APP.name;
    let (pid, drawing, forced) = match opened {
        Opened::Read {
            pid,
            drawing,
            forced,
        } => (pid, drawing, forced),
        Opened::Closed => {
            evidence.push(format!(
                "{app} is not open: the claim reads it as a person opened it -- its dock item, \
                 or its name in the overview's search -- and opens nothing itself"
            ));
            return record(Verdict::Unmet, Vec::new(), evidence);
        }
        Opened::Unread(why) => {
            evidence.push(format!("{app} was not read: {why}"));
            return record(Verdict::Invalid, Vec::new(), evidence);
        }
    };
    let measures = measures(drawing);
    evidence.push(format!("{app} (process {pid}): {}", told(drawing)));
    let (verdict, why) = verdict(&drawn(drawing, devices), forced);
    evidence.push(why);
    record(verdict, measures, evidence)
}

/// The verdict on the app, which drew as `drew`, its environment setting
/// `forced` of [`SOFTWARE`], and why.
fn verdict(drew: &Drawn, forced: &[String]) -> (Verdict, String) {
    let app = APP.name;
    if !forced.is_empty() && *drew == Drawn::InSoftware {
        (
            Verdict::Unmet,
            format!(
                "its environment sets {}, and its own process ran no work on a GPU's render \
                 engine within {} s, as they force: it is not the app as it ships, and the claim \
                 is answered where they are not set",
                forced.join(" "),
                app_memory::DRAWN_WITHIN.as_secs()
            ),
        )
    } else if !forced.is_empty() {
        (
            Verdict::Invalid,
            format!(
                "its environment sets {}, and its own process ran work on a GPU's render engine \
                 all the same: they did not take it off the GPU, and the reading is not proven \
                 against them",
                forced.join(" ")
            ),
        )
    } else {
        match drew {
            Drawn::OnTheGpu => (
                Verdict::Held,
                format!(
                    "{app} draws on the GPU into GPU buffers it shares as DMA-BUFs, on the \
                     compositor's GPU"
                ),
            ),
            Drawn::InSoftware => (
                Verdict::Failed,
                format!(
                    "its own process holds no GPU client that ran work on a GPU's render engine \
                     within {} s: it did not draw on the GPU (R20.1)",
                    app_memory::DRAWN_WITHIN.as_secs()
                ),
            ),
            Drawn::Unshared => (
                Verdict::Failed,
                "it drew on the GPU and shares none of its GPU buffers: none reaches the \
                 compositor as a DMA-BUF"
                    .to_owned(),
            ),
            Drawn::Elsewhere(own) => (
                Verdict::Failed,
                format!(
                    "it drew on {}, not on the compositor's GPU, the device its feedback names",
                    own.join(", ")
                ),
            ),
        }
    }
}

/// The claim's record.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    asked(machine, &starts::kit(), &mut Wall)
}

/// The claim asked of `machine`, whose image carries the apps `kit`, its
/// waits `pace`'s.
fn asked(machine: &Machine, kit: &[App], pace: &mut impl Pace) -> Record {
    let unmet = |why: String| record(Verdict::Unmet, Vec::new(), vec![why]);
    let compositors = session::running(machine, session::COMPOSITOR);
    if compositors.is_empty() {
        return unmet(format!(
            "no process runs {}: no session to read {} in",
            session::COMPOSITOR,
            APP.name
        ));
    }
    let uid = match starts::person_of(machine, &compositors) {
        Ok(uid) => uid,
        Err(unpeopled) => return unmet(atomos_error::said(&unpeopled)),
    };
    let Some(app) = kit.iter().find(|app| app.program == APP.path) else {
        return unmet(format!(
            "atomos's table of programs holds no app at {}: the app the claim reads is not there",
            APP.path
        ));
    };
    // The person's own compositor: a greeter's beside it is none of hers.
    let own: Vec<u32> = compositors
        .into_iter()
        .filter(|pid| starts::person_of(machine, &[*pid]).is_ok_and(|person| person == uid))
        .collect();
    match renderer::read(machine, &own, (BATCH, BATCHES)) {
        Ok(read) => from_journal(machine, pace, (uid, app), (&own, &read)),
        Err(why) => record(Verdict::Invalid, Vec::new(), vec![atomos_error::said(&why)]),
    }
}

/// The claim answered on `machine` from what its compositors `own` said,
/// `read`, and where that leaves it to the app, `app` as the person `uid`
/// opened it, waited for by `pace`: the offer read on a renderer the
/// renderer claim holds ([`offer_of`]), the compositors' GPU clients'
/// devices read from their own processes.
fn from_journal(
    machine: &Machine,
    pace: &mut impl Pace,
    (uid, app): (u32, &App),
    (own, read): (&[u32], &renderer::Read),
) -> Record {
    let offer = match offer_of(own, read, &app_memory::gpu_of(machine)) {
        Ok(offer) => offer,
        Err(record) => return record,
    };
    let mut devices: Vec<String> = own
        .iter()
        .flat_map(|pid| Drawing::of(machine, *pid).devices())
        .collect();
    devices.sort();
    devices.dedup();
    answered(machine, pace, (uid, app), (&offer, &devices))
}

/// The claim answered from the compositor's `offer`, its GPU clients on
/// `devices`, and, where the offer leaves it to the app, `app` as the
/// person `uid` opened it on `machine`, waited for by `pace`.
fn answered(
    machine: &Machine,
    pace: &mut impl Pace,
    (uid, app): (u32, &App),
    (offer, devices): (&Offer, &[String]),
) -> Record {
    match judged_offer(offer, devices) {
        Ok(evidence) => judged_app(evidence, devices, &opened(machine, pace, uid, app)),
        Err(record) => record,
    }
}

/// `app` as the person `uid` opened it on `machine`: its main process --
/// the process of its unit's group that runs its program -- read once it
/// drew on a GPU and shares GPU buffers, or once
/// [`app_memory::DRAWN_WITHIN`] passed on `pace`'s clock; and the
/// variables of [`SOFTWARE`] its environment sets.
#[must_use]
pub fn opened(machine: &Machine, pace: &mut impl Pace, uid: u32, app: &App) -> Opened {
    let group = format!("{}/{}", starts::apps_slice(uid), app.unit);
    let Some(pid) = memory::processes(machine, &group).into_iter().find(|pid| {
        std::fs::read_link(machine.path(&format!("/proc/{pid}/exe")))
            .is_ok_and(|exe| exe.as_os_str() == app.program.as_str())
    }) else {
        return Opened::Closed;
    };
    let Some(environment) = session::environment(machine, pid) else {
        return Opened::Unread(format!(
            "its main process, {pid}, keeps no environment to read"
        ));
    };
    let forced = SOFTWARE
        .iter()
        .filter(|(name, value)| session::variable(&environment, name) == Some(*value))
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    let (drawing, _) = gpu::awaited(
        machine,
        pace,
        pid,
        (app_memory::DRAWN_WITHIN, app_memory::LOOK),
        |drawing| drawn(drawing, &[]) == Drawn::OnTheGpu,
    );
    Opened::Read {
        pid,
        drawing,
        forced,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_journal::message::Message;
    use atomos_journal::message::compositor::{
        COMPOSITOR_DMABUF_NOT_SERVED, COMPOSITOR_DMABUF_SERVED, COMPOSITOR_DRAWS_IN_SOFTWARE,
        COMPOSITOR_DRAWS_ON_THE_GPU,
    };
    use proptest::prelude::*;

    use super::{
        APP, Offer, Opened, SOFTWARE, answered, asked, from_journal, judged_app, judged_offer,
        offer_of, offered, opened, run,
    };
    use crate::claims::app_memory::Gpu;
    use crate::claims::gpu::{self, Drawing};
    use crate::claims::renderer::{Read, Said};
    use crate::command::Settings;
    use crate::journal_reader::{BOOT_ID, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;
    use crate::memory::CGROUP;
    use crate::pace::Pace;
    use crate::record::{Measure, Unit, Verdict};
    use crate::session::COMPOSITOR;
    use crate::starts::{App, apps_slice, kit};

    /// The laptop's GPU, as `drm-pdev` names it.
    const LAPTOP: &str = "0000:00:02.0";

    /// The compositor's entry of the laptop's start: served at version 5,
    /// clients told its render node.
    const SERVED: &str = "DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 5): 112 formats \
                          and modifiers, clients told the DRM device 226:128";

    /// The breaker's variables, as an environment says them.
    const FORCED: [&str; 3] = [
        "GSK_RENDERER=ngl",
        "GDK_DISABLE=vulkan",
        "LIBGL_ALWAYS_SOFTWARE=1",
    ];

    /// The claim judged from the compositor's `offer`, its GPU clients on
    /// `devices`, and what was found of the app, `opened`, as the claim
    /// judges them in turn.
    fn judged(offer: &Offer, devices: &[String], opened: &Opened) -> crate::record::Record {
        match judged_offer(offer, devices) {
            Ok(evidence) => judged_app(evidence, devices, opened),
            Err(record) => record,
        }
    }

    /// The fdinfo of an i915 client of the device `pdev` whose render
    /// engine ran `render_ns` and which shares `shared_kib` KiB, as Linux
    /// 6.12 writes it: a size of nothing has no unit.
    fn i915(id: u64, pdev: &str, render_ns: u64, shared_kib: u64) -> String {
        let shared = if shared_kib == 0 {
            "0".to_owned()
        } else {
            format!("{shared_kib} KiB")
        };
        format!(
            "pos:\t0\nflags:\t02100002\ndrm-driver:\ti915\ndrm-client-id:\t{id}\n\
             drm-pdev:\t{pdev}\ndrm-total-system0:\t29312 KiB\ndrm-shared-system0:\t{shared}\n\
             drm-active-system0:\t0\ndrm-resident-system0:\t29312 KiB\n\
             drm-purgeable-system0:\t0\ndrm-engine-render:\t{render_ns} ns\n\
             drm-engine-copy:\t0 ns\n"
        )
    }

    /// An app's drawing: one i915 client, as [`i915`] says it, on the
    /// render node.
    fn drawing(pdev: &str, render_ns: u64, shared_kib: u64) -> Drawing {
        Drawing {
            clients: [(
                7,
                gpu::read(&i915(7, pdev, render_ns, shared_kib)).expect("a client"),
            )]
            .into(),
            nodes: vec!["/dev/dri/renderD128".to_owned()],
        }
    }

    /// The Calculator read as process `pid`, drawn as `drawing`, its
    /// environment setting `forced`.
    fn read_as(pid: u32, drawing: Drawing, forced: &[&str]) -> Opened {
        Opened::Read {
            pid,
            drawing,
            forced: forced
                .iter()
                .map(|variable| (*variable).to_owned())
                .collect(),
        }
    }

    /// On the GPU: 4.2 ms of the render engine, 8 MiB of buffers shared.
    fn on_the_gpu() -> Opened {
        read_as(4101, drawing(LAPTOP, 4_200_000, 8192), &[])
    }

    fn served() -> Offer {
        Offer::Served(SERVED.to_owned())
    }

    fn devices() -> Vec<String> {
        vec![LAPTOP.to_owned()]
    }

    /// Verifies: M22.5, R20.1.
    ///
    /// M22.5 on hardware: the app as it ships draws on
    /// the GPU into GPU buffers it shares, on the compositor's GPU.
    /// Technique: specification-based, the laptop's readings as the kernel
    /// writes them. Oracle: drm-usage-stats.rst's `drm-engine-` and
    /// `drm-shared-` keys.
    #[test]
    fn an_app_on_the_gpu_sharing_its_buffers_holds() {
        let record = judged(&served(), &devices(), &on_the_gpu());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "dmabuf");
        assert_eq!(record.requirements, ["M22.5", "R20.1", "0256", "0263"]);
        assert_eq!(
            record.measures,
            [
                Measure::new("shared-buffers", 8 << 20, Unit::Bytes),
                Measure::new("render-engine-ran", 4_200_000, Unit::Nanoseconds),
            ]
        );
        assert_eq!(
            record.evidence,
            [
                format!("the compositor said [compositor-dmabuf-served] {SERVED}"),
                "the compositor draws on a GPU (0000:00:02.0), as the renderer claim holds: it \
                 serves version 5, the GPU its feedback's main device and tranche"
                    .to_owned(),
                "atomos-calculator (process 4101): its own process's GPU render engine ran 4200 \
                 us and 0 cycles, and it shares 8388608 bytes of GPU buffers, on 0000:00:02.0, \
                 holding /dev/dri/renderD128"
                    .to_owned(),
                "atomos-calculator draws on the GPU into GPU buffers it shares as DMA-BUFs, on \
                 the compositor's GPU"
                    .to_owned(),
            ]
        );
        // A driver that counts cycles is measured in them.
        let xe = Drawing {
            clients: [(
                3,
                gpu::read(
                    "drm-driver:\txe\ndrm-client-id:\t3\ndrm-pdev:\t0000:00:02.0\n\
                     drm-cycles-rcs:\t4000\ndrm-shared-vram0:\t2 MiB\n",
                )
                .expect("a client"),
            )]
            .into(),
            nodes: vec!["/dev/dri/renderD128".to_owned()],
        };
        let record = judged(&served(), &devices(), &read_as(9, xe, &[]));
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            record.measures,
            [
                Measure::new("shared-buffers", 2 << 20, Unit::Bytes),
                Measure::new("render-cycles-ran", 4000, Unit::Count),
            ]
        );
        // A GPU whose device the kernel does not name is not compared.
        let unnamed = drawing(LAPTOP, 5, 4)
            .clients
            .into_values()
            .map(|mut client| {
                client.device = None;
                (client.id, client)
            });
        let unnamed = Drawing {
            clients: unnamed.collect(),
            nodes: Vec::new(),
        };
        let record = judged(&served(), &[], &read_as(9, unnamed, &[]));
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert!(
            record.evidence[1].starts_with("the compositor draws on a GPU (no named device)"),
            "{record:?}"
        );
    }

    /// Verifies: R20.1.
    ///
    /// The app as it ships running no work on a GPU's
    /// render engine, or drawing on the GPU into buffers it shares with no
    /// one, or on another GPU than the compositor's, fails the claim.
    /// Technique: equivalence partitioning of what the kernel counts of the
    /// app's own process. Oracle: drm-usage-stats.rst; linux-dmabuf-v1's
    /// feedback.
    #[test]
    fn an_app_without_render_work_sharing_nothing_or_on_another_gpu_fails_it() {
        let no_work = "its own process holds no GPU client that ran work on a GPU's render \
                       engine within 30 s: it did not draw on the GPU (R20.1)";
        for (opened, why) in [
            (read_as(5, Drawing::default(), &[]), no_work),
            // A client of the GPU that ran nothing: no render work all the
            // same.
            (read_as(5, drawing(LAPTOP, 0, 0), &[]), no_work),
            (
                read_as(5, drawing(LAPTOP, 900_000, 0), &[]),
                "it drew on the GPU and shares none of its GPU buffers: none reaches the \
                 compositor as a DMA-BUF",
            ),
            (
                read_as(5, drawing("0000:01:00.0", 900_000, 4096), &[]),
                "it drew on 0000:01:00.0, not on the compositor's GPU, the device its feedback \
                 names",
            ),
        ] {
            let record = judged(&served(), &devices(), &opened);
            assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
            assert_eq!(record.evidence.last().map(String::as_str), Some(why));
            assert_eq!(record.measures[0].name, "shared-buffers");
        }
    }

    /// Verifies: the breaker -- the same app opened with the variables of
    /// [`SOFTWARE`], `GSK_RENDERER=ngl`, `GDK_DISABLE=vulkan` and
    /// `LIBGL_ALWAYS_SOFTWARE=1` -- leaves the claim unmet with the reason
    /// said where its own process ran no work on a GPU's render engine, and
    /// invalid where it ran some, the variables having taken nothing off the
    /// GPU. Technique: decision table (the variables set, all or one; no
    /// render work, on the GPU, unshared). Oracle: Mesa's and GTK's
    /// documented variables.
    #[test]
    fn the_breaker_leaves_it_unmet_and_one_that_drew_on_the_gpu_invalid() {
        let record = judged(
            &served(),
            &devices(),
            &read_as(4102, Drawing::default(), &FORCED),
        );
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence[2..],
            [
                "atomos-calculator (process 4102): its own process's GPU render engine ran 0 us \
                 and 0 cycles, and it shares 0 bytes of GPU buffers, on no named device, \
                 holding no DRM node",
                "its environment sets GSK_RENDERER=ngl GDK_DISABLE=vulkan LIBGL_ALWAYS_SOFTWARE=1, \
                 and its own process ran no work on a GPU's render engine within 30 s, as they \
                 force: it is not the app as it ships, and the claim is answered where they are \
                 not set"
            ]
        );
        // One of them alone, the app running no render work.
        let one = read_as(8, Drawing::default(), &["LIBGL_ALWAYS_SOFTWARE=1"]);
        assert_eq!(judged(&served(), &devices(), &one).verdict, Verdict::Unmet);
        // Drawn on the GPU all the same, shared or not: proves nothing.
        for drew in [drawing(LAPTOP, 10, 4), drawing(LAPTOP, 10, 0)] {
            let record = judged(&served(), &devices(), &read_as(8, drew, &FORCED[2..]));
            assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
            assert_eq!(
                record.evidence.last().map(String::as_str),
                Some(
                    "its environment sets LIBGL_ALWAYS_SOFTWARE=1, and its own process ran \
                     work on a GPU's render engine all the same: they did not take it off the \
                     GPU, and the reading is not proven against them"
                )
            );
        }
    }

    /// Verifies: an offer not served fails the claim, one the journal does
    /// not hold leaves it invalid, and an app not open or not read says
    /// so. Technique: equivalence partitioning of the compositor's entry
    /// and of what was found of the app. Oracle: the catalogue's messages
    /// (decision 0256).
    #[test]
    fn an_offer_not_served_or_unsaid_and_an_app_not_read_are_said() {
        let not = Offer::NotServed(
            "DMA-BUF buffers are not served, so clients draw in software into shared memory: \
             the EGL display lacks EGL_EXT_image_dma_buf_import_modifiers"
                .to_owned(),
        );
        let record = judged(&not, &devices(), &on_the_gpu());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the compositor said [compositor-dmabuf-not-served]"),
            "{record:?}"
        );
        assert_eq!(
            record.evidence[1],
            "the compositor serves no zwp_linux_dmabuf_v1 on a machine with a GPU: no app's \
             buffers reach it as DMA-BUFs"
        );
        let unsaid = Offer::Unsaid(vec!["system@1.journal~: not read".to_owned()]);
        let record = judged(&unsaid, &devices(), &on_the_gpu());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence,
            [
                "system@1.journal~: not read",
                "the journal holds no entry of the compositor's of DMA-BUF buffers: whether it \
                 serves them is not read"
            ]
        );
        let record = judged(&served(), &devices(), &Opened::Closed);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "atomos-calculator is not open: the claim reads it as a person opened it -- its \
                 dock item, or its name in the overview's search -- and opens nothing itself"
            )
        );
        let record = judged(
            &served(),
            &devices(),
            &Opened::Unread("it ended".to_owned()),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("atomos-calculator was not read: it ended")
        );
    }

    /// One entry of a compositor's: an instance of `message`, saying
    /// `text`, naming the DRM node `node` where it names one.
    fn entry(message: Option<&Message>, node: Option<&str>, text: &str) -> Said {
        Said {
            pid: 77,
            message: message.map(Message::id),
            identifier: None,
            node: node.map(str::to_owned),
            text: text.to_owned(),
        }
    }

    /// Verifies: the offer is read by the entry's identity -- the last of
    /// DMA-BUF buffers -- never by its prose. Technique: decision table
    /// (served, not served, none; prose alone). Oracle: decision 0256's
    /// catalogue.
    #[test]
    fn the_offer_is_read_by_its_entry_s_identity() {
        let read = |lines: Vec<Said>| Read {
            lines,
            unread: vec!["a file not read".to_owned()],
        };
        let not = entry(Some(&COMPOSITOR_DMABUF_NOT_SERVED), None, "not served");
        let yes = entry(Some(&COMPOSITOR_DMABUF_SERVED), None, SERVED);
        let prose = entry(None, None, "DMA-BUF buffers are not served");
        let unsaid = Offer::Unsaid(vec!["a file not read".to_owned()]);
        for (lines, offer) in [
            (
                vec![not.clone(), yes.clone(), prose.clone()],
                Offer::Served(SERVED.to_owned()),
            ),
            (vec![yes, not], Offer::NotServed("not served".to_owned())),
            (vec![entry(None, None, SERVED), prose], unsaid),
        ] {
            assert_eq!(offered(&read(lines)), offer);
        }
    }

    /// Verifies: how the compositor draws is the renderer claim's one
    /// judge's, and whether the claim is asked on it and the GPU
    /// app-memory's one judge's: a compositor that serves the protocol is
    /// read only where the renderer claim holds its renderer -- a GPU's
    /// driver on its card -- on a GPU the reader knows; on another node, in
    /// software or unsaid on a machine with a GPU it is invalid, as
    /// app-memory is there, and unmet where the machine has no GPU or one
    /// the reader does not know. Technique: decision table (the renderer's
    /// entry: on the card, on a render node, in software, none; the GPU:
    /// known, none, unknown). Oracle: the renderer claim's verdicts
    /// (M22.285) and app-memory's refusals.
    #[test]
    fn the_offer_is_read_only_on_a_renderer_the_renderer_claim_holds() {
        let read = |renderer: Option<Said>| Read {
            lines: renderer
                .into_iter()
                .chain([entry(Some(&COMPOSITOR_DMABUF_SERVED), None, SERVED)])
                .collect(),
            unread: Vec::new(),
        };
        let card = entry(
            Some(&COMPOSITOR_DRAWS_ON_THE_GPU),
            Some("/dev/dri/card1"),
            "draws with Mesa Intel",
        );
        let node = entry(
            Some(&COMPOSITOR_DRAWS_ON_THE_GPU),
            Some("/dev/dri/renderD128"),
            "draws with Mesa Intel",
        );
        let software = entry(
            Some(&COMPOSITOR_DRAWS_IN_SOFTWARE),
            None,
            "draws with softpipe",
        );
        assert_eq!(
            offer_of(&[77], &read(Some(card.clone())), &Gpu::Known),
            Ok(Offer::Served(SERVED.to_owned()))
        );
        for (renderer, gpu, verdict, why) in [
            (
                Some(node),
                Gpu::Known,
                Verdict::Invalid,
                "processes [77] do not draw on the card logind hands them",
            ),
            (
                Some(software.clone()),
                Gpu::Known,
                Verdict::Invalid,
                "are drawn by the processor",
            ),
            (
                None,
                Gpu::Known,
                Verdict::Invalid,
                "the journal holds no entry of how processes [77] draw",
            ),
            (
                Some(software),
                Gpu::None,
                Verdict::Unmet,
                "DMA-BUF buffers of an app's drawing are a GPU's, answered on a machine with one",
            ),
            (
                Some(card),
                Gpu::Unknown(vec!["vmwgfx".to_owned()]),
                Verdict::Unmet,
                "driven by vmwgfx",
            ),
        ] {
            let record = offer_of(&[77], &read(renderer), &gpu).expect_err("not asked");
            assert_eq!(record.verdict, verdict, "{record:?}");
            assert_eq!(record.claim, "dmabuf");
            assert!(record.evidence[0].contains(why), "{record:?}");
        }
    }

    /// Verifies: the app is judged client by client: work on one client and
    /// shared buffers on another is no frame shared as a DMA-BUF, and a
    /// client that drew and shares on the compositor's GPU holds beside one
    /// on another. Technique: equivalence partitioning of two clients.
    /// Oracle: drm-usage-stats.rst, each client's own keys.
    #[test]
    fn the_app_is_judged_client_by_client() {
        let two = |first: (&str, u64, u64), second: (&str, u64, u64)| Drawing {
            clients: [
                (
                    1,
                    gpu::read(&i915(1, first.0, first.1, first.2)).expect("a client"),
                ),
                (
                    2,
                    gpu::read(&i915(2, second.0, second.1, second.2)).expect("a client"),
                ),
            ]
            .into(),
            nodes: vec!["/dev/dri/renderD128".to_owned()],
        };
        for (drew, verdict) in [
            (two((LAPTOP, 900, 0), (LAPTOP, 0, 4096)), Verdict::Failed),
            (
                two(("0000:01:00.0", 900, 8), (LAPTOP, 900, 8)),
                Verdict::Held,
            ),
            (
                two(("0000:01:00.0", 900, 8), (LAPTOP, 900, 0)),
                Verdict::Failed,
            ),
        ] {
            let record = judged(&served(), &devices(), &read_as(3, drew, &[]));
            assert_eq!(record.verdict, verdict, "{record:?}");
        }
    }

    /// A clock that moves by each pause.
    #[derive(Default)]
    struct Clock {
        now: i64,
        pauses: u32,
    }

    impl Pace for Clock {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.pauses += 1;
            self.now += i64::try_from(duration.as_nanos()).expect("a pause");
        }
    }

    /// The Calculator as the kit has it.
    fn app() -> App {
        kit()
            .into_iter()
            .find(|app| app.program == APP.path)
            .expect("the kit's Calculator")
    }

    fn lay(machine: &Machine, path: &str, text: &str) {
        let path = machine.path(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }

    /// The process `pid` laid out on `machine` in the person 1000's group
    /// of the Calculator's unit, running `program`, its environment `with`
    /// where it keeps one, drawn on the GPU where `gpu`.
    fn running(machine: &Machine, pid: u32, program: &str, with: Option<&[&str]>, gpu: bool) {
        lay(
            machine,
            &format!("{CGROUP}{}/{}/cgroup.procs", apps_slice(1000), app().unit),
            &format!("{pid}\n"),
        );
        let process = machine.path(&format!("/proc/{pid}"));
        std::fs::create_dir_all(process.join("fd")).expect("laid out");
        std::os::unix::fs::symlink(program, process.join("exe")).expect("linked");
        if let Some(with) = with {
            let environment: Vec<&str> = ["HOME=/home/a-person"]
                .iter()
                .chain(with)
                .copied()
                .collect();
            let environment = environment.join("\0") + "\0";
            std::fs::write(process.join("environ"), environment).expect("laid out");
        }
        if gpu {
            std::os::unix::fs::symlink("/dev/dri/renderD128", process.join("fd/9"))
                .expect("linked");
            lay(
                machine,
                &format!("/proc/{pid}/fdinfo/9"),
                &i915(u64::from(pid), LAPTOP, 3_100_000, 6144),
            );
        }
    }

    /// Verifies: the app is found as the person opened it, by its unit's
    /// group and its program, and read: its drawing waited for until it
    /// drew and shares, its environment's variables read; one not open, or
    /// keeping no environment, is said. Technique: state transition (open
    /// on the GPU, open with no render work, closed, another program in its
    /// group, no environment). Oracle: `proc_pid_environ(5)`,
    /// drm-usage-stats.rst.
    #[test]
    fn the_app_is_found_as_the_person_opened_it_and_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(
            opened(&machine, &mut Clock::default(), 1000, &app()),
            Opened::Closed
        );
        running(&machine, 4101, APP.path, Some(&[]), true);
        let mut clock = Clock::default();
        assert_eq!(
            opened(&machine, &mut clock, 1000, &app()),
            Opened::Read {
                pid: 4101,
                drawing: Drawing {
                    clients: [(
                        4101,
                        gpu::read(&i915(4101, LAPTOP, 3_100_000, 6144)).expect("a client"),
                    )]
                    .into(),
                    nodes: vec!["/dev/dri/renderD128".to_owned()],
                },
                forced: Vec::new(),
            }
        );
        // Drawn and shared at the first look.
        assert_eq!(clock.pauses, 0);
        // The breaker: no render work, waited for through the whole wait, a
        // look every tenth of a second.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(&machine, 4102, APP.path, Some(&FORCED), false);
        let mut clock = Clock::default();
        assert_eq!(
            opened(&machine, &mut clock, 1000, &app()),
            Opened::Read {
                pid: 4102,
                drawing: Drawing::default(),
                forced: FORCED.map(str::to_owned).to_vec(),
            }
        );
        assert_eq!(clock.pauses, 301);
        // Another program in its group is not it; one keeping no
        // environment is not read.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(&machine, 4103, "/usr/bin/bash", Some(&[]), true);
        assert_eq!(
            opened(&machine, &mut Clock::default(), 1000, &app()),
            Opened::Closed
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(&machine, 4104, APP.path, None, true);
        assert_eq!(
            opened(&machine, &mut Clock::default(), 1000, &app()),
            Opened::Unread("its main process, 4104, keeps no environment to read".to_owned())
        );
        assert_eq!(
            SOFTWARE.map(|(name, value)| format!("{name}={value}")),
            FORCED
        );
        // A variable set to another value than the breaker's forces
        // nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(
            &machine,
            4105,
            APP.path,
            Some(&["LIBGL_ALWAYS_SOFTWARE=0", "GDK_DISABLE=vulkan"]),
            true,
        );
        assert!(matches!(
            opened(&machine, &mut Clock::default(), 1000, &app()),
            Opened::Read { forced, .. } if forced == ["GDK_DISABLE=vulkan"]
        ));
        // Answered: the app read where the compositor serves on a GPU, and
        // not looked for where it does not.
        let record = answered(
            &machine,
            &mut Clock::default(),
            (1000, &app()),
            (&served(), &devices()),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        let mut clock = Clock::default();
        let record = answered(
            &machine,
            &mut clock,
            (1000, &app()),
            (&Offer::NotServed("no".to_owned()), &devices()),
        );
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(clock.pauses, 0);
    }

    /// A machine under `root` whose compositor 77 runs for the person
    /// 1000, on a GPU's render node of `driver`, its journal's directory
    /// laid out empty.
    fn laid_out(root: &Path, driver: &str) -> Machine {
        let machine = Machine::under(root);
        lay(
            &machine,
            "/proc/77/cgroup",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        );
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/77/exe")).expect("linked");
        let node = machine.path("/sys/class/drm/renderD128/device");
        std::fs::create_dir_all(&node).expect("laid out");
        std::os::unix::fs::symlink(
            format!("/sys/bus/pci/drivers/{driver}"),
            node.join("driver"),
        )
        .expect("linked");
        lay(&machine, MACHINE_ID, "0fec05e2f2524efb82411d5b5587b4a5\n");
        lay(&machine, BOOT_ID, "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc\n");
        std::fs::create_dir_all(
            machine.path(&format!("{}/0fec05e2f2524efb82411d5b5587b4a5", JOURNALS[1])),
        )
        .expect("laid out");
        machine
    }

    /// Verifies: the claim asks only a session of one person on a GPU the
    /// reader knows, whose image carries its app, reads the journal and
    /// the app, or says why not. Technique: equivalence partitioning of
    /// the machine. Oracle: the claim's specification.
    #[test]
    fn a_machine_the_claim_cannot_ask_is_said_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let empty = run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(empty.verdict, Verdict::Unmet);
        assert_eq!(
            empty.evidence,
            [format!(
                "no process runs {COMPOSITOR}: no session to read atomos-calculator in"
            )]
        );
        let directory = tempfile::tempdir().expect("a directory");
        let software = laid_out(directory.path(), "vgem");
        let record = asked(&software, &kit(), &mut Clock::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the machine has no GPU (the renderer claim is"),
            "{record:?}"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let unknown = laid_out(directory.path(), "vmwgfx");
        let record = asked(&unknown, &kit(), &mut Clock::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0].contains("driven by vmwgfx"),
            "{record:?}"
        );
        // The person's, with a greeter's compositor beside it, its journal
        // readable and holding no entry, and the app open on the GPU.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        lay(
            &machine,
            "/proc/78/cgroup",
            "0::/system.slice/atomos-greeter.service\n",
        );
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/78/exe")).expect("linked");
        running(&machine, 4101, APP.path, Some(&[]), true);
        let record = asked(&machine, &[], &mut Clock::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "atomos's table of programs holds no app at /usr/bin/atomos-calculator: the app \
                 the claim reads is not there"
            ]
        );
        let record = asked(&machine, &kit(), &mut Clock::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the session's renderer is not proven"),
            "{record:?}"
        );
        // A second person's session beside the first.
        lay(
            &machine,
            "/proc/78/cgroup",
            "0::/user.slice/user-1001.slice/session-3.scope\n",
        );
        let record = asked(&machine, &kit(), &mut Clock::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0].starts_with("the compositors run for 2 people ([1000, 1001])"),
            "{record:?}"
        );
        // A journal that does not read.
        std::fs::remove_file(machine.path("/proc/78/cgroup")).expect("removed");
        std::fs::remove_file(machine.path(MACHINE_ID)).expect("removed");
        let record = asked(&machine, &kit(), &mut Clock::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].starts_with("/etc/machine-id could not be read"),
            "{record:?}"
        );
    }

    /// Verifies: M22.5 on a laid-out machine -- the compositor's entries
    /// read, its renderer held on its card by the renderer claim, its GPU
    /// client's device read from its own process, and the Calculator open
    /// on that GPU, sharing its buffers -- holds, and the same machine whose
    /// compositor said nothing of its renderer is invalid, the app not
    /// looked for. Technique: scenario. Oracle: the claim's specification,
    /// drm-usage-stats.rst.
    #[test]
    fn a_machine_whose_compositor_serves_on_its_card_and_whose_app_shares_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        std::fs::create_dir_all(machine.path("/proc/77/fd")).expect("laid out");
        std::os::unix::fs::symlink("/dev/dri/renderD128", machine.path("/proc/77/fd/9"))
            .expect("linked");
        lay(
            &machine,
            "/proc/77/fdinfo/9",
            &i915(2, LAPTOP, 9_000_000, 65_536),
        );
        running(&machine, 4101, APP.path, Some(&[]), true);
        let card = entry(
            Some(&COMPOSITOR_DRAWS_ON_THE_GPU),
            Some("/dev/dri/card1"),
            "draws with Mesa Intel",
        );
        let served = entry(Some(&COMPOSITOR_DMABUF_SERVED), None, SERVED);
        let read = Read {
            lines: vec![card, served.clone()],
            unread: Vec::new(),
        };
        let record = from_journal(
            &machine,
            &mut Clock::default(),
            (1000, &app()),
            (&[77], &read),
        );
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert!(
            record.evidence[1].starts_with("the compositor draws on a GPU (0000:00:02.0)"),
            "{record:?}"
        );
        let unsaid = Read {
            lines: vec![served],
            unread: Vec::new(),
        };
        let mut clock = Clock::default();
        let record = from_journal(&machine, &mut clock, (1000, &app()), (&[77], &unsaid));
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(clock.pauses, 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R20.1, M22.5.
        ///
        /// Neither R20.1 nor M22.5's claim passes a software
        /// rasteriser's drawing. Technique: property-based, over the
        /// kernel's counts and the breaker's variables. Oracle: the
        /// claim's specification.
        ///
        /// Whatever the kernel counted of the app and whatever of the
        /// breaker's variables its environment sets, the claim never holds
        /// where its own process ran no work on the GPU, shares no GPU
        /// buffer, or a variable forces software; and it always says why.
        #[test]
        fn it_never_holds_without_the_gpu_s_work_shared_buffers_and_no_force(
            render in 0u64..3,
            shared in 0u64..3,
            forced in proptest::sample::subsequence(FORCED.to_vec(), 0..=2),
        ) {
            let drew = if render == 0 && shared == 0 {
                Drawing::default()
            } else {
                drawing(LAPTOP, render, shared)
            };
            let record = judged(&served(), &devices(), &read_as(1, drew, &forced));
            prop_assert!(!record.evidence.is_empty());
            if record.verdict == Verdict::Held {
                prop_assert!(render > 0 && shared > 0 && forced.is_empty());
            }
        }
    }
}
