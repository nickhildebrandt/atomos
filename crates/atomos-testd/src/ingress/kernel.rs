// SPDX-License-Identifier: Apache-2.0

//! The kernel asked about the ingress program: the image's object loaded
//! through `atomos-node`'s own loader, run by `BPF_PROG_TEST_RUN`, kept
//! attached to interfaces `ip` makes by `atomos-node`'s own round and
//! detached by its own loader, and `ip` asked what runs on an interface. Every call acts on the kernel of the
//! booted machine and needs `CAP_BPF`, which the daemon has there as root;
//! so no test outside a machine reaches it, and the file is on
//! `ci/coverage-exceptions.tsv`. It decides nothing: the verdicts and their
//! judging are `ingress`', covered whole, and the acceptance tests ask
//! every claim through it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use atomos_journal::said;
use atomos_node::program::{Context, serve};
use atomos_node::xdp::Protection;
use atomos_node::xdp::budgets::Class;
use atomos_node::xdp::layout::OBJECT;
use atomos_node::xdp::loader::Loaded;
use atomos_node::xdp::stacking::BY_PARENT;

use super::{Kernel, LOOPBACK, PROBE, PROBE_VLAN, Ran, Reattached, VLAN, martians};
use crate::answer::output_within;

/// How long `ip` is given.
const PATIENCE: Duration = Duration::from_secs(10);

/// The machine the daemon runs on.
pub(super) struct Machine;

/// The image's object, loaded afresh.
fn loaded() -> Result<Loaded, String> {
    let object = std::fs::read(OBJECT).map_err(|error| format!("{OBJECT}: {}", said(&error)))?;
    Loaded::new(&object).map_err(|error| said(&error))
}

impl Kernel for Machine {
    fn tag(&mut self) -> Result<u64, String> {
        loaded()?.tag().map_err(|error| said(&error))
    }

    fn digest(&mut self) -> Result<String, String> {
        let object =
            std::fs::read(OBJECT).map_err(|error| format!("{OBJECT}: {}", said(&error)))?;
        let mut hasher = atomos_cryptography::digest::Sha256::new();
        hasher.update(&object);
        Ok(hex::encode(hasher.finish()))
    }

    fn shown(&mut self, interface: &str) -> Result<String, String> {
        ip(&["-details", "link", "show", "dev", interface])
    }

    fn reattached(&mut self) -> Result<Reattached, String> {
        // Loaded before anything is made: where there is no object, no
        // interface is made either.
        let mut instance = loaded()?;
        let (probe, _) = PROBE;
        // One an earlier ask left, if any; none is the usual answer. The
        // VLAN goes with its port.
        let _ = ip(&["link", "del", probe]);
        let seen = made(None).and_then(|()| reattached_on(&mut instance));
        let removed = ip(&["link", "del", probe]);
        let seen = seen?;
        removed.map_err(|why| format!("{probe} not removed: {why}"))?;
        Ok(seen)
    }

    fn verdicts(
        &mut self,
        known: &[[u8; 6]],
        on: u32,
        frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
    ) -> Result<Ran, String> {
        let mut instance = loaded()?;
        let every = Protection::ALL
            .into_iter()
            .fold(0, |bits, protection| bits | protection.bit());
        let (vid, port) = VLAN;
        let known: BTreeSet<_> = known.iter().copied().collect();
        for (ifindex, bits) in [(LOOPBACK, every), (port, every | BY_PARENT)] {
            instance
                .protect(ifindex, bits)
                .and_then(|()| instance.know(ifindex, &known))
                .map_err(|error| said(&error))?;
        }
        instance
            .stack(&BTreeMap::from([([LOOPBACK, u32::from(vid)], port)]))
            .map_err(|error| said(&error))?;
        let started = Instant::now();
        let verdicts = frames
            .map(|(frame, repeat)| {
                instance
                    .run(&frame, on, repeat)
                    .map_err(|error| said(&error))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let took = started.elapsed();
        let records = Class::ALL
            .into_iter()
            .map(|class| instance.records(class).map_err(|error| said(&error)))
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Ran {
            verdicts,
            records,
            took,
        })
    }
}

/// What `ip` prints, asked `arguments`.
fn ip(arguments: &[&str]) -> Result<String, String> {
    let command: Vec<&str> = ["ip"].iter().chain(arguments).copied().collect();
    let ran = output_within(&command, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(ran.said)
    }
}

/// [`PROBE`] made, and [`PROBE_VLAN`] on it: at the indices `at` says,
/// where it says any.
fn made(at: Option<[&str; 2]>) -> Result<(), String> {
    let (probe, peer) = PROBE;
    let (vlan, vid) = PROBE_VLAN;
    let vid = vid.to_string();
    let [port_at, vlan_at] = at.map_or([None, None], |[port, vlan]| {
        [Some(["index", port]), Some(["index", vlan])]
    });
    let port: Vec<&str> = ["link", "add", probe]
        .into_iter()
        .chain(port_at.into_iter().flatten())
        .chain(["type", "veth", "peer", "name", peer])
        .collect();
    ip(&port)?;
    let tagged: Vec<&str> = ["link", "add", "link", probe, "name", vlan]
        .into_iter()
        .chain(vlan_at.into_iter().flatten())
        .chain(["type", "vlan", "id", vid.as_str()])
        .collect();
    ip(&tagged).map(|_| ())
}

/// The index of the interface `name`, as the kernel lists it.
fn index_of(name: &str) -> Result<u32, String> {
    let at = format!("/sys/class/net/{name}/ifindex");
    let text = std::fs::read_to_string(&at).map_err(|error| format!("{at}: {}", said(&error)))?;
    text.trim()
        .parse()
        .map_err(|_| format!("{at} says no index: {}", text.trim()))
}

/// `instance`'s verdicts on [`martians`]: the tagged one as arriving on
/// the port `port`, the untagged one on the VLAN's interface `vlan`.
fn judged(instance: &mut Loaded, [port, vlan]: [u32; 2]) -> Result<[u32; 2], String> {
    let [tagged, untagged] = martians();
    let mut verdict = |frame: &[u8], on: u32| {
        instance
            .run(frame, on, 1)
            .map(|(verdict, _)| verdict)
            .map_err(|error| said(&error))
    };
    Ok([verdict(&tagged, port)?, verdict(&untagged, vlan)?])
}

/// `instance` attached to [`PROBE`] and [`PROBE_VLAN`] by a round of
/// `atomos-node`'s own; the VLAN's interface detached by the loader, and a
/// round; the port detached, and a round; both gone and made again at their
/// indices -- the kernel takes a link off an interface that goes, and the
/// round's books still hold the indices -- and a round run again: what
/// `ip` and the rounds said, and the verdicts on [`martians`] after each.
fn reattached_on(instance: &mut Loaded) -> Result<Reattached, String> {
    let (probe, _) = PROBE;
    let (vlan, vid) = PROBE_VLAN;
    let wanted = [
        atomos_node::xdp::read(&format!("{probe}=early")),
        atomos_node::xdp::read(&format!("{vlan}/{vid}=early")),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .map_err(|error| said(&error))?;
    let context = Context {
        round: Duration::ZERO,
        rounds: Some(1),
        ..Context::of_the_machine()
    };
    let mut rounds = Vec::new();
    let mut verdicts = Vec::new();
    let on = [index_of(probe)?, index_of(vlan)?];
    serve(instance, &wanted, &context, &mut rounds);
    let shown = ["-details", "link", "show", "dev", probe];
    let attached = ip(&shown)?;
    verdicts.push(judged(instance, on)?);
    for interface in [vlan, probe] {
        instance.detach(interface);
        verdicts.push(judged(instance, on)?);
        serve(instance, &wanted, &context, &mut rounds);
        verdicts.push(judged(instance, on)?);
    }
    ip(&["link", "del", probe])?;
    // The indices are the kernel's again once the interfaces are gone;
    // they are asked for until they are given, for a moment at most.
    let until = Instant::now() + PATIENCE;
    let [port_at, vlan_at] = on.map(|index| index.to_string());
    while let Err(why) = made(Some([&port_at, &vlan_at])) {
        // What was made of the two before the refusal, taken away again.
        let _ = ip(&["link", "del", probe]);
        if Instant::now() >= until {
            return Err(format!(
                "{probe} and {vlan} not made again at the indices {port_at} and {vlan_at}: {why}"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let taken = ip(&shown)?;
    serve(instance, &wanted, &context, &mut rounds);
    let again = ip(&shown)?;
    verdicts.push(judged(instance, on)?);
    Ok(Reattached {
        attached,
        taken,
        again,
        verdicts,
        said: String::from_utf8_lossy(&rounds).into_owned(),
    })
}
