// SPDX-License-Identifier: Apache-2.0

//! The daemon's graph as the policy holds it, and what the policy asks of
//! the daemon after each change: the defaults it writes, the links it makes
//! and takes down, and the nodes it suspends.
//!
//! The graph is told what the daemon said -- a node's properties and state,
//! a port, a link, a global gone, a default the person chose -- and asked
//! [`Graph::asks`] after each turn; it decides by [`defaults`], [`links`]
//! and [`idle`] and does no input or output itself, so that its whole
//! behaviour is tested against a model without a daemon. What it asks is
//! asked once: a link asked is not asked again until the daemon has made it
//! or one of its ports went, and a default is written only where it
//! changed.
//!
//! A stream is linked where it asks to be (`node.autoconnect`), to the node
//! it names while that is there and to its way's default otherwise, so that
//! it follows the default as the person changes it. Where its node goes,
//! it moves to the default, unless it asked to stay unlinked then
//! (`node.dont-reconnect`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::choices::Endpoint;
use crate::defaults::{self, Candidate};
use crate::idle::{self, Idle, State};
use crate::links::{self, Port, Target, Way, Wish};

/// A node of sound as the policy holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Its `media.class`.
    pub class: String,
    /// Its `node.name`.
    pub name: String,
    /// Its `object.serial`.
    pub serial: Option<u64>,
    /// Its `priority.session`, `0` where it says none.
    pub priority: i32,
    /// Whether it asks to be linked (`node.autoconnect`).
    pub autoconnect: bool,
    /// Where it asks to be linked.
    pub wish: Wish,
    /// Its own timeout of idleness (`session.suspend-timeout-seconds`).
    pub suspend_after: Option<Duration>,
    /// Whether its card's route says nothing is plugged into it.
    pub unplugged: bool,
    /// Its channels' positions, as it says them (`audio.position`:
    /// `[ FL, FR ]`).
    pub positions: Option<String>,
    /// Whether a stream keeps its own channels rather than being laid out
    /// in its target's (`stream.dont-remix`).
    pub own_channels: bool,
}

impl Node {
    /// The node whose properties `property` gives, or none where it has no
    /// class of sound or no name.
    #[must_use]
    pub fn read<'a>(property: impl Fn(&str) -> Option<&'a str>) -> Option<Self> {
        let class = property("media.class")?;
        if !is_device(class) && Way::of_class(class).is_none() && !is_video(class) {
            return None;
        }
        let truth = |key: &str| property(key).is_some_and(|value| value == "true" || value == "1");
        Some(Self {
            class: class.to_owned(),
            name: property("node.name")?.to_owned(),
            serial: property("object.serial").and_then(|serial| serial.parse().ok()),
            priority: property("priority.session")
                .and_then(|priority| priority.parse().ok())
                .unwrap_or(0),
            autoconnect: truth("node.autoconnect"),
            wish: Wish {
                target: property("target.object")
                    .or_else(|| property("node.target"))
                    .filter(|target| !target.is_empty() && *target != "-1")
                    .map(str::to_owned),
                stays: truth("node.dont-reconnect"),
                monitor: truth("stream.capture.sink"),
            },
            suspend_after: idle::timeout_of(property("session.suspend-timeout-seconds")),
            unplugged: false,
            positions: property("audio.position").map(str::to_owned),
            own_channels: truth("stream.dont-remix"),
        })
    }

    /// Whether it is a device's node -- a sink or a source -- of the way
    /// `way`.
    fn serves(&self, way: Way) -> bool {
        match way {
            Way::Playback => matches!(self.class.as_str(), "Audio/Sink" | "Audio/Duplex"),
            Way::Capture => matches!(
                self.class.as_str(),
                "Audio/Source" | "Audio/Source/Virtual" | "Audio/Duplex"
            ),
        }
    }
}

/// Whether `class` is a camera's, a screen's or a program's stream of
/// video: a source (`Video/Source`) or a stream that takes one in
/// (`Stream/Input/Video`).
fn is_video(class: &str) -> bool {
    matches!(class, VIDEO_SOURCE | VIDEO_STREAM)
}

/// The class of a node that gives video: a camera's, a screen's.
const VIDEO_SOURCE: &str = "Video/Source";

/// The class of a stream that takes video in: the Camera's viewfinder, a
/// screen cast's consumer.
const VIDEO_STREAM: &str = "Stream/Input/Video";

/// Whether `class` is the class of a device's node of sound.
fn is_device(class: &str) -> bool {
    matches!(
        class,
        "Audio/Sink" | "Audio/Source" | "Audio/Source/Virtual" | "Audio/Duplex"
    )
}

/// How many channels `positions` names (`[ FL, FR ]`: two).
fn channels(positions: &str) -> usize {
    positions
        .split(|letter: char| {
            letter == ',' || letter == '[' || letter == ']' || letter.is_whitespace()
        })
        .filter(|word| !word.is_empty())
        .count()
}

/// The way of sound the default `endpoint` is the default of.
const fn way_of(endpoint: Endpoint) -> Way {
    match endpoint {
        Endpoint::Sink => Way::Playback,
        Endpoint::Source => Way::Capture,
    }
}

/// A node's state as the daemon says it, as far as the policy minds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Running {
    /// `idle`: its device open, nothing playing through it.
    Idle,
    /// `running`: sound goes through it.
    Running,
    /// `suspended`, `creating`, or in error: its device closed.
    Closed,
}

/// A port as the policy holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    /// Its node's global.
    node: u32,
    /// Whether sound goes out of it.
    output: bool,
    /// Its channel (`audio.channel`).
    channel: Option<String>,
    /// Whether it is a monitor's port (`port.monitor`), which only a stream
    /// that records a sink is linked from.
    monitor: bool,
    /// Whether it carries one channel of 32-bit floats (`format.dsp`), as
    /// a node laid out in its channels has it: the one kind of port the
    /// policy links, as WirePlumber links only those.
    dsp: bool,
}

/// A link as the policy holds it: the ports it joins, out then in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Joined {
    /// The node sound comes out of.
    output_node: u32,
    /// The port it comes out of.
    output_port: u32,
    /// The node it goes into.
    input_node: u32,
    /// The port it goes into.
    input_port: u32,
}

/// Where a stream is linked, as the policy linked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Linked {
    /// To the node of this global.
    To(u32),
    /// Its node went, and it asked to stay unlinked then.
    Stranded,
}

/// What the policy asks of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// The default `endpoint` written to the `default` metadata as the node
    /// `name`, or taken off where there is none.
    Default {
        /// Which default.
        endpoint: Endpoint,
        /// The node's `node.name`.
        name: Option<String>,
    },
    /// A link made from one port to another.
    Link {
        /// The node sound comes out of.
        output_node: u32,
        /// The port it comes out of.
        output_port: u32,
        /// The node it goes into.
        input_node: u32,
        /// The port it goes into.
        input_port: u32,
    },
    /// The link of this global taken down.
    Unlink(u32),
    /// A stream's ports laid out in its target's channels, one port of
    /// 32-bit floats a channel (`PortConfig`, `dsp`), before it is linked:
    /// the stream mixed into the target's layout, as WirePlumber's
    /// `si-audio-adapter` lays it out.
    Layout {
        /// The stream's global.
        stream: u32,
        /// Whether sound goes out of the stream: it plays.
        output: bool,
        /// The target's positions, as it says them.
        positions: String,
    },
    /// The node of this global suspended.
    Suspend(u32),
}

/// The graph as the policy holds it.
#[derive(Debug, Default)]
pub struct Graph {
    /// Each node of sound, by its global.
    nodes: BTreeMap<u32, Node>,
    /// Each port of a node of sound, by its global.
    ports: BTreeMap<u32, Held>,
    /// Each link, by its global.
    links: BTreeMap<u32, Joined>,
    /// The person's chosen default of each endpoint, by name.
    configured: BTreeMap<Endpoint, String>,
    /// Each default as the metadata holds it.
    written: BTreeMap<Endpoint, String>,
    /// Where each stream is linked.
    linked: BTreeMap<u32, Linked>,
    /// The positions each stream's ports were laid out in.
    laid: BTreeMap<u32, String>,
    /// The links asked and not yet made, by their ports.
    asked: BTreeSet<(u32, u32)>,
    /// The device nodes standing idle.
    idle: Idle,
    /// The device nodes the daemon said have their device closed --
    /// suspended, being made, or failed.
    closed: BTreeSet<u32>,
    /// The nodes told unplugged before the daemon named them: a card's
    /// node is made, and its routes read, before its first information.
    unplugged_early: BTreeSet<u32>,
    /// The streams moved by a client through the `default` metadata, each
    /// with the node it was moved to, by name or serial.
    moved: BTreeMap<u32, String>,
    /// The links asked to be taken down and not yet gone.
    unlinked: BTreeSet<u32>,
    /// Whether the person's session is away from its seat's screen: no
    /// stream that records is linked then (REQ-MEDIAPOLICY-23).
    away: bool,
}

impl Graph {
    /// The node `id` seen with these properties, or seen anew; a global
    /// that is no node of sound is passed over.
    pub fn node(&mut self, id: u32, node: Option<Node>) {
        match node {
            Some(node) => {
                let unplugged = self.nodes.get(&id).is_some_and(|before| before.unplugged)
                    | self.unplugged_early.remove(&id);
                self.nodes.insert(id, Node { unplugged, ..node });
            }
            None => self.removed(id),
        }
    }

    /// The stream `id` moved to the node `target` -- its name or serial --
    /// or given back to its own wish, as a client moves it through the
    /// `default` metadata's `target.object`.
    pub fn moved(&mut self, id: u32, target: Option<String>) {
        match target {
            Some(target) => self.moved.insert(id, target),
            None => self.moved.remove(&id),
        };
    }

    /// The node `id`'s route said to have something plugged into it, or
    /// nothing.
    pub fn unplugged(&mut self, id: u32, unplugged: bool) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.unplugged = unplugged;
        } else if unplugged {
            self.unplugged_early.insert(id);
        } else {
            self.unplugged_early.remove(&id);
        }
    }

    /// The node `id` said to be `running` at `now`.
    pub fn state(&mut self, id: u32, running: Running, now: Instant) {
        let Some(node) = self.nodes.get(&id) else {
            return;
        };
        if !is_device(&node.class) {
            return;
        }
        let state = match running {
            Running::Idle => State::Idle,
            Running::Running | Running::Closed => State::Busy,
        };
        self.idle.told(id, state, node.suspend_after, now);
        if running == Running::Closed {
            self.closed.insert(id);
        } else {
            self.closed.remove(&id);
        }
    }

    /// Whether the device node `id` is known to have its device closed: one
    /// the daemon said nothing of yet may hold it open.
    #[must_use]
    pub fn closed(&self, id: u32) -> bool {
        self.closed.contains(&id)
    }

    /// The port `id` seen with these properties; one of no node of sound
    /// is passed over.
    pub fn port<'a>(&mut self, id: u32, property: impl Fn(&str) -> Option<&'a str>) {
        let Some(node) = property("node.id").and_then(|node| node.parse().ok()) else {
            return;
        };
        let output = match property("port.direction") {
            Some("out") => true,
            Some("in") => false,
            _ => return,
        };
        self.ports.insert(
            id,
            Held {
                node,
                output,
                channel: property("audio.channel").map(str::to_owned),
                monitor: property("port.monitor") == Some("true"),
                dsp: property("format.dsp").is_some() && property("port.control") != Some("true"),
            },
        );
    }

    /// The link `id` seen with these properties.
    pub fn link<'a>(&mut self, id: u32, property: impl Fn(&str) -> Option<&'a str>) {
        let number = |key: &str| property(key).and_then(|value| value.parse::<u32>().ok());
        let (Some(output_node), Some(output_port), Some(input_node), Some(input_port)) = (
            number("link.output.node"),
            number("link.output.port"),
            number("link.input.node"),
            number("link.input.port"),
        ) else {
            return;
        };
        self.asked.remove(&(output_port, input_port));
        self.links.insert(
            id,
            Joined {
                output_node,
                output_port,
                input_node,
                input_port,
            },
        );
    }

    /// The global `id` gone.
    pub fn removed(&mut self, id: u32) {
        self.unplugged_early.remove(&id);
        self.moved.remove(&id);
        if self.nodes.remove(&id).is_some() {
            self.idle.gone(id);
            self.closed.remove(&id);
            self.linked.remove(&id);
            self.laid.remove(&id);
            let nodes = &self.nodes;
            self.linked.retain(|stream, linked| {
                if *linked != Linked::To(id) {
                    return true;
                }
                if nodes.get(stream).is_some_and(|stream| stream.wish.stays) {
                    *linked = Linked::Stranded;
                    return true;
                }
                false
            });
        }
        if self.ports.remove(&id).is_some() {
            self.asked
                .retain(|(output, input)| *output != id && *input != id);
        }
        self.links.remove(&id);
        self.unlinked.remove(&id);
    }

    /// The person's chosen default of `endpoint`, as the metadata's
    /// `default.configured.*` names it.
    pub fn configured(&mut self, endpoint: Endpoint, name: Option<String>) {
        match name {
            Some(name) => self.configured.insert(endpoint, name),
            None => self.configured.remove(&endpoint),
        };
    }

    /// Whether the metadata names a chosen default of `endpoint`.
    #[must_use]
    pub fn chosen(&self, endpoint: Endpoint) -> bool {
        self.configured.contains_key(&endpoint)
    }

    /// The default of `endpoint` as the metadata's `default.*` holds it now
    /// -- as the policy wrote it, or another client.
    pub fn written(&mut self, endpoint: Endpoint, name: Option<String>) {
        match name {
            Some(name) => self.written.insert(endpoint, name),
            None => self.written.remove(&endpoint),
        };
    }

    /// The person's session said away from its seat's screen, or back:
    /// while away, every link into a stream that records -- of sound, from
    /// a source or a sink's monitor, or of video -- is taken down, whoever
    /// made it, and none is made; back, each such stream is linked anew
    /// where it is to go (REQ-MEDIAPOLICY-23).
    pub fn away(&mut self, away: bool) {
        self.away = away;
    }

    /// When the policy is next to be asked, for a node to be suspended.
    #[must_use]
    pub fn next(&self) -> Option<Instant> {
        self.idle.next()
    }

    /// The default node of `endpoint`, by its global.
    #[must_use]
    pub fn default_of(&self, endpoint: Endpoint) -> Option<u32> {
        let way = way_of(endpoint);
        let candidates: Vec<Candidate<'_>> = self
            .nodes
            .iter()
            .filter(|(_, node)| node.serves(way))
            .map(|(id, node)| Candidate {
                id: *id,
                name: &node.name,
                priority: node.priority,
                unplugged: node.unplugged,
            })
            .collect();
        defaults::chosen(
            &candidates,
            self.configured.get(&endpoint).map(String::as_str),
        )
    }

    /// What the policy asks of the daemon at `now`, each asked once.
    pub fn asks(&mut self, now: Instant) -> Vec<Ask> {
        let mut asks = Vec::new();
        for endpoint in [Endpoint::Sink, Endpoint::Source] {
            let name = self
                .default_of(endpoint)
                .and_then(|id| self.nodes.get(&id))
                .map(|node| node.name.clone());
            if name.as_ref() != self.written.get(&endpoint) {
                self.written(endpoint, name.clone());
                asks.push(Ask::Default { endpoint, name });
            }
        }
        if self.away {
            self.cut(&mut asks);
        }
        let away = self.away;
        let streams: Vec<(u32, Node, Way)> = self
            .nodes
            .iter()
            .filter(|(_, node)| node.autoconnect)
            .filter_map(|(id, node)| Some((*id, node.clone(), Way::of_class(&node.class)?)))
            .filter(|(_, _, way)| !away || *way == Way::Playback)
            .collect();
        for (stream, node, way) in streams {
            self.place(stream, &node, way, &mut asks);
        }
        let watching: Vec<(u32, Node)> = self
            .nodes
            .iter()
            .filter(|(_, node)| !away && node.autoconnect && node.class == VIDEO_STREAM)
            .map(|(id, node)| (*id, node.clone()))
            .collect();
        for (stream, node) in watching {
            self.place_video(stream, &node, &mut asks);
        }
        asks.extend(self.idle.due(now).into_iter().map(Ask::Suspend));
        asks
    }

    /// Every link into a stream that records taken down, once, and each
    /// such stream let go of where it was linked, so that it is linked
    /// anew once the session is back.
    fn cut(&mut self, asks: &mut Vec<Ask>) {
        let recording: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter(|(_, node)| {
                node.class == VIDEO_STREAM || Way::of_class(&node.class) == Some(Way::Capture)
            })
            .map(|(id, _)| *id)
            .collect();
        let cut: Vec<u32> = self
            .links
            .iter()
            .filter(|(id, joined)| {
                recording.contains(&joined.input_node) && !self.unlinked.contains(*id)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in cut {
            self.unlinked.insert(id);
            asks.push(Ask::Unlink(id));
        }
        // One stranded -- its target went and it asked to stay unlinked --
        // stays so.
        self.linked
            .retain(|stream, linked| !recording.contains(stream) || *linked == Linked::Stranded);
        let ports = &self.ports;
        self.asked.retain(|(_, input)| {
            ports
                .get(input)
                .is_none_or(|port| !recording.contains(&port.node))
        });
    }

    /// The stream `stream` linked where it is to go, the links to where it
    /// went before taken down.
    fn place(&mut self, stream: u32, node: &Node, way: Way, asks: &mut Vec<Ask>) {
        let before = match self.linked.get(&stream) {
            Some(Linked::Stranded) => return,
            Some(Linked::To(before)) => Some(*before),
            None => None,
        };
        // A stream that records a sink records its monitor: its targets
        // are the sinks, its default the default sink.
        let monitor = way == Way::Capture && node.wish.monitor;
        let serves = if monitor { Way::Playback } else { way };
        let targets: Vec<Target<'_>> = self
            .nodes
            .iter()
            .filter(|(_, target)| target.serves(serves))
            .map(|(id, target)| Target {
                id: *id,
                name: &target.name,
                serial: target.serial,
            })
            .collect();
        let endpoint = match serves {
            Way::Playback => Endpoint::Sink,
            Way::Capture => Endpoint::Source,
        };
        let wish = self.moved.get(&stream).map_or_else(
            || node.wish.clone(),
            |target| Wish {
                target: Some(target.clone()),
                ..node.wish.clone()
            },
        );
        let Some(target) = links::target(&wish, &targets, self.default_of(endpoint), before) else {
            return;
        };
        if let Some(before) = before.filter(|before| *before != target) {
            asks.extend(
                self.links
                    .iter()
                    .filter(|(_, joined)| {
                        (joined.output_node, joined.input_node) == (stream, before)
                            || (joined.output_node, joined.input_node) == (before, stream)
                    })
                    .map(|(id, _)| Ask::Unlink(*id)),
            );
        }
        self.linked.insert(stream, Linked::To(target));
        // A stream that keeps its own channels is laid out in them.
        let layout = if node.own_channels {
            node.positions.clone()
        } else {
            self.nodes
                .get(&target)
                .and_then(|target| target.positions.clone())
        };
        if let Some(positions) = layout
            && self.laid.get(&stream) != Some(&positions)
        {
            self.laid.insert(stream, positions.clone());
            asks.push(Ask::Layout {
                stream,
                output: way == Way::Playback,
                positions,
            });
        }
        // A stream laid out is linked once its ports are those of its
        // target's channels: before, they are the ones the layout replaces.
        if let Some(positions) = self.laid.get(&stream)
            && self.ports_of(stream, way == Way::Playback, false).len() != channels(positions)
        {
            return;
        }
        let (from, to) = match way {
            Way::Playback => (stream, target),
            Way::Capture => (target, stream),
        };
        let pairs = links::links(
            &self.ports_of(from, true, monitor),
            &self.ports_of(to, false, false),
        );
        self.ask_links(from, to, pairs, asks);
    }

    /// The stream of video `stream` linked from the source it names, else
    /// from the source of the highest `priority.session`, the oldest among
    /// equals, as WirePlumber links a camera's viewfinder and a screen
    /// cast's consumer: each of the source's ports to the stream's, in
    /// order, no layout asked.
    fn place_video(&mut self, stream: u32, node: &Node, asks: &mut Vec<Ask>) {
        let before = match self.linked.get(&stream) {
            Some(Linked::Stranded) => return,
            Some(Linked::To(before)) => Some(*before),
            None => None,
        };
        let sources: Vec<(&u32, &Node)> = self
            .nodes
            .iter()
            .filter(|(_, source)| source.class == VIDEO_SOURCE)
            .collect();
        let best = sources
            .iter()
            .max_by_key(|(id, source)| (source.priority, std::cmp::Reverse(**id)))
            .map(|(id, _)| **id);
        let targets: Vec<Target<'_>> = sources
            .iter()
            .map(|(id, source)| Target {
                id: **id,
                name: &source.name,
                serial: source.serial,
            })
            .collect();
        let wish = self.moved.get(&stream).map_or_else(
            || node.wish.clone(),
            |target| Wish {
                target: Some(target.clone()),
                ..node.wish.clone()
            },
        );
        let Some(target) = links::target(&wish, &targets, best, before) else {
            return;
        };
        if let Some(before) = before.filter(|before| *before != target) {
            asks.extend(
                self.links
                    .iter()
                    .filter(|(_, joined)| {
                        (joined.output_node, joined.input_node) == (before, stream)
                    })
                    .map(|(id, _)| Ask::Unlink(*id)),
            );
        }
        self.linked.insert(stream, Linked::To(target));
        let pairs = links::links(
            &self.video_ports_of(target, true),
            &self.video_ports_of(stream, false),
        );
        self.ask_links(target, stream, pairs, asks);
    }

    /// The ports of the node of video `node` that pictures go out of
    /// (`output`) or into, in the order of their globals.
    fn video_ports_of(&self, node: u32, output: bool) -> Vec<Port<'_>> {
        self.ports
            .iter()
            .filter(|(_, port)| port.node == node && port.output == output && !port.monitor)
            .map(|(id, port)| Port {
                id: *id,
                channel: port.channel.as_deref(),
            })
            .collect()
    }

    /// The links `pairs` from the node `from` to the node `to` asked, each
    /// once: none made already, none asked and not yet made.
    /// A link between the two nodes that joins other ports -- made before
    /// a stream's ports were laid out anew, or by another client -- is
    /// taken down, once, so that each port carries one link.
    fn ask_links(&mut self, from: u32, to: u32, pairs: Vec<(u32, u32)>, asks: &mut Vec<Ask>) {
        if !pairs.is_empty() {
            let stray: Vec<u32> = self
                .links
                .iter()
                .filter(|(id, joined)| {
                    (joined.output_node, joined.input_node) == (from, to)
                        && !pairs.contains(&(joined.output_port, joined.input_port))
                        && !self.unlinked.contains(*id)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in stray {
                self.unlinked.insert(id);
                asks.push(Ask::Unlink(id));
            }
        }
        for (output_port, input_port) in pairs {
            let made = self
                .links
                .values()
                .any(|joined| (joined.output_port, joined.input_port) == (output_port, input_port));
            if made || !self.asked.insert((output_port, input_port)) {
                continue;
            }
            asks.push(Ask::Link {
                output_node: from,
                output_port,
                input_node: to,
                input_port,
            });
        }
    }

    /// The ports of the node `node` that sound goes out of (`output`) or
    /// into, its monitor's alone where `monitors`, else none of its
    /// monitor's, and none of no channel of floats, in the order of their
    /// globals.
    fn ports_of(&self, node: u32, output: bool, monitors: bool) -> Vec<Port<'_>> {
        self.ports
            .iter()
            .filter(|(_, port)| {
                port.node == node && port.output == output && port.monitor == monitors && port.dsp
            })
            .map(|(id, port)| Port {
                id: *id,
                channel: port.channel.as_deref(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{Ask, Graph, Node, Running};
    use crate::choices::Endpoint;
    use crate::idle;
    use crate::links::Wish;

    /// A lookup of properties from pairs.
    fn properties<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<&'a str> {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |key| map.get(key).copied()
    }

    fn sink(name: &str, priority: i32) -> Node {
        Node {
            class: "Audio/Sink".to_owned(),
            name: name.to_owned(),
            serial: None,
            priority,
            autoconnect: false,
            wish: Wish::default(),
            suspend_after: None,
            unplugged: false,
            positions: None,
            own_channels: false,
        }
    }

    fn playing(target: Option<&str>, stays: bool) -> Node {
        Node {
            class: "Stream/Output/Audio".to_owned(),
            name: "player".to_owned(),
            serial: None,
            priority: 0,
            autoconnect: true,
            wish: Wish {
                target: target.map(str::to_owned),
                stays,
                monitor: false,
            },
            suspend_after: None,
            unplugged: false,
            positions: None,
            own_channels: false,
        }
    }

    /// The ports `ids` of the node `node`, out or in, of the front's two
    /// channels.
    fn stereo(graph: &mut Graph, node: u32, output: bool, ids: [u32; 2]) {
        let node = node.to_string();
        let direction = if output { "out" } else { "in" };
        for (id, channel) in ids.into_iter().zip(["FL", "FR"]) {
            graph.port(
                id,
                properties(&[
                    ("node.id", node.as_str()),
                    ("port.direction", direction),
                    ("audio.channel", channel),
                    ("format.dsp", "32 bit float mono audio"),
                ]),
            );
        }
    }

    /// The link `id` as the daemon announces it.
    fn made(graph: &mut Graph, id: u32, output: (u32, u32), input: (u32, u32)) {
        let [output_node, output_port, input_node, input_port] =
            [output.0, output.1, input.0, input.1].map(|number| number.to_string());
        graph.link(
            id,
            properties(&[
                ("link.output.node", output_node.as_str()),
                ("link.output.port", output_port.as_str()),
                ("link.input.node", input_node.as_str()),
                ("link.input.port", input_port.as_str()),
            ]),
        );
    }

    fn link(output_node: u32, output_port: u32, input_node: u32, input_port: u32) -> Ask {
        Ask::Link {
            output_node,
            output_port,
            input_node,
            input_port,
        }
    }

    fn default(name: Option<&str>) -> Ask {
        Ask::Default {
            endpoint: Endpoint::Sink,
            name: name.map(str::to_owned),
        }
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, a node of each class
    /// and one of none. Oracle: specification.
    #[test]
    fn a_node_is_read_from_its_properties_and_others_are_passed_over() {
        let node = Node::read(properties(&[
            ("media.class", "Stream/Output/Audio"),
            ("node.name", "player"),
            ("object.serial", "77"),
            ("priority.session", "1000"),
            ("node.autoconnect", "true"),
            ("target.object", "alsa_output.usb"),
            ("node.dont-reconnect", "1"),
            ("session.suspend-timeout-seconds", "0"),
        ]))
        .expect("a stream is read");
        assert_eq!(node.serial, Some(77));
        assert_eq!(node.priority, 1000);
        assert!(node.autoconnect);
        assert_eq!(node.wish.target.as_deref(), Some("alsa_output.usb"));
        assert!(node.wish.stays);
        assert_eq!(node.suspend_after, Some(Duration::ZERO));
        let older = Node::read(properties(&[
            ("media.class", "Audio/Sink"),
            ("node.name", "sink"),
            ("node.target", "-1"),
        ]))
        .expect("a sink is read");
        assert_eq!(older.wish.target, None, "-1 names no node");
        assert_eq!(older.priority, 0);
        assert!(!older.autoconnect);
        assert!(
            Node::read(properties(&[
                ("media.class", "Video/Source"),
                ("node.name", "camera")
            ]))
            .is_some(),
            "a camera is read"
        );
        assert_eq!(
            Node::read(properties(&[
                ("media.class", "Midi/Bridge"),
                ("node.name", "midi")
            ])),
            None
        );
        assert_eq!(
            Node::read(properties(&[("media.class", "Audio/Sink")])),
            None
        );
        assert_eq!(Node::read(properties(&[("node.name", "x")])), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-4. Technique: state transition, a node told
    /// unplugged before the daemon names it. Oracle: specification.
    #[test]
    fn a_node_told_unplugged_before_it_is_named_yields_the_default() {
        let now = Instant::now();
        let mut graph = Graph::default();
        graph.node(40, Some(sink("speakers", 1000)));
        graph.unplugged(41, true);
        graph.unplugged(42, true);
        graph.unplugged(42, false);
        graph.node(41, Some(sink("line-out", 1100)));
        assert_eq!(graph.asks(now), vec![default(Some("speakers"))]);
        graph.node(42, Some(sink("headset", 1200)));
        assert_eq!(graph.asks(now), vec![default(Some("headset"))]);
    }

    /// Verifies: REQ-MEDIAPOLICY-4. Technique: state transition, a sink coming,
    /// a second, one going. Oracle: specification.
    #[test]
    fn the_default_is_written_once_and_again_where_it_changes() {
        let now = Instant::now();
        let mut graph = Graph::default();
        assert_eq!(graph.asks(now), vec![]);
        graph.node(40, Some(sink("speakers", 1000)));
        assert_eq!(graph.asks(now), vec![default(Some("speakers"))]);
        assert_eq!(graph.asks(now), vec![]);
        graph.node(41, Some(sink("headset", 1100)));
        assert_eq!(graph.asks(now), vec![default(Some("headset"))]);
        assert!(!graph.chosen(Endpoint::Sink), "no choice named yet");
        graph.configured(Endpoint::Sink, Some("speakers".to_owned()));
        assert!(graph.chosen(Endpoint::Sink), "the choice named");
        assert!(!graph.chosen(Endpoint::Source), "for its endpoint alone");
        assert_eq!(graph.asks(now), vec![default(Some("speakers"))]);
        graph.written(Endpoint::Sink, Some("headset".to_owned()));
        assert_eq!(
            graph.asks(now),
            vec![default(Some("speakers"))],
            "another client's write is set right"
        );
        graph.configured(Endpoint::Sink, None);
        assert!(!graph.chosen(Endpoint::Sink), "the choice taken off");
        graph.unplugged(41, true);
        graph.unplugged(99, true);
        assert_eq!(graph.asks(now), vec![]);
        graph.removed(40);
        assert_eq!(graph.asks(now), vec![default(Some("headset"))]);
        graph.node(41, None);
        assert_eq!(graph.asks(now), vec![default(None)]);
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, a stereo stream to a
    /// stereo sink. Oracle: specification.
    #[test]
    fn a_stream_is_linked_channel_to_channel_once() {
        let now = Instant::now();
        let mut graph = Graph::default();
        graph.node(40, Some(sink("speakers", 1000)));
        stereo(&mut graph, 40, false, [401, 402]);
        stereo(&mut graph, 40, true, [403, 404]);
        graph.port(
            405,
            properties(&[
                ("node.id", "40"),
                ("port.direction", "out"),
                ("port.monitor", "true"),
            ]),
        );
        graph.node(50, Some(playing(None, false)));
        stereo(&mut graph, 50, true, [502, 501]);
        let asks = graph.asks(now);
        assert_eq!(
            asks,
            vec![
                default(Some("speakers")),
                link(50, 501, 40, 402),
                link(50, 502, 40, 401)
            ],
            "port 501 carries the right channel, 502 the left"
        );
        assert_eq!(graph.asks(now), vec![], "asked once");
        made(&mut graph, 60, (50, 501), (40, 402));
        made(&mut graph, 61, (50, 502), (40, 401));
        assert_eq!(graph.asks(now), vec![]);
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: state transition, a stream's
    /// ports joined crosswise to its target's, as links made before its
    /// ports were laid out anew. Oracle: specification, one link a port.
    #[test]
    fn links_that_join_other_channels_are_taken_down_once() {
        let now = Instant::now();
        let mut graph = Graph::default();
        graph.node(40, Some(sink("speakers", 1000)));
        stereo(&mut graph, 40, false, [401, 402]);
        graph.node(50, Some(playing(None, false)));
        stereo(&mut graph, 50, true, [501, 502]);
        made(&mut graph, 60, (50, 501), (40, 402));
        made(&mut graph, 61, (50, 502), (40, 401));
        assert_eq!(
            graph.asks(now),
            vec![
                default(Some("speakers")),
                Ask::Unlink(60),
                Ask::Unlink(61),
                link(50, 501, 40, 401),
                link(50, 502, 40, 402),
            ]
        );
        assert_eq!(graph.asks(now), vec![], "asked once");
        graph.removed(60);
        graph.removed(61);
        made(&mut graph, 62, (50, 501), (40, 401));
        made(&mut graph, 63, (50, 502), (40, 402));
        assert_eq!(graph.asks(now), vec![]);
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: state transition, a port gone
    /// and back. Oracle: specification.
    #[test]
    fn a_link_whose_port_went_is_asked_again_once_it_is_back() {
        let now = Instant::now();
        let mut graph = Graph::default();
        graph.node(40, Some(sink("speakers", 1000)));
        stereo(&mut graph, 40, false, [401, 402]);
        graph.node(50, Some(playing(None, false)));
        stereo(&mut graph, 50, true, [501, 502]);
        assert_eq!(graph.asks(now).len(), 3);
        graph.removed(401);
        assert_eq!(graph.asks(now), vec![]);
        stereo(&mut graph, 40, false, [401, 402]);
        assert_eq!(graph.asks(now), vec![link(50, 501, 40, 401)]);
    }

    /// Verifies: REQ-MEDIAPOLICY-5, REQ-MEDIAPOLICY-6. Technique: decision
    /// table, a stream naming a node or none, and one a client moved.
    /// Oracle: specification.
    #[test]
    fn a_stream_follows_the_default_and_the_node_it_names() {
        let now = Instant::now();
        let mut graph = Graph::default();
        graph.node(40, Some(sink("speakers", 1000)));
        stereo(&mut graph, 40, false, [401, 402]);
        graph.node(41, Some(sink("headset", 900)));
        stereo(&mut graph, 41, false, [411, 412]);
        graph.node(50, Some(playing(None, false)));
        stereo(&mut graph, 50, true, [501, 502]);
        graph.asks(now);
        made(&mut graph, 60, (50, 501), (40, 401));
        made(&mut graph, 61, (50, 502), (40, 402));
        graph.configured(Endpoint::Sink, Some("headset".to_owned()));
        assert_eq!(
            graph.asks(now),
            vec![
                default(Some("headset")),
                Ask::Unlink(60),
                Ask::Unlink(61),
                link(50, 501, 41, 411),
                link(50, 502, 41, 412),
            ]
        );
        graph.removed(60);
        graph.removed(61);
        made(&mut graph, 62, (50, 501), (41, 411));
        made(&mut graph, 63, (50, 502), (41, 412));
        graph.node(50, Some(playing(Some("speakers"), false)));
        assert_eq!(
            graph.asks(now),
            vec![
                Ask::Unlink(62),
                Ask::Unlink(63),
                link(50, 501, 40, 401),
                link(50, 502, 40, 402),
            ],
            "a stream that names a node goes there"
        );
        graph.removed(62);
        graph.removed(63);
        made(&mut graph, 64, (50, 501), (40, 401));
        made(&mut graph, 65, (50, 502), (40, 402));
        // Moved by a client through the metadata.
        graph.moved(50, Some("headset".to_owned()));
        assert_eq!(
            graph.asks(now),
            vec![
                Ask::Unlink(64),
                Ask::Unlink(65),
                link(50, 501, 41, 411),
                link(50, 502, 41, 412),
            ],
            "a stream moved goes where it was moved"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-6. Technique: decision table,
    /// `node.dont-reconnect` set and unset. Oracle: specification.
    #[test]
    fn a_stream_whose_node_went_moves_unless_it_asked_to_stay() {
        let now = Instant::now();
        for stays in [false, true] {
            let mut graph = Graph::default();
            graph.node(40, Some(sink("speakers", 1000)));
            stereo(&mut graph, 40, false, [401, 402]);
            graph.node(41, Some(sink("usb", 2000)));
            stereo(&mut graph, 41, false, [411, 412]);
            graph.node(50, Some(playing(Some("usb"), stays)));
            stereo(&mut graph, 50, true, [501, 502]);
            graph.asks(now);
            made(&mut graph, 60, (50, 501), (41, 411));
            graph.removed(41);
            graph.removed(60);
            let asks = graph.asks(now);
            let moved = asks.contains(&link(50, 501, 40, 401));
            assert_eq!(moved, !stays, "stays: {stays}");
        }
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, the capture
    /// direction. Oracle: specification.
    #[test]
    fn a_recording_stream_is_linked_from_its_source() {
        let now = Instant::now();
        let mut graph = Graph::default();
        let mut microphone = sink("microphone", 1000);
        microphone.class = "Audio/Source".to_owned();
        graph.node(30, Some(microphone));
        stereo(&mut graph, 30, true, [301, 302]);
        let mut recorder = playing(None, false);
        recorder.class = "Stream/Input/Audio".to_owned();
        graph.node(51, Some(recorder));
        stereo(&mut graph, 51, false, [511, 512]);
        assert_eq!(
            graph.asks(now),
            vec![
                Ask::Default {
                    endpoint: Endpoint::Source,
                    name: Some("microphone".to_owned())
                },
                link(30, 301, 51, 511),
                link(30, 302, 51, 512),
            ]
        );
        made(&mut graph, 70, (30, 301), (51, 511));
        made(&mut graph, 71, (30, 302), (51, 512));
        let mut headset = sink("headset", 900);
        headset.class = "Audio/Source".to_owned();
        graph.node(31, Some(headset));
        stereo(&mut graph, 31, true, [311, 312]);
        graph.moved(51, Some("headset".to_owned()));
        assert_eq!(
            graph.asks(now),
            vec![
                Ask::Unlink(70),
                Ask::Unlink(71),
                link(31, 311, 51, 511),
                link(31, 312, 51, 512),
            ],
            "moved to the source a client names, its links from the one before taken down"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-14. Technique: partition, a recording
    /// stream that asks for a sink, beside a source. Oracle: specification.
    #[test]
    fn a_stream_that_records_a_sink_is_linked_from_its_monitor() {
        let now = Instant::now();
        let mut graph = Graph::default();
        let mut microphone = sink("microphone", 2000);
        microphone.class = "Audio/Source".to_owned();
        graph.node(30, Some(microphone));
        stereo(&mut graph, 30, true, [301, 302]);
        graph.node(40, Some(sink("speakers", 1000)));
        stereo(&mut graph, 40, false, [401, 402]);
        for (id, channel) in [(403, "FL"), (404, "FR")] {
            graph.port(
                id,
                properties(&[
                    ("node.id", "40"),
                    ("port.direction", "out"),
                    ("port.monitor", "true"),
                    ("audio.channel", channel),
                    ("format.dsp", "32 bit float mono audio"),
                ]),
            );
        }
        let mut meter = playing(None, false);
        meter.class = "Stream/Input/Audio".to_owned();
        meter.wish.monitor = true;
        graph.node(51, Some(meter));
        stereo(&mut graph, 51, false, [511, 512]);
        let asks = graph.asks(now);
        assert!(asks.contains(&link(40, 403, 51, 511)), "{asks:?}");
        assert!(asks.contains(&link(40, 404, 51, 512)), "{asks:?}");
        assert!(
            !asks.iter().any(|ask| matches!(
                ask,
                Ask::Link {
                    output_node: 30,
                    ..
                }
            )),
            "not the source's: {asks:?}"
        );
    }

    /// A graph of a microphone, speakers with a monitor, a camera, a
    /// recorder, a meter of the speakers, a viewfinder, a player and a
    /// recorder stranded, each stream linked where it is to go at `now`.
    fn recording(now: Instant) -> Graph {
        let mut graph = Graph::default();
        let mut microphone = sink("microphone", 2000);
        microphone.class = "Audio/Source".to_owned();
        graph.node(30, Some(microphone));
        stereo(&mut graph, 30, true, [301, 302]);
        graph.node(40, Some(sink("speakers", 1000)));
        stereo(&mut graph, 40, false, [401, 402]);
        graph.port(
            403,
            properties(&[
                ("node.id", "40"),
                ("port.direction", "out"),
                ("port.monitor", "true"),
                ("audio.channel", "FL"),
                ("format.dsp", "32 bit float mono audio"),
            ]),
        );
        let mut recorder = playing(None, false);
        recorder.class = "Stream/Input/Audio".to_owned();
        graph.node(50, Some(recorder));
        stereo(&mut graph, 50, false, [501, 502]);
        let mut meter = playing(None, false);
        meter.class = "Stream/Input/Audio".to_owned();
        meter.wish.monitor = true;
        graph.node(51, Some(meter));
        graph.port(
            511,
            properties(&[
                ("node.id", "51"),
                ("port.direction", "in"),
                ("audio.channel", "FL"),
                ("format.dsp", "32 bit float mono audio"),
            ]),
        );
        let mut camera = sink("camera", 1000);
        camera.class = "Video/Source".to_owned();
        graph.node(60, Some(camera));
        graph.port(
            601,
            properties(&[("node.id", "60"), ("port.direction", "out")]),
        );
        let mut viewfinder = playing(None, false);
        viewfinder.class = "Stream/Input/Video".to_owned();
        graph.node(61, Some(viewfinder));
        graph.port(
            611,
            properties(&[("node.id", "61"), ("port.direction", "in")]),
        );
        graph.node(70, Some(playing(None, false)));
        stereo(&mut graph, 70, true, [701, 702]);
        // A recorder whose source went, which asked to stay unlinked then.
        let mut stranded = playing(Some("gone"), true);
        stranded.class = "Stream/Input/Audio".to_owned();
        graph.node(80, Some(stranded));
        graph.linked.insert(80, super::Linked::Stranded);
        let asks = graph.asks(now);
        assert!(asks.contains(&link(30, 301, 50, 501)), "{asks:?}");
        assert!(asks.contains(&link(40, 403, 51, 511)), "{asks:?}");
        assert!(asks.contains(&link(60, 601, 61, 611)), "{asks:?}");
        assert!(asks.contains(&link(70, 701, 40, 401)), "{asks:?}");
        for (id, output, input) in [
            (90, (30, 301), (50, 501)),
            (91, (30, 302), (50, 502)),
            (92, (40, 403), (51, 511)),
            (93, (60, 601), (61, 611)),
            (94, (70, 701), (40, 401)),
            (95, (70, 702), (40, 402)),
        ] {
            made(&mut graph, id, output, input);
        }
        assert!(graph.asks(now).is_empty(), "all linked");
        graph
    }

    /// Verifies: REQ-MEDIAPOLICY-23. Technique: state transition, a
    /// recorder of a microphone, a meter of a sink's monitor, a viewfinder,
    /// a stranded recorder and a player, the session away, a client's link
    /// made meanwhile, and the session back. Oracle: specification.
    #[test]
    fn away_from_the_screen_no_stream_that_records_is_linked_and_what_plays_plays_on() {
        let now = Instant::now();
        let mut graph = recording(now);
        // A second recorder, its links asked and not yet made.
        let mut second = playing(None, false);
        second.class = "Stream/Input/Audio".to_owned();
        graph.node(52, Some(second));
        stereo(&mut graph, 52, false, [521, 522]);
        let asks = graph.asks(now);
        assert!(asks.contains(&link(30, 301, 52, 521)), "{asks:?}");

        // Away: every link into a recording stream taken down, once; the
        // player's left.
        graph.away(true);
        let asks = graph.asks(now);
        assert_eq!(
            asks,
            [90, 91, 92, 93].map(Ask::Unlink).to_vec(),
            "the recordings cut, the player not"
        );
        assert!(graph.asks(now).is_empty(), "each asked once");
        for id in [90, 91, 92, 93] {
            graph.removed(id);
        }
        // A client links the recorder meanwhile: taken down as well, and
        // the policy links nothing into it.
        made(&mut graph, 96, (30, 301), (50, 501));
        assert_eq!(graph.asks(now), vec![Ask::Unlink(96)]);
        graph.removed(96);
        assert!(graph.asks(now).is_empty(), "nothing linked while away");

        // Back: each linked anew -- the second recorder's links asked
        // again --, the stranded one left as it is.
        graph.away(false);
        let asks = graph.asks(now);
        for wanted in [
            link(30, 301, 52, 521),
            link(30, 301, 50, 501),
            link(30, 302, 50, 502),
            link(40, 403, 51, 511),
            link(60, 601, 61, 611),
        ] {
            assert!(asks.contains(&wanted), "{wanted:?} in {asks:?}");
        }
        assert!(
            !asks
                .iter()
                .any(|ask| matches!(ask, Ask::Link { input_node: 80, .. })),
            "the stranded recorder stays so: {asks:?}"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-15. Technique: decision table, a viewfinder
    /// naming no camera, two cameras of different priority, one named, and
    /// the camera it shows gone. Oracle: specification.
    #[test]
    fn a_stream_of_video_is_linked_from_its_camera() {
        let now = Instant::now();
        let mut graph = Graph::default();
        let mut front = sink("front", 1000);
        front.class = "Video/Source".to_owned();
        graph.node(30, Some(front));
        graph.port(
            301,
            properties(&[("node.id", "30"), ("port.direction", "out")]),
        );
        let mut rear = sink("rear", 900);
        rear.class = "Video/Source".to_owned();
        graph.node(31, Some(rear));
        graph.port(
            311,
            properties(&[("node.id", "31"), ("port.direction", "out")]),
        );
        let mut viewfinder = playing(None, false);
        viewfinder.class = "Stream/Input/Video".to_owned();
        graph.node(50, Some(viewfinder.clone()));
        graph.port(
            501,
            properties(&[("node.id", "50"), ("port.direction", "in")]),
        );
        assert_eq!(
            graph.asks(now),
            vec![link(30, 301, 50, 501)],
            "the camera of the highest priority"
        );
        made(&mut graph, 60, (30, 301), (50, 501));
        viewfinder.wish.target = Some("rear".to_owned());
        graph.node(50, Some(viewfinder));
        assert_eq!(
            graph.asks(now),
            vec![Ask::Unlink(60), link(31, 311, 50, 501)],
            "the camera it names"
        );
        graph.removed(60);
        made(&mut graph, 61, (31, 311), (50, 501));
        graph.removed(31);
        graph.removed(61);
        assert_eq!(
            graph.asks(now),
            vec![link(30, 301, 50, 501)],
            "the camera left when its own goes"
        );
        made(&mut graph, 62, (30, 301), (50, 501));
        graph.moved(50, Some("front".to_owned()));
        assert_eq!(graph.asks(now), vec![], "moved where it is");
        graph.moved(50, None);
        assert_eq!(graph.asks(now), vec![], "given back to its own wish");
        graph.removed(30);
        graph.removed(62);
        assert_eq!(graph.asks(now), vec![], "no camera left to link it from");
    }

    /// Verifies: REQ-MEDIAPOLICY-15, REQ-MEDIAPOLICY-6. Technique: state
    /// transition, a viewfinder that asks to stay with its camera, the
    /// camera gone. Oracle: specification.
    #[test]
    fn a_stream_of_video_that_stays_is_left_unlinked_when_its_camera_goes() {
        let now = Instant::now();
        let mut graph = Graph::default();
        for (id, name) in [(30, "front"), (31, "rear")] {
            let mut camera = sink(name, 1000);
            camera.class = "Video/Source".to_owned();
            graph.node(id, Some(camera));
            graph.port(
                id * 10 + 1,
                properties(&[
                    ("node.id", id.to_string().as_str()),
                    ("port.direction", "out"),
                ]),
            );
        }
        let mut viewfinder = playing(Some("rear"), true);
        viewfinder.class = "Stream/Input/Video".to_owned();
        graph.node(50, Some(viewfinder));
        graph.port(
            501,
            properties(&[("node.id", "50"), ("port.direction", "in")]),
        );
        assert_eq!(graph.asks(now), vec![link(31, 311, 50, 501)]);
        made(&mut graph, 60, (31, 311), (50, 501));
        graph.removed(31);
        graph.removed(60);
        assert_eq!(
            graph.asks(now),
            vec![],
            "stranded: never linked from another camera"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, `stream.dont-remix`
    /// set and unset. Oracle: specification.
    #[test]
    fn a_stream_is_laid_out_in_its_target_s_channels_once_unless_it_keeps_its_own() {
        let now = Instant::now();
        let mut graph = Graph::default();
        let mut speakers = sink("speakers", 1000);
        speakers.positions = Some("[ FL, FR ]".to_owned());
        graph.node(40, Some(speakers));
        graph.node(50, Some(playing(None, false)));
        let mut own = playing(None, false);
        own.own_channels = true;
        graph.node(51, Some(own));
        assert_eq!(
            graph.asks(now),
            vec![
                default(Some("speakers")),
                Ask::Layout {
                    stream: 50,
                    output: true,
                    positions: "[ FL, FR ]".to_owned()
                },
            ]
        );
        assert_eq!(graph.asks(now), vec![], "laid out once");
        stereo(&mut graph, 40, false, [401, 402]);
        graph.port(
            501,
            properties(&[
                ("node.id", "50"),
                ("port.direction", "out"),
                ("audio.channel", "MONO"),
            ]),
        );
        assert_eq!(
            graph.asks(now),
            vec![],
            "a stream not yet laid out is not linked"
        );
        stereo(&mut graph, 50, true, [501, 502]);
        assert_eq!(
            graph.asks(now),
            vec![link(50, 501, 40, 401), link(50, 502, 40, 402)]
        );
        let mut surround = sink("speakers", 1000);
        surround.positions = Some("[ FL, FR, FC, LFE, RL, RR ]".to_owned());
        graph.node(40, Some(surround));
        assert_eq!(
            graph.asks(now),
            vec![Ask::Layout {
                stream: 50,
                output: true,
                positions: "[ FL, FR, FC, LFE, RL, RR ]".to_owned()
            }],
            "laid out again in a target's new channels"
        );
        graph.removed(50);
        graph.node(50, Some(playing(None, false)));
        assert_eq!(graph.asks(now).len(), 1, "a stream anew is laid out anew");
    }

    /// Verifies: REQ-MEDIAPOLICY-7, REQ-MEDIAPOLICY-18. Technique: state
    /// transition, running, idle, due, closed and gone. Oracle:
    /// specification.
    #[test]
    fn an_idle_sink_is_suspended_after_its_timeout() {
        let start = Instant::now();
        let mut graph = Graph::default();
        graph.node(40, Some(sink("speakers", 1000)));
        graph.asks(start);
        graph.state(40, Running::Idle, start);
        graph.state(99, Running::Idle, start);
        graph.node(50, Some(playing(None, false)));
        graph.state(50, Running::Idle, start);
        assert_eq!(
            graph.next(),
            Some(start + idle::TIMEOUT),
            "streams are not suspended"
        );
        assert_eq!(graph.asks(start), vec![]);
        assert_eq!(graph.asks(start + idle::TIMEOUT), vec![Ask::Suspend(40)]);
        assert!(!graph.closed(40), "idle, its device open");
        graph.state(40, Running::Running, start);
        graph.state(40, Running::Closed, start);
        assert_eq!(graph.next(), None);
        assert!(graph.closed(40), "suspended, its device closed");
        assert!(
            !graph.closed(99),
            "a node not of the graph is known closed never"
        );
        graph.state(40, Running::Running, start);
        assert!(!graph.closed(40), "running again, opened");
        graph.state(40, Running::Closed, start);
        graph.removed(40);
        assert!(!graph.closed(40), "gone, nothing is known of it");
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, the invalid class of
    /// a port or link the daemon names incompletely. Oracle: specification.
    #[test]
    fn ports_and_links_without_their_properties_are_passed_over() {
        let mut graph = Graph::default();
        graph.port(
            1,
            properties(&[("node.id", "x"), ("port.direction", "out")]),
        );
        graph.port(
            2,
            properties(&[("node.id", "4"), ("port.direction", "sideways")]),
        );
        graph.link(3, properties(&[("link.output.node", "4")]));
        assert!(graph.ports.is_empty());
        assert!(graph.links.is_empty());
    }

    /// One thing the daemon may say, for the model.
    #[derive(Debug, Clone)]
    enum Said {
        Sink(u8, i32),
        Stream(u8, Option<u8>, bool),
        Gone(u8),
        Chosen(Option<u8>),
    }

    fn said() -> impl Strategy<Value = Said> {
        prop_oneof![
            (0..4_u8, 0..3_i32).prop_map(|(id, priority)| Said::Sink(id, priority)),
            (4..8_u8, proptest::option::of(0..4_u8), any::<bool>())
                .prop_map(|(id, target, stays)| Said::Stream(id, target, stays)),
            (0..8_u8).prop_map(Said::Gone),
            proptest::option::of(0..4_u8).prop_map(Said::Chosen),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-4, REQ-MEDIAPOLICY-5, REQ-MEDIAPOLICY-6.
        /// Technique: property, any course of nodes coming and going. Oracle:
        /// specification, a model of the requirements.
        /// After any course of nodes coming and going, the default written
        /// is the model's: the chosen sink while it is there, else the one
        /// of highest priority, the oldest among equals; and every stream
        /// that may go somewhere is linked to a sink that is there.
        #[test]
        fn the_default_and_every_stream_s_place_follow_the_model(
            course in proptest::collection::vec(said(), 0..40),
        ) {
            let now = Instant::now();
            let mut graph = Graph::default();
            let mut sinks: BTreeMap<u32, i32> = BTreeMap::new();
            let mut chosen: Option<u32> = None;
            for step in course {
                match step {
                    Said::Sink(id, priority) => {
                        let id = u32::from(id);
                        sinks.insert(id, priority);
                        graph.node(id, Some(sink(&format!("sink{id}"), priority)));
                        stereo(&mut graph, id, false, [1000 + id * 10 + 1, 1000 + id * 10 + 2]);
                    }
                    Said::Stream(id, target, stays) => {
                        let id = u32::from(id);
                        let name = target.map(|target| format!("sink{target}"));
                        graph.node(id, Some(playing(name.as_deref(), stays)));
                        stereo(&mut graph, id, true, [1000 + id * 10 + 1, 1000 + id * 10 + 2]);
                    }
                    Said::Gone(id) => {
                        let id = u32::from(id);
                        sinks.remove(&id);
                        graph.removed(id);
                        graph.removed(1000 + id * 10 + 1);
                        graph.removed(1000 + id * 10 + 2);
                    }
                    Said::Chosen(name) => {
                        chosen = name.map(u32::from);
                        graph.configured(Endpoint::Sink, name.map(|name| format!("sink{name}")));
                    }
                }
                for ask in graph.asks(now) {
                    if let Ask::Link { output_node, input_node, .. } = ask {
                        prop_assert!(sinks.contains_key(&input_node));
                        prop_assert!(output_node >= 4);
                    }
                }
                let model = chosen
                    .filter(|chosen| sinks.contains_key(chosen))
                    .or_else(|| {
                        sinks
                            .iter()
                            .max_by_key(|(id, priority)| (**priority, std::cmp::Reverse(**id)))
                            .map(|(id, _)| *id)
                    });
                prop_assert_eq!(graph.default_of(Endpoint::Sink), model);
                let written = graph.written.get(&Endpoint::Sink).cloned();
                prop_assert_eq!(written, model.map(|id| format!("sink{id}")));
            }
        }
    }
}
