// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/wayland/meta-wayland-tablet-seat.c`,
//! `src/wayland/meta-wayland-tablet-tool.c`; read in behaviour and written anew, no code of
//! Mutter's.
//!
//! Drawing tablets (roadmap M22.155): tablet-v2's global, each tablet and
//! pad plugged handed to the clients, each tool as it is first seen, and
//! where each tool's frames go -- Mutter's `MetaWaylandTabletSeat`.
//!
//! - **A tool's focus** is the surface under it, held while its tip or a
//!   button is down as a button's press holds the pointer's -- a stroke
//!   ends where its surface goes, and the tool presses anew only as its
//!   tip goes down again --, of the client holding a
//!   popup's grab alone while one is held, the protected dialog's question
//!   alone while one shows: a client that took the tool through tablet-v2
//!   ([`TabletState::takes_tool`]) hears it there, its tip, its axes the
//!   tool has, and its buttons; a client that did not -- one that binds no
//!   tablet seat -- hears the pointer instead, the tip pressing the left
//!   button and the stylus's buttons the middle and the right ones
//!   ([`crate::input::tablet::pointer_button`], decision 0116's choice).
//!   Mutter's tool handler ends an event only where a client of the tool
//!   has the focus (`meta-wayland-tablet-tool.c`), so that for any other
//!   it goes on as the pointer's.
//! - **The first tip down** does what a first touch does: the window under
//!   it focused and raised, a popup's grab ended where it is outside the
//!   grabbing client, the overview's own answered, nothing outside the
//!   question.
//! - **The pointer's cursor follows the tool**, wherever it goes: it shows
//!   where the tool is. While a client hears a tool through tablet-v2, the
//!   pointer is nobody's -- its cursor moves alone, no client told of it --,
//!   as a tool's events in Mutter are no pointer's for a client that takes
//!   them; the pointer's focus is the surface under it again as the tool
//!   leaves that client. A tool's focus counts as the pointer's for what a
//!   press grants ([`Desktop::has_focus`]). Where Mutter departs: it draws
//!   a cursor of each tool's own, which its client sets
//!   ([`TabletHandler::tool_cursor`]); here the client's request is taken
//!   and the pointer's own cursor is shown, the theme's.
//! - **A pad's focus** is the keyboard's, as Mutter has it.
//! - The session locking, a question shown and the session leaving the
//!   front take every tool from its client, as they cancel a touch screen's
//!   points, its buttons released before it leaves; a tool heard through
//!   the pointer keeps what the pointer keeps of it.

use atomos_wayland::seat::CursorImage;
use atomos_wayland::tablet::{
    Axes, Control, PadId, PadInfo, TabletHandler, TabletId, TabletState, ToolId, ToolInfo,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Resource as _;

use super::responsiveness::Awaited;
use super::{Desktop, Press};
use crate::input::tablet::{BTN_LEFT, Plugged, ToolAxes, ToolFrame, ToolSeen, pointer_button};

/// A tablet or a pad, as tablet-v2's state names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Device {
    /// A tablet.
    Tablet(TabletId),
    /// A pad.
    Pad(PadId),
}

/// Who hears a tool.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Over {
    /// Nobody: it is away from the tablet, or over nothing that takes it.
    Nothing,
    /// The client of this surface, through tablet-v2.
    Client(WlSurface),
    /// The pointer's focus, through the pointer.
    Pointer,
}

/// A tool seen.
#[derive(Debug)]
struct Tool {
    /// The reader's number of it.
    number: u32,
    id: ToolId,
    /// The reader's number of its tablet.
    tablet: u32,
    /// Its tablet, as tablet-v2's state names it.
    tablet_id: TabletId,
    axes: ToolAxes,
    over: Over,
    /// Whether its tip is down, as its hearer was told.
    tip: bool,
    /// Its buttons held, as its hearer was told.
    buttons: Vec<u32>,
}

impl Tool {
    /// Whether its tip or a button is held: its hearer kept until all are
    /// let go, as a button's press holds the pointer's focus.
    const fn holds(&self) -> bool {
        self.tip || !self.buttons.is_empty()
    }
}

/// Whom a tool's frame is told to.
enum Route {
    /// The client of this surface, at this place on it, through tablet-v2.
    Client(WlSurface, f64, f64),
    /// The pointer's focus, through the pointer.
    Pointer,
}

/// tablet-v2's state, and the devices and tools it was told of.
#[derive(Debug)]
pub(super) struct Tablets {
    /// Its global made after every other ([`Desktop::new`]).
    state: TabletState,
    devices: Vec<(u32, Device)>,
    tools: Vec<Tool>,
}

impl Tablets {
    /// The tablets of `state`, none plugged yet.
    pub(super) const fn new(state: TabletState) -> Self {
        Self {
            state,
            devices: Vec::new(),
            tools: Vec::new(),
        }
    }

    /// The tablet the reader numbers `device`.
    fn tablet(&self, device: u32) -> Option<TabletId> {
        self.devices.iter().find_map(|(number, known)| match known {
            Device::Tablet(id) if *number == device => Some(*id),
            _ => None,
        })
    }

    /// The pad the reader numbers `device`.
    fn pad(&self, device: u32) -> Option<PadId> {
        self.devices.iter().find_map(|(number, known)| match known {
            Device::Pad(id) if *number == device => Some(*id),
            _ => None,
        })
    }

    /// The place of the tool the reader numbers `number`.
    fn tool(&self, number: u32) -> Option<usize> {
        self.tools.iter().position(|tool| tool.number == number)
    }

    /// Whether a client hears a tool through tablet-v2: the pointer is
    /// then nobody's.
    pub(super) fn heard_by_a_client(&self) -> bool {
        self.tools
            .iter()
            .any(|tool| matches!(tool.over, Over::Client(_)))
    }

    /// Whether `client` hears a tool through tablet-v2.
    pub(super) fn heard_by(&self, client: &ClientId) -> bool {
        self.tools.iter().any(|tool| {
            matches!(&tool.over, Over::Client(surface)
                if surface.client().is_some_and(|its| its.id() == *client))
        })
    }
}

/// The axes of `frame` tablet-v2 tells, at `position` on the focused
/// surface: each the tool has, its wheel where it turned.
fn axes(has: ToolAxes, frame: &ToolFrame, position: (f64, f64)) -> Axes {
    Axes {
        position: Some(position),
        pressure: has.pressure.then_some(u32::from(frame.pressure)),
        distance: has.distance.then_some(u32::from(frame.distance)),
        tilt: has
            .tilt
            .then_some((f64::from(frame.tilt.0), f64::from(frame.tilt.1))),
        rotation: has.rotation.then_some(f64::from(frame.rotation)),
        slider: has.slider.then_some(frame.slider),
        wheel: (has.wheel && (frame.clicks != 0 || frame.wheel != 0.0))
            .then_some((f64::from(frame.wheel), i32::from(frame.clicks))),
    }
}

impl Desktop {
    /// A tablet or a pad plugged, described: handed to every client's
    /// tablet seat; a pad entered where the keyboard is.
    pub fn tablet_plugged(&mut self, plugged: Plugged) {
        let focus = self.seat.keyboard_focus();
        let state = &self.tablets.state;
        let device = match plugged {
            Plugged::Tablet { device, info } => {
                (device, Device::Tablet(state.add_tablet::<Self>(info)))
            }
            Plugged::Pad {
                device,
                tablet,
                path,
                buttons,
                groups,
            } => {
                let Some(tablet) = self.tablets.tablet(tablet) else {
                    return;
                };
                let pad = state.add_pad::<Self>(PadInfo {
                    tablet,
                    path,
                    buttons,
                    groups,
                });
                state.pad_focus(pad, focus.as_ref());
                (device, Device::Pad(pad))
            }
        };
        self.tablets.devices.push(device);
    }

    /// A tablet or a pad unplugged: a tablet's tools leave with it.
    pub fn tablet_gone(&mut self, device: u32) {
        let Some(at) = self
            .tablets
            .devices
            .iter()
            .position(|(number, _)| *number == device)
        else {
            return;
        };
        let (_, gone) = self.tablets.devices.remove(at);
        while let Some(index) = self
            .tablets
            .tools
            .iter()
            .position(|tool| tool.tablet == device)
        {
            self.tool_leaves(index, 0);
            let tool = self.tablets.tools.remove(index);
            self.tablets.state.remove_tool(tool.id);
        }
        match gone {
            Device::Tablet(tablet) => self.tablets.state.remove_tablet(tablet),
            Device::Pad(pad) => self.tablets.state.remove_pad(pad),
        }
    }

    /// A tool first seen over a tablet, numbered `number`: handed to every
    /// client's tablet seat.
    pub fn tool_seen(&mut self, number: u32, seen: ToolSeen) {
        let Some(tablet_id) = self.tablets.tablet(seen.tablet) else {
            return;
        };
        if self.tablets.tool(number).is_some() {
            return;
        }
        let id = self.tablets.state.add_tool::<Self>(ToolInfo {
            kind: seen.kind,
            serial: seen.serial,
            wacom_id: seen.wacom_id,
            capabilities: seen.axes.capabilities(),
        });
        self.tablets.tools.push(Tool {
            number,
            id,
            tablet: seen.tablet,
            tablet_id,
            axes: seen.axes,
            over: Over::Nothing,
            tip: false,
            buttons: Vec::new(),
        });
    }

    /// A frame of the tool numbered `number` at `time`: told to whom hears
    /// it -- while its tip or a button is held, whom it pressed; else whom
    /// it is over now.
    pub fn tool_frame(&mut self, time: u32, number: u32, frame: &ToolFrame) {
        let Some(index) = self.tablets.tool(number) else {
            return;
        };
        if frame.proximity == Some(false) || self.away {
            self.tool_leaves(index, time);
            self.repick_if_stale(time);
            return;
        }
        let (x, y) = (frame.x, frame.y);
        // The pointer's cursor follows the tool, wherever it goes.
        let moved = self.cursor_to(x, y);
        let tool = &self.tablets.tools[index];
        let (id, has, tablet) = (tool.id, tool.axes, tool.tablet_id);
        // A change of the tip alone.
        let mut tip = frame.tip.filter(|down| *down != tool.tip);
        let route = match (tool.over.clone(), tool.holds()) {
            // Held by the pointer, which holds its own focus.
            (Over::Pointer, true) => Route::Pointer,
            (Over::Client(surface), true) => {
                if let Some(at) = self.origin_of(&surface) {
                    Route::Client(surface, x - f64::from(at.x), y - f64::from(at.y))
                } else {
                    // The surface it pressed is gone: what it held ends
                    // there, and only a new down presses anew.
                    self.tool_leaves(index, time);
                    tip = frame.tip.filter(|down| *down);
                    self.tool_route(id, &mut tip, x, y)
                }
            }
            _ => self.tool_route(id, &mut tip, x, y),
        };
        let over = match &route {
            Route::Client(surface, ..) => Over::Client(surface.clone()),
            Route::Pointer => Over::Pointer,
        };
        let was = std::mem::replace(&mut self.tablets.tools[index].over, over);
        if matches!(was, Over::Client(_)) != matches!(route, Route::Client(..)) {
            // A client hears the tool through tablet-v2 now, or no longer:
            // who hears the pointer changed.
            self.pointer.stale = true;
        }
        // Its client left before the pointer enters a surface: no client
        // hears both at once.
        if matches!((&was, &route), (Over::Client(_), Route::Pointer)) {
            self.tablets.state.tool_focus(id, None, time);
        }
        // The pointer follows the tool: its focus is the surface under it --
        // of the client holding a popup's grab alone, of the question alone
        // while one shows --, nobody's where a client hears the tool.
        if moved {
            self.pointer_follows(time);
        } else {
            self.repick_if_stale(time);
        }
        match route {
            Route::Client(surface, local_x, local_y) => {
                let state = &self.tablets.state;
                state.tool_focus(id, Some((tablet, &surface)), time);
                let told =
                    state.tool_frame(id, time, &axes(has, frame, (local_x, local_y)), tip, &[]);
                if let (Some(true), Some(serial), Some(client)) = (tip, told, surface.client()) {
                    self.tool_pressed(serial, client.id());
                }
            }
            Route::Pointer => {
                if let Some(down) = tip {
                    self.press(time, BTN_LEFT, down, false);
                }
            }
        }
        if let Some(down) = tip {
            self.tablets.tools[index].tip = down;
        }
    }

    /// Whom the tool `id`, holding nothing, at `x`, `y`, is told to: the
    /// surface the pointer's focus would be there, through tablet-v2 where
    /// its client took the tool. Its tip going down -- `tip` -- does what a
    /// first touch does, and is no client's where the compositor took it.
    fn tool_route(&mut self, id: ToolId, tip: &mut Option<bool>, x: f64, y: f64) -> Route {
        let target = self.target();
        if *tip == Some(true) && self.first_touch(x, y) {
            // The compositor's own: its up is no client's either.
            *tip = None;
        }
        match target {
            Some((surface, local_x, local_y)) if self.tablets.state.takes_tool(id, &surface) => {
                Route::Client(surface, local_x, local_y)
            }
            _ => Route::Pointer,
        }
    }

    /// A tool's tip or button pressed on a surface of `client`, told with
    /// `serial`: what a popup's grab may name, judged by the tool's focus,
    /// which counts as the pointer's. A window's move asks for a pointer's
    /// button held, as Mutter's does: a tool heard through tablet-v2 moves
    /// no window.
    fn tool_pressed(&mut self, serial: atomos_wayland::serial::Serial, client: ClientId) {
        self.want_answer(client.clone(), Awaited::Press);
        self.pressed = Some(Press {
            serial,
            released: None,
            client,
            button: true,
        });
    }

    /// The tool at `index` left: what it held let go where its hearer was
    /// told of it -- its buttons before it leaves a client, as tablet-v2
    /// asks --, and its client told it left.
    fn tool_leaves(&mut self, index: usize, time: u32) {
        let tool = &mut self.tablets.tools[index];
        let (id, over, tip) = (tool.id, tool.over.clone(), tool.tip);
        let buttons = std::mem::take(&mut tool.buttons);
        tool.over = Over::Nothing;
        tool.tip = false;
        match over {
            Over::Client(_) => {
                // The pointer is somebody's again.
                self.pointer.stale = true;
                if !buttons.is_empty() {
                    let released: Vec<(u32, bool)> =
                        buttons.iter().map(|button| (*button, false)).collect();
                    let _ =
                        self.tablets
                            .state
                            .tool_frame(id, time, &Axes::default(), None, &released);
                }
                self.tablets.state.tool_focus(id, None, time);
            }
            Over::Pointer => {
                let held = tip.then_some(BTN_LEFT).into_iter();
                for button in held.chain(buttons.into_iter().map(pointer_button)) {
                    self.press(time, button, false, false);
                }
            }
            Over::Nothing => {}
        }
    }

    /// Every tool taken from its client: the session locked, a question
    /// shown, or the session left the front. A tool heard through the
    /// pointer keeps what the pointer still holds of it -- a lock and a
    /// question keep the buttons held, reaching no one, until they are
    /// let go --, and lets go of what the pointer let go.
    pub(super) fn tools_leave(&mut self) {
        for index in 0..self.tablets.tools.len() {
            let tool = &mut self.tablets.tools[index];
            if tool.over == Over::Pointer {
                let held = &self.pointer.buttons;
                tool.tip &= held.contains(&BTN_LEFT);
                tool.buttons
                    .retain(|button| held.contains(&pointer_button(*button)));
                if tool.holds() {
                    continue;
                }
            }
            self.tool_leaves(index, 0);
        }
    }

    /// A button of the tool numbered `number` pressed or released at
    /// `time`: told to whom hears the tool, a release only where its press
    /// was.
    pub fn tool_button(&mut self, time: u32, number: u32, button: u32, pressed: bool) {
        let Some(index) = self.tablets.tool(number) else {
            return;
        };
        let tool = &mut self.tablets.tools[index];
        let at = tool.buttons.iter().position(|held| *held == button);
        match (pressed, at) {
            (true, None) if tool.over != Over::Nothing => tool.buttons.push(button),
            (false, Some(at)) => {
                tool.buttons.swap_remove(at);
            }
            // Told to nobody: a press of nothing that hears it, or a
            // release whose press its hearer was not told of.
            _ => return,
        }
        let id = tool.id;
        // A tool that hears a button is over something: a client, or the
        // pointer.
        if let Over::Client(surface) = tool.over.clone() {
            let told = self.tablets.state.tool_frame(
                id,
                time,
                &Axes::default(),
                None,
                &[(button, pressed)],
            );
            if let (true, Some(serial), Some(client)) = (pressed, told, surface.client()) {
                self.tool_pressed(serial, client.id());
            }
        } else {
            self.press(time, pointer_button(button), pressed, false);
        }
    }

    /// The pads follow the keyboard to `target`.
    pub(super) fn pads_follow(&self, target: Option<&WlSurface>) {
        for (_, device) in &self.tablets.devices {
            if let Device::Pad(pad) = device {
                self.tablets.state.pad_focus(*pad, target);
            }
        }
    }

    /// A button of the pad numbered `pad` pressed or released at `time`:
    /// told to the client with the keyboard.
    pub fn pad_button(&self, time: u32, pad: u32, button: u32, pressed: bool) {
        if let Some(pad) = self.tablets.pad(pad) {
            self.tablets.state.pad_button(pad, time, button, pressed);
        }
    }

    /// A ring, strip or dial of the pad numbered `pad` moved at `time`:
    /// told to the client with the keyboard.
    pub fn pad_control(&self, time: u32, pad: u32, control: Control) {
        if let Some(pad) = self.tablets.pad(pad) {
            self.tablets.state.pad_control(pad, time, control);
        }
    }

    /// A group of the pad numbered `pad` switched to `mode` at `time`: told
    /// to the client with the keyboard.
    pub fn pad_mode(&self, time: u32, pad: u32, group: u32, mode: u32) {
        if let (Some(pad), Ok(group)) = (self.tablets.pad(pad), usize::try_from(group)) {
            self.tablets.state.pad_mode(pad, group, time, mode);
        }
    }
}

impl TabletHandler for Desktop {
    /// Taken and not shown: the pointer's cursor shows where the tool is
    /// (the module's departure from Mutter).
    fn tool_cursor(&mut self, _tool: ToolId, _image: CursorImage) {}
}
