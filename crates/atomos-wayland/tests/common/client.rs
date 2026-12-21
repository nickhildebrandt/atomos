// SPDX-License-Identifier: Apache-2.0

//! The client's side of a test: what it heard from the compositor, each
//! event kept in the order it came.

use wayland_client::backend::ObjectId;
use wayland_client::protocol::wl_buffer::{self, WlBuffer};
use wayland_client::protocol::wl_callback::{self, WlCallback};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_data_device::WlDataDevice;
use wayland_client::protocol::wl_data_device_manager::WlDataDeviceManager;
use wayland_client::protocol::wl_data_source::WlDataSource;
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_region::WlRegion;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_seat::{self, WlSeat};
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_subcompositor::WlSubcompositor;
use wayland_client::protocol::wl_subsurface::WlSubsurface;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::protocol::wl_touch::WlTouch;
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, WEnum};
use wayland_protocols::wp::fractional_scale::v1::client::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1;
use wayland_protocols::wp::fractional_scale::v1::client::wp_fractional_scale_v1::{
    self, WpFractionalScaleV1,
};
use wayland_protocols::wp::presentation_time::client::wp_presentation::{self, WpPresentation};
use wayland_protocols::wp::presentation_time::client::wp_presentation_feedback::{
    self, WpPresentationFeedback,
};
use wayland_protocols::wp::viewporter::client::wp_viewport::WpViewport;
use wayland_protocols::wp::viewporter::client::wp_viewporter::WpViewporter;
use wayland_protocols::xdg::activation::v1::client::xdg_activation_token_v1::{
    self, XdgActivationTokenV1,
};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;
use wayland_protocols::xdg::shell::client::xdg_popup::{self, XdgPopup};
use wayland_protocols::xdg::shell::client::xdg_positioner::XdgPositioner;
use wayland_protocols::xdg::shell::client::xdg_surface::{self, XdgSurface};
use wayland_protocols::xdg::shell::client::xdg_toplevel::{self, XdgToplevel};
use wayland_protocols::xdg::shell::client::xdg_wm_base::{self, XdgWmBase};
use wayland_protocols_wlr::layer_shell::v1::client::zwlr_layer_shell_v1::ZwlrLayerShellV1;
use wayland_protocols_wlr::layer_shell::v1::client::zwlr_layer_surface_v1::{
    self, ZwlrLayerSurfaceV1,
};

/// A global the registry announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Global {
    pub(crate) name: u32,
    pub(crate) interface: String,
    pub(crate) version: u32,
}

/// An event the client heard, with the object it came to.
#[derive(Debug)]
pub(crate) enum Event {
    /// Any of `ext_session_lock_v1`'s.
    Lock(
        ObjectId,
        wayland_protocols::ext::session_lock::v1::client::ext_session_lock_v1::Event,
    ),
    /// Any of `ext_session_lock_surface_v1`'s.
    LockSurface(
        ObjectId,
        wayland_protocols::ext::session_lock::v1::client::ext_session_lock_surface_v1::Event,
    ),
    /// Any of `zwlr_layer_surface_v1`'s.
    LayerSurface(ObjectId, zwlr_layer_surface_v1::Event),
    /// `wl_shm.format`.
    Format(WEnum<wl_shm::Format>),
    /// `wl_callback.done`, with its data.
    Done(ObjectId, u32),
    /// `wl_buffer.release`.
    Release(ObjectId),
    /// Any of `wl_output`'s.
    Output(ObjectId, wl_output::Event),
    /// `xdg_wm_base.ping`, with its serial.
    Ping(u32),
    /// `xdg_surface.configure`, with its serial.
    Configure(ObjectId, u32),
    /// Any of `xdg_toplevel`'s.
    Toplevel(ObjectId, xdg_toplevel::Event),
    /// Any of `xdg_popup`'s.
    Popup(ObjectId, xdg_popup::Event),
    /// Any of `wl_seat`'s.
    Seat(ObjectId, wl_seat::Event),
    /// Any of `wl_keyboard`'s.
    Keyboard(ObjectId, wl_keyboard::Event),
    /// Any of `wl_pointer`'s.
    Pointer(ObjectId, wl_pointer::Event),
    /// `wp_presentation.clock_id`.
    ClockId(u32),
    /// Any of `wp_presentation_feedback`'s.
    Feedback(ObjectId, wp_presentation_feedback::Event),
    /// `wp_fractional_scale_v1.preferred_scale`.
    PreferredScale(ObjectId, u32),
    /// `xdg_activation_token_v1.done`, with its token.
    ActivationToken(ObjectId, String),
}

/// The client's state: the globals it was told of and the events it heard.
#[derive(Debug, Default)]
pub(crate) struct Heard {
    pub(crate) globals: Vec<Global>,
    pub(crate) events: Vec<Event>,
}

impl Dispatch<WlRegistry, ()> for Heard {
    fn event(
        state: &mut Self,
        _registry: &WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push(Global {
                name,
                interface,
                version,
            });
        }
    }
}

impl Dispatch<WlShm, ()> for Heard {
    fn event(
        state: &mut Self,
        _shm: &WlShm,
        event: wl_shm::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let wl_shm::Event::Format { format } = event {
            state.events.push(Event::Format(format));
        }
    }
}

impl Dispatch<WlCallback, ()> for Heard {
    fn event(
        state: &mut Self,
        callback: &WlCallback,
        event: wl_callback::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { callback_data } = event {
            state.events.push(Event::Done(callback.id(), callback_data));
        }
    }
}

impl Dispatch<WlBuffer, ()> for Heard {
    fn event(
        state: &mut Self,
        buffer: &WlBuffer,
        _event: wl_buffer::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Release(buffer.id()));
    }
}

impl Dispatch<WlOutput, ()> for Heard {
    fn event(
        state: &mut Self,
        output: &WlOutput,
        event: wl_output::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Output(output.id(), event));
    }
}

impl Dispatch<XdgWmBase, ()> for Heard {
    fn event(
        state: &mut Self,
        _wm_base: &XdgWmBase,
        event: xdg_wm_base::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let xdg_wm_base::Event::Ping { serial } = event {
            state.events.push(Event::Ping(serial));
        }
    }
}

impl Dispatch<XdgSurface, ()> for Heard {
    fn event(
        state: &mut Self,
        xdg_surface: &XdgSurface,
        event: xdg_surface::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            state
                .events
                .push(Event::Configure(xdg_surface.id(), serial));
        }
    }
}

impl Dispatch<XdgToplevel, ()> for Heard {
    fn event(
        state: &mut Self,
        toplevel: &XdgToplevel,
        event: xdg_toplevel::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Toplevel(toplevel.id(), event));
    }
}

impl Dispatch<XdgPopup, ()> for Heard {
    fn event(
        state: &mut Self,
        popup: &XdgPopup,
        event: xdg_popup::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Popup(popup.id(), event));
    }
}

wayland_client::delegate_noop!(Heard: WlCompositor);
wayland_client::delegate_noop!(Heard: WlSubcompositor);
wayland_client::delegate_noop!(Heard: WlSubsurface);
wayland_client::delegate_noop!(Heard: WlRegion);
wayland_client::delegate_noop!(Heard: WlShmPool);
wayland_client::delegate_noop!(Heard: XdgPositioner);
wayland_client::delegate_noop!(Heard: ignore WlSurface);
wayland_client::delegate_noop!(Heard: ignore WlTouch);

impl Dispatch<WlSeat, ()> for Heard {
    fn event(
        state: &mut Self,
        seat: &WlSeat,
        event: wl_seat::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Seat(seat.id(), event));
    }
}

impl Dispatch<WlKeyboard, ()> for Heard {
    fn event(
        state: &mut Self,
        keyboard: &WlKeyboard,
        event: wl_keyboard::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Keyboard(keyboard.id(), event));
    }
}

impl Dispatch<WlPointer, ()> for Heard {
    fn event(
        state: &mut Self,
        pointer: &WlPointer,
        event: wl_pointer::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Pointer(pointer.id(), event));
    }
}
wayland_client::delegate_noop!(Heard: WlDataDeviceManager);
wayland_client::delegate_noop!(Heard: ignore WlDataSource);
wayland_client::delegate_noop!(Heard: ignore WlDataDevice);

impl Dispatch<XdgActivationTokenV1, ()> for Heard {
    fn event(
        state: &mut Self,
        token: &XdgActivationTokenV1,
        event: xdg_activation_token_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let xdg_activation_token_v1::Event::Done { token: text } = event {
            state.events.push(Event::ActivationToken(token.id(), text));
        }
    }
}

wayland_client::delegate_noop!(Heard: ignore XdgActivationV1);

impl Dispatch<WpPresentation, ()> for Heard {
    fn event(
        state: &mut Self,
        _presentation: &WpPresentation,
        event: wp_presentation::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let wp_presentation::Event::ClockId { clk_id } = event {
            state.events.push(Event::ClockId(clk_id));
        }
    }
}

impl Dispatch<WpPresentationFeedback, ()> for Heard {
    fn event(
        state: &mut Self,
        feedback: &WpPresentationFeedback,
        event: wp_presentation_feedback::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Feedback(feedback.id(), event));
    }
}

impl Dispatch<WpFractionalScaleV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &WpFractionalScaleV1,
        event: wp_fractional_scale_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let wp_fractional_scale_v1::Event::PreferredScale { scale } = event {
            state.events.push(Event::PreferredScale(object.id(), scale));
        }
    }
}

wayland_client::delegate_noop!(Heard: WpViewporter);
wayland_client::delegate_noop!(Heard: WpViewport);
wayland_client::delegate_noop!(Heard: WpFractionalScaleManagerV1);

wayland_client::delegate_noop!(Heard: ZwlrLayerShellV1);

impl Dispatch<ZwlrLayerSurfaceV1, ()> for Heard {
    fn event(
        state: &mut Self,
        surface: &ZwlrLayerSurfaceV1,
        event: zwlr_layer_surface_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::LayerSurface(surface.id(), event));
    }
}
