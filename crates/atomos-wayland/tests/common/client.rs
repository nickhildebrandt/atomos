// SPDX-License-Identifier: Apache-2.0

//! The client's side of a test: what it heard from the compositor, each
//! event kept in the order it came.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use atomos_wayland_protocols::atomos_clipboard_history::client::atomos_clipboard_history_v1::{
    self, AtomosClipboardHistoryV1,
};
use atomos_wayland_protocols::atomos_keys::client::atomos_keyboard_v1::{self, AtomosKeyboardV1};
use atomos_wayland_protocols::atomos_keys::client::atomos_keys_v1::AtomosKeysV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1::{
    self, ExtDataControlDeviceV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_offer_v1::{
    self, ExtDataControlOfferV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_source_v1::{
    self, ExtDataControlSourceV1,
};
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1;
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_v1::{
    self, WpFractionalScaleV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::{
    self, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_feedback_v1::{
    self, ZwpLinuxDmabufFeedbackV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::{self, ZwpLinuxDmabufV1};
use atomos_wayland_protocols::pointer_constraints::client::zwp_confined_pointer_v1::{
    self, ZwpConfinedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::client::zwp_locked_pointer_v1::{
    self, ZwpLockedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::client::zwp_pointer_constraints_v1::ZwpPointerConstraintsV1;
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gesture_hold_v1::{
    self, ZwpPointerGestureHoldV1,
};
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gesture_pinch_v1::{
    self, ZwpPointerGesturePinchV1,
};
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gesture_swipe_v1::{
    self, ZwpPointerGestureSwipeV1,
};
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gestures_v1::ZwpPointerGesturesV1;
use atomos_wayland_protocols::presentation_time::client::wp_presentation::{self, WpPresentation};
use atomos_wayland_protocols::presentation_time::client::wp_presentation_feedback::{
    self, WpPresentationFeedback,
};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_device_v1::{
    self, ZwpPrimarySelectionDeviceV1,
};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_offer_v1::{
    self, ZwpPrimarySelectionOfferV1,
};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_source_v1::{
    self, ZwpPrimarySelectionSourceV1,
};
use atomos_wayland_protocols::relative_pointer::client::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1;
use atomos_wayland_protocols::relative_pointer::client::zwp_relative_pointer_v1::{
    self, ZwpRelativePointerV1,
};
use atomos_wayland_protocols::tablet::client::zwp_tablet_manager_v2::ZwpTabletManagerV2;
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_dial_v2::{self, ZwpTabletPadDialV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_group_v2::{
    self, ZwpTabletPadGroupV2,
};
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_ring_v2::{self, ZwpTabletPadRingV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_strip_v2::{
    self, ZwpTabletPadStripV2,
};
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_v2::{self, ZwpTabletPadV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_seat_v2::{self, ZwpTabletSeatV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_tool_v2::{self, ZwpTabletToolV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_v2::{self, ZwpTabletV2};
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{self, ZwpTextInputV3};
use atomos_wayland_protocols::viewporter::client::wp_viewport::WpViewport;
use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_token_v1::{
    self, XdgActivationTokenV1,
};
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1::XdgActivationV1;
use atomos_wayland_protocols::xdg_dialog::client::xdg_dialog_v1::XdgDialogV1;
use atomos_wayland_protocols::xdg_dialog::client::xdg_wm_dialog_v1::XdgWmDialogV1;
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_manager_v1::XdgSessionManagerV1;
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_v1::{
    self, XdgSessionV1,
};
use atomos_wayland_protocols::xdg_session_management::client::xdg_toplevel_session_v1::{
    self, XdgToplevelSessionV1,
};
use atomos_wayland_protocols::xdg_shell::client::xdg_popup::{self, XdgPopup};
use atomos_wayland_protocols::xdg_shell::client::xdg_positioner::XdgPositioner;
use atomos_wayland_protocols::xdg_shell::client::xdg_surface::{self, XdgSurface};
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel::{self, XdgToplevel};
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::{self, XdgWmBase};
use atomos_wayland_protocols::xdg_toplevel_tag::client::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1;
use wayland_client::backend::protocol::Message;
use wayland_client::backend::{Backend, ObjectData, ObjectId};
use wayland_client::protocol::wl_buffer::{self, WlBuffer};
use wayland_client::protocol::wl_callback::{self, WlCallback};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_data_device::{self, WlDataDevice};
use wayland_client::protocol::wl_data_device_manager::WlDataDeviceManager;
use wayland_client::protocol::wl_data_offer::{self, WlDataOffer};
use wayland_client::protocol::wl_data_source::{self, WlDataSource};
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
use wayland_client::protocol::wl_surface::{self, WlSurface};
use wayland_client::protocol::wl_touch::{self, WlTouch};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, WEnum};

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
        atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_v1::Event,
    ),
    /// Any of `ext_session_lock_surface_v1`'s.
    LockSurface(
        ObjectId,
        atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_surface_v1::Event,
    ),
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
    /// An event of an `atomos_keyboard_v1`: a key resolved, or the
    /// composition pending.
    Resolved(ObjectId, atomos_keyboard_v1::Event),
    /// Any of `wl_pointer`'s.
    Pointer(ObjectId, wl_pointer::Event),
    /// Any of `wl_touch`'s.
    Touch(ObjectId, wl_touch::Event),
    /// Any of `zwp_text_input_v3`'s.
    TextInput(ObjectId, zwp_text_input_v3::Event),
    /// `wp_presentation.clock_id`.
    ClockId(u32),
    /// Any of `wp_presentation_feedback`'s.
    Feedback(ObjectId, wp_presentation_feedback::Event),
    /// `wp_fractional_scale_v1.preferred_scale`.
    PreferredScale(ObjectId, u32),
    /// Any of `wl_surface`'s: an output entered or left, a preferred
    /// buffer scale or transform.
    Surface(ObjectId, wl_surface::Event),
    /// `xdg_activation_token_v1.done`, with its token.
    ActivationToken(ObjectId, String),
    /// Any of `zwp_linux_dmabuf_v1`'s: a format or a modifier.
    Dmabuf(zwp_linux_dmabuf_v1::Event),
    /// Any of `zwp_linux_buffer_params_v1`'s: created or failed.
    Params(ObjectId, zwp_linux_buffer_params_v1::Event),
    /// Any of `zwp_linux_dmabuf_feedback_v1`'s.
    DmabufFeedback(ObjectId, zwp_linux_dmabuf_feedback_v1::Event),
    /// Any of `wl_data_device`'s.
    DataDevice(ObjectId, wl_data_device::Event),
    /// Any of `wl_data_offer`'s.
    DataOffer(ObjectId, wl_data_offer::Event),
    /// Any of `wl_data_source`'s: `send` with the descriptor to write to.
    DataSource(ObjectId, wl_data_source::Event),
    /// Any of `zwp_primary_selection_device_v1`'s.
    PrimaryDevice(ObjectId, zwp_primary_selection_device_v1::Event),
    /// Any of `zwp_primary_selection_offer_v1`'s.
    PrimaryOffer(ObjectId, zwp_primary_selection_offer_v1::Event),
    /// Any of `zwp_primary_selection_source_v1`'s.
    PrimarySource(ObjectId, zwp_primary_selection_source_v1::Event),
    /// Any of `ext_data_control_device_v1`'s.
    ControlDevice(ObjectId, ext_data_control_device_v1::Event),
    /// Any of `ext_data_control_offer_v1`'s.
    ControlOffer(ObjectId, ext_data_control_offer_v1::Event),
    /// Any of `ext_data_control_source_v1`'s: `send` with the descriptor to
    /// write to.
    ControlSource(ObjectId, ext_data_control_source_v1::Event),
    /// `atomos_clipboard_history_v1`'s `kept`.
    History(ObjectId, atomos_clipboard_history_v1::Event),
    /// Any of `zwp_pointer_gesture_swipe_v1`'s.
    Swipe(ObjectId, zwp_pointer_gesture_swipe_v1::Event),
    /// Any of `zwp_pointer_gesture_pinch_v1`'s.
    Pinch(ObjectId, zwp_pointer_gesture_pinch_v1::Event),
    /// Any of `zwp_pointer_gesture_hold_v1`'s.
    Hold(ObjectId, zwp_pointer_gesture_hold_v1::Event),
    /// `zwp_locked_pointer_v1`'s `locked` and `unlocked`.
    Locked(ObjectId, zwp_locked_pointer_v1::Event),
    /// `zwp_confined_pointer_v1`'s `confined` and `unconfined`.
    Confined(ObjectId, zwp_confined_pointer_v1::Event),
    /// `zwp_relative_pointer_v1`'s `relative_motion`.
    Relative(ObjectId, zwp_relative_pointer_v1::Event),
    /// Any of `xdg_session_v1`'s: created, restored or replaced.
    Session(ObjectId, xdg_session_v1::Event),
    /// `xdg_toplevel_session_v1.restored`.
    ToplevelSession(ObjectId, xdg_toplevel_session_v1::Event),
    /// Any of tablet-v2's objects'.
    Tablet(ObjectId, TabletEvent),
}

/// An event of one of tablet-v2's objects.
#[derive(Debug)]
pub(crate) enum TabletEvent {
    /// Any of `zwp_tablet_seat_v2`'s.
    Seat(zwp_tablet_seat_v2::Event),
    /// Any of `zwp_tablet_v2`'s.
    Tablet(zwp_tablet_v2::Event),
    /// Any of `zwp_tablet_tool_v2`'s.
    Tool(zwp_tablet_tool_v2::Event),
    /// Any of `zwp_tablet_pad_v2`'s.
    Pad(zwp_tablet_pad_v2::Event),
    /// Any of `zwp_tablet_pad_group_v2`'s.
    Group(zwp_tablet_pad_group_v2::Event),
    /// Any of `zwp_tablet_pad_ring_v2`'s.
    Ring(zwp_tablet_pad_ring_v2::Event),
    /// Any of `zwp_tablet_pad_strip_v2`'s.
    Strip(zwp_tablet_pad_strip_v2::Event),
    /// Any of `zwp_tablet_pad_dial_v2`'s.
    Dial(zwp_tablet_pad_dial_v2::Event),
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
        let xdg_wm_base::Event::Ping { serial } = event;
        state.events.push(Event::Ping(serial));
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
        let xdg_surface::Event::Configure { serial } = event;
        state
            .events
            .push(Event::Configure(xdg_surface.id(), serial));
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
impl Dispatch<WlTouch, ()> for Heard {
    fn event(
        state: &mut Self,
        touch: &WlTouch,
        event: wl_touch::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Touch(touch.id(), event));
    }
}
// tablet-v2's manager is told nothing; each of its other objects is
// heard, and the objects a tablet seat, a pad and a group hand out made.
wayland_client::delegate_noop!(Heard: ZwpTabletManagerV2);

/// `Dispatch` for one of tablet-v2's objects, its events heard as
/// [`TabletEvent`]'s `$variant`, with the children its events make.
macro_rules! tablet_heard {
    ($object:ty, $module:ident, $variant:ident $(, [$($children:tt)*])?) => {
        impl Dispatch<$object, ()> for Heard {
            fn event(
                state: &mut Self,
                object: &$object,
                event: $module::Event,
                (): &(),
                _connection: &Connection,
                _queue: &QueueHandle<Self>,
            ) {
                state
                    .events
                    .push(Event::Tablet(object.id(), TabletEvent::$variant(event)));
            }

            $(wayland_client::event_created_child!(Heard, $object, [$($children)*]);)?
        }
    };
}

tablet_heard!(ZwpTabletSeatV2, zwp_tablet_seat_v2, Seat, [
    zwp_tablet_seat_v2::EVENT_TABLET_ADDED_OPCODE => (ZwpTabletV2, ()),
    zwp_tablet_seat_v2::EVENT_TOOL_ADDED_OPCODE => (ZwpTabletToolV2, ()),
    zwp_tablet_seat_v2::EVENT_PAD_ADDED_OPCODE => (ZwpTabletPadV2, ()),
]);
tablet_heard!(ZwpTabletV2, zwp_tablet_v2, Tablet);
tablet_heard!(ZwpTabletToolV2, zwp_tablet_tool_v2, Tool);
tablet_heard!(ZwpTabletPadV2, zwp_tablet_pad_v2, Pad, [
    zwp_tablet_pad_v2::EVENT_GROUP_OPCODE => (ZwpTabletPadGroupV2, ()),
]);
tablet_heard!(ZwpTabletPadGroupV2, zwp_tablet_pad_group_v2, Group, [
    zwp_tablet_pad_group_v2::EVENT_RING_OPCODE => (ZwpTabletPadRingV2, ()),
    zwp_tablet_pad_group_v2::EVENT_STRIP_OPCODE => (ZwpTabletPadStripV2, ()),
    zwp_tablet_pad_group_v2::EVENT_DIAL_OPCODE => (ZwpTabletPadDialV2, ()),
]);
tablet_heard!(ZwpTabletPadRingV2, zwp_tablet_pad_ring_v2, Ring);
tablet_heard!(ZwpTabletPadStripV2, zwp_tablet_pad_strip_v2, Strip);
tablet_heard!(ZwpTabletPadDialV2, zwp_tablet_pad_dial_v2, Dial);

// The pacing protocols' objects are told nothing.
wayland_client::delegate_noop!(Heard: atomos_wayland_protocols::fifo::client::wp_fifo_manager_v1::WpFifoManagerV1);
wayland_client::delegate_noop!(Heard: atomos_wayland_protocols::fifo::client::wp_fifo_v1::WpFifoV1);
wayland_client::delegate_noop!(Heard: atomos_wayland_protocols::commit_timing::client::wp_commit_timing_manager_v1::WpCommitTimingManagerV1);
wayland_client::delegate_noop!(Heard: atomos_wayland_protocols::commit_timing::client::wp_commit_timer_v1::WpCommitTimerV1);
wayland_client::delegate_noop!(Heard: atomos_wayland_protocols::tearing_control::client::wp_tearing_control_manager_v1::WpTearingControlManagerV1);
wayland_client::delegate_noop!(Heard: atomos_wayland_protocols::tearing_control::client::wp_tearing_control_v1::WpTearingControlV1);
wayland_client::delegate_noop!(Heard: ignore atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1);

impl Dispatch<WlSurface, ()> for Heard {
    fn event(
        state: &mut Self,
        surface: &WlSurface,
        event: wl_surface::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Surface(surface.id(), event));
    }
}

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

wayland_client::delegate_noop!(Heard: AtomosKeysV1);

impl Dispatch<AtomosKeyboardV1, ()> for Heard {
    fn event(
        state: &mut Self,
        keyboard: &AtomosKeyboardV1,
        event: atomos_keyboard_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Resolved(keyboard.id(), event));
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
wayland_client::delegate_noop!(Heard: ZwpPointerGesturesV1);
wayland_client::delegate_noop!(Heard: ZwpPointerConstraintsV1);
wayland_client::delegate_noop!(Heard: ZwpRelativePointerManagerV1);

impl Dispatch<ZwpLockedPointerV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &ZwpLockedPointerV1,
        event: zwp_locked_pointer_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Locked(object.id(), event));
    }
}

impl Dispatch<ZwpConfinedPointerV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &ZwpConfinedPointerV1,
        event: zwp_confined_pointer_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Confined(object.id(), event));
    }
}

impl Dispatch<ZwpRelativePointerV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &ZwpRelativePointerV1,
        event: zwp_relative_pointer_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Relative(object.id(), event));
    }
}

impl Dispatch<ZwpPointerGestureSwipeV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &ZwpPointerGestureSwipeV1,
        event: zwp_pointer_gesture_swipe_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Swipe(object.id(), event));
    }
}

impl Dispatch<ZwpPointerGesturePinchV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &ZwpPointerGesturePinchV1,
        event: zwp_pointer_gesture_pinch_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Pinch(object.id(), event));
    }
}

impl Dispatch<ZwpPointerGestureHoldV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &ZwpPointerGestureHoldV1,
        event: zwp_pointer_gesture_hold_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Hold(object.id(), event));
    }
}

wayland_client::delegate_noop!(Heard: WlDataDeviceManager);
wayland_client::delegate_noop!(Heard: ZwpPrimarySelectionDeviceManagerV1);

impl Dispatch<WlDataDevice, ()> for Heard {
    fn event(
        state: &mut Self,
        device: &WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::DataDevice(device.id(), event));
    }

    wayland_client::event_created_child!(Heard, WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (WlDataOffer, ()),
    ]);
}

impl Dispatch<WlDataOffer, ()> for Heard {
    fn event(
        state: &mut Self,
        offer: &WlDataOffer,
        event: wl_data_offer::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::DataOffer(offer.id(), event));
    }
}

impl Dispatch<WlDataSource, ()> for Heard {
    fn event(
        state: &mut Self,
        source: &WlDataSource,
        event: wl_data_source::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::DataSource(source.id(), event));
    }
}

impl Dispatch<ZwpPrimarySelectionDeviceV1, ()> for Heard {
    fn event(
        state: &mut Self,
        device: &ZwpPrimarySelectionDeviceV1,
        event: zwp_primary_selection_device_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::PrimaryDevice(device.id(), event));
    }

    wayland_client::event_created_child!(Heard, ZwpPrimarySelectionDeviceV1, [
        zwp_primary_selection_device_v1::EVENT_DATA_OFFER_OPCODE => (ZwpPrimarySelectionOfferV1, ()),
    ]);
}

impl Dispatch<ZwpPrimarySelectionOfferV1, ()> for Heard {
    fn event(
        state: &mut Self,
        offer: &ZwpPrimarySelectionOfferV1,
        event: zwp_primary_selection_offer_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::PrimaryOffer(offer.id(), event));
    }
}

impl Dispatch<ZwpPrimarySelectionSourceV1, ()> for Heard {
    fn event(
        state: &mut Self,
        source: &ZwpPrimarySelectionSourceV1,
        event: zwp_primary_selection_source_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::PrimarySource(source.id(), event));
    }
}

wayland_client::delegate_noop!(Heard: ExtDataControlManagerV1);

impl Dispatch<ExtDataControlDeviceV1, ()> for Heard {
    fn event(
        state: &mut Self,
        device: &ExtDataControlDeviceV1,
        event: ext_data_control_device_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::ControlDevice(device.id(), event));
    }

    wayland_client::event_created_child!(Heard, ExtDataControlDeviceV1, [
        ext_data_control_device_v1::EVENT_DATA_OFFER_OPCODE => (ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ExtDataControlOfferV1, ()> for Heard {
    fn event(
        state: &mut Self,
        offer: &ExtDataControlOfferV1,
        event: ext_data_control_offer_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::ControlOffer(offer.id(), event));
    }
}

impl Dispatch<ExtDataControlSourceV1, ()> for Heard {
    fn event(
        state: &mut Self,
        source: &ExtDataControlSourceV1,
        event: ext_data_control_source_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::ControlSource(source.id(), event));
    }
}

impl Dispatch<AtomosClipboardHistoryV1, ()> for Heard {
    fn event(
        state: &mut Self,
        history: &AtomosClipboardHistoryV1,
        event: atomos_clipboard_history_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::History(history.id(), event));
    }
}

wayland_client::delegate_noop!(Heard: ZwpTextInputManagerV3);

impl Dispatch<ZwpTextInputV3, ()> for Heard {
    fn event(
        state: &mut Self,
        input: &ZwpTextInputV3,
        event: zwp_text_input_v3::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::TextInput(input.id(), event));
    }
}

impl Dispatch<XdgActivationTokenV1, ()> for Heard {
    fn event(
        state: &mut Self,
        token: &XdgActivationTokenV1,
        event: xdg_activation_token_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        let xdg_activation_token_v1::Event::Done { token: text } = event;
        state
            .events
            .push(Event::ActivationToken(token.id(), String::from(text)));
    }
}

wayland_client::delegate_noop!(Heard: ignore XdgActivationV1);
wayland_client::delegate_noop!(Heard: XdgToplevelTagManagerV1);
wayland_client::delegate_noop!(Heard: XdgWmDialogV1);
wayland_client::delegate_noop!(Heard: XdgDialogV1);
wayland_client::delegate_noop!(Heard: XdgSessionManagerV1);

impl Dispatch<XdgSessionV1, ()> for Heard {
    fn event(
        state: &mut Self,
        session: &XdgSessionV1,
        event: xdg_session_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Session(session.id(), event));
    }
}

impl Dispatch<XdgToplevelSessionV1, ()> for Heard {
    fn event(
        state: &mut Self,
        object: &XdgToplevelSessionV1,
        event: xdg_toplevel_session_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state
            .events
            .push(Event::ToplevelSession(object.id(), event));
    }
}

impl Dispatch<WpPresentation, ()> for Heard {
    fn event(
        state: &mut Self,
        _presentation: &WpPresentation,
        event: wp_presentation::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        let wp_presentation::Event::ClockId { clk_id } = event;
        state.events.push(Event::ClockId(clk_id));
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
        let wp_fractional_scale_v1::Event::PreferredScale { scale } = event;
        state.events.push(Event::PreferredScale(object.id(), scale));
    }
}

wayland_client::delegate_noop!(Heard: WpViewporter);
wayland_client::delegate_noop!(Heard: WpViewport);
wayland_client::delegate_noop!(Heard: WpFractionalScaleManagerV1);

impl Dispatch<ZwpLinuxDmabufV1, ()> for Heard {
    fn event(
        state: &mut Self,
        _dmabuf: &ZwpLinuxDmabufV1,
        event: zwp_linux_dmabuf_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Dmabuf(event));
    }
}

impl Dispatch<ZwpLinuxBufferParamsV1, ()> for Heard {
    fn event(
        state: &mut Self,
        params: &ZwpLinuxBufferParamsV1,
        event: zwp_linux_buffer_params_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(Event::Params(params.id(), event));
    }

    wayland_client::event_created_child!(Heard, ZwpLinuxBufferParamsV1, [
        zwp_linux_buffer_params_v1::EVENT_CREATED_OPCODE => (WlBuffer, ()),
    ]);
}

impl Dispatch<ZwpLinuxDmabufFeedbackV1, ()> for Heard {
    fn event(
        state: &mut Self,
        feedback: &ZwpLinuxDmabufFeedbackV1,
        event: zwp_linux_dmabuf_feedback_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state
            .events
            .push(Event::DmabufFeedback(feedback.id(), event));
    }
}

/// The data of an object a raw request made, which hears nothing.
pub(crate) struct Inert;

impl ObjectData for Inert {
    fn event(
        self: Arc<Self>,
        _backend: &Backend,
        _message: Message<ObjectId, OwnedFd>,
    ) -> Option<Arc<dyn ObjectData>> {
        None
    }

    fn destroyed(&self, _object_id: ObjectId) {}
}
