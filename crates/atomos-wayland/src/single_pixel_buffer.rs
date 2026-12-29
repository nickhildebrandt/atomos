// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! single-pixel-buffer: a buffer of one pixel of a colour a client names
//! (`wp_single_pixel_buffer_manager_v1`, staging), scaled by a viewport to
//! any size.
//!
//! A layer of one colour -- a caret, a scroll bar's thumb, a separator --
//! needs no memory of its client's: the colour is four numbers, each
//! channel a share of 2^32 - 1, its colour premultiplied by its alpha as
//! the protocol has it. Every value of each is a colour, so no request is
//! refused for its numbers. The buffer is held and released as every other
//! kind is ([`crate::compositor::Held`]), by its own count, and measures one
//! pixel ([`crate::compositor::buffer_size`]).

use std::sync::atomic::AtomicUsize;

use atomos_wayland_protocols::single_pixel_buffer::server::wp_single_pixel_buffer_manager_v1::{
    self, WpSinglePixelBufferManagerV1,
};
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_server::GlobalId;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Taken,
};

/// The version of `wp_single_pixel_buffer_manager_v1` served: 1, the only
/// one.
pub const SINGLE_PIXEL_BUFFER_VERSION: u32 = 1;

/// A colour as the protocol carries it: each channel from nought to
/// `u32::MAX`, a share of its whole, red, green and blue premultiplied by
/// alpha.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgba {
    /// Red.
    pub red: u32,
    /// Green.
    pub green: u32,
    /// Blue.
    pub blue: u32,
    /// Alpha.
    pub alpha: u32,
}

impl Rgba {
    /// Whether it hides what lies beneath it whole: its alpha full.
    #[must_use]
    pub const fn is_opaque(self) -> bool {
        self.alpha == u32::MAX
    }

    /// Its four channels in eight bits each, red first, each rounded to
    /// the nearest of 255 steps, as a texture of one byte a channel holds
    /// it. Accuracy: within half a step of 255, the channel's own share
    /// rounded once.
    #[must_use]
    pub fn bytes(self) -> [u8; 4] {
        let byte = |channel: u32| {
            let scaled = (u64::from(channel) * 255 + u64::from(u32::MAX) / 2) / u64::from(u32::MAX);
            u8::try_from(scaled).unwrap_or(u8::MAX)
        };
        [
            byte(self.red),
            byte(self.green),
            byte(self.blue),
            byte(self.alpha),
        ]
    }
}

/// What a single-pixel `wl_buffer` carries: its colour, and the count of
/// its holds.
#[derive(Debug)]
pub struct SinglePixel {
    colour: Rgba,
    holds: AtomicUsize,
}

impl SinglePixel {
    /// Its colour.
    #[must_use]
    pub const fn colour(&self) -> Rgba {
        self.colour
    }

    /// How many holds the buffer has ([`crate::compositor::Held`]).
    pub(crate) const fn holds(&self) -> &AtomicUsize {
        &self.holds
    }
}

/// The `wp_single_pixel_buffer_manager_v1` global.
#[derive(Debug)]
pub struct SinglePixelBufferState {
    global: GlobalId,
}

impl SinglePixelBufferState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpSinglePixelBufferManagerV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, WpSinglePixelBufferManagerV1, ()>(
                SINGLE_PIXEL_BUFFER_VERSION,
                (),
            ),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

impl<D> GlobalDispatch<WpSinglePixelBufferManagerV1, (), D> for SinglePixelBufferState
where
    D: GlobalDispatch<WpSinglePixelBufferManagerV1, ()>
        + Dispatch<WpSinglePixelBufferManagerV1, ()>
        + Make<WpSinglePixelBufferManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpSinglePixelBufferManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpSinglePixelBufferManagerV1, (), D> for SinglePixelBufferState
where
    D: Dispatch<WpSinglePixelBufferManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpSinglePixelBufferManagerV1,
        request: wp_single_pixel_buffer_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the buffers it made live on.
            wp_single_pixel_buffer_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpSinglePixelBufferManagerV1, (), D> for SinglePixelBufferState
where
    D: Dispatch<WlBuffer, SinglePixel> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        _manager: &WpSinglePixelBufferManagerV1,
        making: wp_single_pixel_buffer_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_single_pixel_buffer_manager_v1::Making::CreateU32RgbaBuffer { id, r, g, b, a } =
            making;
        data_init
            .init(
                id,
                SinglePixel {
                    colour: Rgba {
                        red: r,
                        green: g,
                        blue: b,
                        alpha: a,
                    },
                    holds: AtomicUsize::new(0),
                },
            )
            .1
    }
}

/// Delegates single-pixel-buffer's interfaces to
/// [`SinglePixelBufferState`] for the compositor's state type `$state`; its
/// buffers ask nothing of the compositor
/// ([`crate::compositor::Inert`]).
#[macro_export]
macro_rules! delegate_single_pixel_buffer {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::single_pixel_buffer::server::wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1: ()] => $crate::single_pixel_buffer::SinglePixelBufferState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::single_pixel_buffer::server::wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1: ()] => $crate::single_pixel_buffer::SinglePixelBufferState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::single_pixel_buffer::server::wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1: ()] => $crate::single_pixel_buffer::SinglePixelBufferState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer: $crate::single_pixel_buffer::SinglePixel] => $crate::compositor::Inert);
    };
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Rgba;

    const fn grey(level: u32, alpha: u32) -> Rgba {
        Rgba {
            red: level,
            green: level,
            blue: level,
            alpha,
        }
    }

    #[test]
    fn a_colour_s_ends_are_its_bytes_ends_and_full_alpha_alone_is_opaque() {
        assert_eq!(grey(0, 0).bytes(), [0, 0, 0, 0]);
        assert_eq!(grey(u32::MAX, u32::MAX).bytes(), [255; 4]);
        // Half of u32::MAX lies a hair below 127.5 steps of 255, the next
        // a hair above.
        assert_eq!(grey(u32::MAX / 2, u32::MAX).bytes(), [127, 127, 127, 255]);
        assert_eq!(
            grey(u32::MAX / 2 + 1, u32::MAX).bytes(),
            [128, 128, 128, 255]
        );
        assert!(grey(0, u32::MAX).is_opaque());
        assert!(!grey(u32::MAX, u32::MAX - 1).is_opaque());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_channel_s_byte_is_its_share_rounded_to_the_nearest_of_255_steps(
            channel in any::<u32>(),
        ) {
            let byte = Rgba { red: channel, green: 0, blue: 0, alpha: 0 }.bytes()[0];
            // In whole numbers: |byte * MAX - channel * 255| is at most
            // half of MAX.
            let exact = u128::from(channel) * 255;
            let got = u128::from(byte) * u128::from(u32::MAX);
            prop_assert!(got.abs_diff(exact) <= u128::from(u32::MAX) / 2 + 1, "{channel} -> {byte}");
        }
    }
}
