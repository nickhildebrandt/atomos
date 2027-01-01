// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_linux_buffer_params_v1`: the planes a client adds one by one, and
//! the buffer it asks to be made of them, checked as the protocol has it.

use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_buffer_params_v1::{
    self, Error, Flags, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, Kept, Make, Resource, Taken,
};

use super::{Dmabuf, DmabufHandler, DmabufState, Format, Served};
use crate::geometry::{Buffer, Size};
use crate::locking::locked;

/// Why a buffer fails where the compositor imports no DMA-BUF any more.
const NOT_IMPORTING: &str = "the compositor imports no DMA-BUF";

/// The most planes a buffer has: plane indices 0 to 3.
pub const MOST_PLANES: usize = 4;

/// The version from which every plane of a buffer must name one modifier,
/// and one that does not is `invalid_format` when it is added.
const ONE_MODIFIER_SINCE: u32 = 5;

/// One plane a client added, as [`check_params`] judges it: where it lies
/// in its DMA-BUF, the modifier it named, and how long its DMA-BUF is --
/// none where its descriptor is no DMA-BUF
/// (`atomos_syscall::dmabuf::length`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Added {
    /// Where the plane begins, in bytes from its DMA-BUF's start.
    pub offset: u32,
    /// Bytes from one row's start to the next's.
    pub stride: u32,
    /// The modifier the client named with it.
    pub modifier: u64,
    /// Its DMA-BUF's length in bytes.
    pub length: Option<u64>,
}

/// A buffer [`check_params`] took: what is imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    /// Its size in pixels, both sides positive.
    pub size: Size<Buffer>,
    /// Its format and every plane's one modifier, one the table holds.
    pub format: Format,
    /// How many planes it has, from plane 0 on without a gap.
    pub planes: usize,
    /// Whether its first row is the image's last.
    pub y_inverted: bool,
}

atomos_error::error! {
    /// Why a buffer was refused, and how its client is told.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// A side is not positive (`invalid_dimensions`).
        #[error("a buffer of {width}x{height} has no pixel")]
        Dimensions {
            /// The width named.
            width: i32,
            /// The height named.
            height: i32,
        },
        /// A plane is missing before one added, or none was added
        /// (`incomplete`).
        #[error("plane {0} was never added")]
        Incomplete(usize),
        /// The planes name different modifiers, which a client of version 5
        /// cannot add (`failed`).
        #[error("the planes name different modifiers")]
        Mixed,
        /// The format and modifier are no row of the table (`invalid_format`).
        #[error("the format {fourcc:#010x} with the modifier {modifier:#x} is not served", fourcc = .0.fourcc, modifier = .0.modifier)]
        Unadvertised(Format),
        /// A plane's descriptor is no DMA-BUF (`failed`).
        #[error("plane {0}'s descriptor is no DMA-BUF")]
        NotDmabuf(usize),
        /// A plane reaches past its DMA-BUF (`out_of_bounds`).
        #[error("plane {plane} ends at byte {end}, past its DMA-BUF's {length}")]
        Outside {
            /// The plane.
            plane: usize,
            /// Where it ends.
            end: u64,
            /// Its DMA-BUF's length.
            length: u64,
        },
        /// The flags ask for an interlaced buffer, which is not imported, or
        /// name a flag the protocol does not have (`failed`).
        #[error("the flags {0:#x} ask for an interlaced buffer or one unknown, which is not imported")]
        Flags(u32),
    }
}

impl Refused {
    /// The protocol error the refusal ends its client with: an obvious
    /// client's bug, as the protocol names them. None for a buffer that
    /// failed for reasons its client may not foresee, which `create` tells
    /// it with `failed`.
    #[must_use]
    pub const fn error(self) -> Option<Error> {
        match self {
            Self::Dimensions { .. } => Some(Error::InvalidDimensions),
            Self::Incomplete(_) => Some(Error::Incomplete),
            Self::Unadvertised(_) => Some(Error::InvalidFormat),
            Self::Outside { .. } => Some(Error::OutOfBounds),
            Self::Mixed | Self::NotDmabuf(_) | Self::Flags(_) => None,
        }
    }
}

/// Checks a buffer a client asks to be made: positive sides; planes from 0
/// on without a gap; one modifier for every plane; a format and modifier
/// `served` names; each plane a DMA-BUF, the first holding its offset and
/// a stride for each row, every other its offset and one stride, as Weston
/// and wlroots check them; no flag but `y_invert`. Counted so that no input
/// overflows. What `create` and `create_immed` ask, and what the fuzz
/// target `check_dmabuf_params` drives.
///
/// Whether a plane's layout fits its format is the importer's to say,
/// which knows the formats; this is the protocol's check.
///
/// # Errors
///
/// [`Refused`], saying what does not fit.
pub fn check_params(
    planes: &[Option<Added>; MOST_PLANES],
    size: Size<Buffer>,
    fourcc: u32,
    flags: u32,
    served: impl Fn(Format) -> bool,
) -> Result<Checked, Refused> {
    if size.width <= 0 || size.height <= 0 {
        return Err(Refused::Dimensions {
            width: size.width,
            height: size.height,
        });
    }
    // The first plane missing; every plane added must come before it.
    let count = planes.iter().take_while(|plane| plane.is_some()).count();
    let added: Vec<Added> = planes.iter().flatten().copied().collect();
    let Some(first) = added.first().filter(|_| added.len() == count) else {
        return Err(Refused::Incomplete(count));
    };
    if added.iter().any(|plane| plane.modifier != first.modifier) {
        return Err(Refused::Mixed);
    }
    let format = Format {
        fourcc,
        modifier: first.modifier,
    };
    if !served(format) {
        return Err(Refused::Unadvertised(format));
    }
    let rows = u64::try_from(size.height).unwrap_or_default();
    for (plane, added) in added.iter().enumerate() {
        let length = added.length.ok_or(Refused::NotDmabuf(plane))?;
        let stride = u64::from(added.stride);
        // At most 2^32 + 2^32 * 2^31 bytes: within u64.
        let end = u64::from(added.offset) + if plane == 0 { stride * rows } else { stride };
        if end > length {
            return Err(Refused::Outside { plane, end, length });
        }
    }
    let flags = Flags::from_bits(flags)
        .filter(|flags| !flags.intersects(Flags::INTERLACED | Flags::BOTTOM_FIRST))
        .ok_or(Refused::Flags(flags))?;
    Ok(Checked {
        size,
        format,
        planes: count,
        y_inverted: flags.contains(Flags::Y_INVERT),
    })
}

/// One plane of a buffer: its DMA-BUF, kept and counted against its
/// client's [`crate::quota::DESCRIPTORS`] while the plane lives, and where
/// in it the plane lies.
#[derive(Debug)]
pub struct Plane {
    fd: Kept<OwnedFd>,
    offset: u32,
    stride: u32,
}

impl Plane {
    /// Its DMA-BUF.
    #[must_use]
    pub const fn fd(&self) -> &OwnedFd {
        self.fd.get()
    }

    /// Where it begins, in bytes from its DMA-BUF's start.
    #[must_use]
    pub const fn offset(&self) -> u32 {
        self.offset
    }

    /// Bytes from one row's start to the next's.
    #[must_use]
    pub const fn stride(&self) -> u32 {
        self.stride
    }
}

/// A plane added, and the modifier it was added with.
#[derive(Debug)]
struct Adding {
    plane: Plane,
    modifier: u64,
}

/// What a params object has gathered.
#[derive(Debug, Default)]
struct Gathered {
    planes: [Option<Adding>; MOST_PLANES],
    used: bool,
}

/// What a `zwp_linux_buffer_params_v1` carries: the planes added so far.
#[derive(Debug)]
pub struct ParamsData {
    served: Arc<Served>,
    gathered: Mutex<Gathered>,
}

impl ParamsData {
    /// A params object of the global `served`, with no plane yet.
    pub(crate) fn new(served: Arc<Served>) -> Self {
        Self {
            served,
            gathered: Mutex::default(),
        }
    }
}

impl<D> Dispatch<ZwpLinuxBufferParamsV1, ParamsData, D> for DmabufState
where
    D: Dispatch<ZwpLinuxBufferParamsV1, ParamsData>
        + Dispatch<WlBuffer, Dmabuf>
        + DmabufHandler
        + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        params: &ZwpLinuxBufferParamsV1,
        request: zwp_linux_buffer_params_v1::Request,
        data: &ParamsData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            zwp_linux_buffer_params_v1::Request::Add {
                fd,
                plane_idx: index,
                offset,
                stride,
                modifier_hi,
                modifier_lo,
            } => {
                let modifier = u64::from(modifier_hi) << 32 | u64::from(modifier_lo);
                add(params, data, (fd, index), (offset, stride, modifier));
            }
            zwp_linux_buffer_params_v1::Request::Create {
                width,
                height,
                format,
                flags,
            } => match built(state, client, data, (width, height, format, flags)) {
                Ok(dmabuf) => {
                    // The client is alive while its request is dispatched,
                    // so its buffer is always made: there is no other
                    // outcome to tell it.
                    client
                        .create_resource::<WlBuffer, Dmabuf, D>(handle, 1, dmabuf)
                        .iter()
                        .for_each(|buffer| params.created(buffer));
                }
                Err((Some(error), why)) => params.post_error(error, why),
                Err((None, _)) => params.failed(),
            },
            // Destroy: the planes go with the object's data. Since version
            // 6 alone, which is not served, set_sampling_device never
            // arrives.
            _ => {}
        }
    }
}

impl<D> Make<ZwpLinuxBufferParamsV1, ParamsData, D> for DmabufState
where
    D: Make<ZwpLinuxBufferParamsV1, ParamsData>
        + Dispatch<WlBuffer, Dmabuf>
        + DmabufHandler
        + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        params: &ZwpLinuxBufferParamsV1,
        making: zwp_linux_buffer_params_v1::Making,
        data: &ParamsData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_linux_buffer_params_v1::Making::CreateImmed {
            buffer_id,
            width,
            height,
            format,
            flags,
        } = making;
        // A buffer that cannot be made is refused on the params object, as
        // the protocol has `create_immed` fail.
        match built(state, client, data, (width, height, format, flags)) {
            Ok(dmabuf) => data_init.init(buffer_id, dmabuf).1,
            Err((Some(error), why)) => data_init.refuse_on(buffer_id, &params.id(), error, why),
            Err((None, why)) => {
                data_init.refuse_on(buffer_id, &params.id(), Error::InvalidWlBuffer, why)
            }
        }
    }
}

/// The buffer the planes of `data` make at `width` by `height`, of
/// `fourcc` and `flags`, checked and imported: the params object used up
/// either way. Refused with the protocol's error where one is named for
/// why, and with none where the compositor could not import it.
fn built<D: DmabufHandler>(
    state: &mut D,
    client: &Client,
    data: &ParamsData,
    (width, height, fourcc, flags): (i32, i32, u32, WEnum<Flags>),
) -> Result<Dmabuf, (Option<Error>, String)> {
    let mut gathered = locked(&data.gathered);
    if gathered.used {
        return Err((
            Some(Error::AlreadyUsed),
            "a params object makes one buffer".to_owned(),
        ));
    }
    gathered.used = true;
    let planes = std::mem::take(&mut gathered.planes);
    drop(gathered);
    let added = planes.each_ref().map(|plane| {
        plane.as_ref().map(|adding| Added {
            offset: adding.plane.offset,
            stride: adding.plane.stride,
            modifier: adding.modifier,
            length: atomos_syscall::dmabuf::length(adding.plane.fd()),
        })
    });
    let checked = check_params(
        &added,
        Size::new(width, height),
        fourcc,
        u32::from(flags),
        |format| data.served.table.contains(format),
    );
    checked
        .map_err(|refused| (refused.error(), atomos_error::said(&refused)))
        .and_then(|checked| {
            let dmabuf = Dmabuf {
                // Ordering: Relaxed -- a count that only makes each buffer's id its own; the
                // read-modify-write alone yields distinct values, and nothing is published
                // through it.
                id: data.served.next.fetch_add(1, Ordering::Relaxed),
                size: checked.size,
                format: checked.format,
                planes: planes
                    .into_iter()
                    .flatten()
                    .map(|adding| adding.plane)
                    .collect(),
                y_inverted: checked.y_inverted,
                holds: AtomicUsize::new(0),
            };
            match state.import_dmabuf(client, &dmabuf) {
                Some(Ok(())) => Ok(dmabuf),
                Some(Err(error)) => Err((None, atomos_error::said(&error))),
                None => Err((None, NOT_IMPORTING.to_owned())),
            }
        })
}

/// `zwp_linux_buffer_params_v1.add`: the plane `fd` at `index`, kept --
/// counted against its client's descriptors as the request handed it --
/// where the params object is unused, the index free and in range, its
/// modifier every other plane's (from version 5).
fn add(
    params: &ZwpLinuxBufferParamsV1,
    data: &ParamsData,
    (fd, index): (Kept<OwnedFd>, u32),
    (offset, stride, modifier): (u32, u32, u64),
) {
    let mut gathered = locked(&data.gathered);
    if gathered.used {
        params.post_error(Error::AlreadyUsed, "a params object makes one buffer");
        return;
    }
    let mixed = params.version() >= ONE_MODIFIER_SINCE
        && gathered
            .planes
            .iter()
            .flatten()
            .any(|adding| adding.modifier != modifier);
    let Some(place) = usize::try_from(index)
        .ok()
        .and_then(|index| gathered.planes.get_mut(index))
    else {
        params.post_error(Error::PlaneIdx, format!("plane {index} is past the fourth"));
        return;
    };
    if place.is_some() {
        params.post_error(Error::PlaneSet, format!("plane {index} was added before"));
        return;
    }
    if mixed {
        params.post_error(
            Error::InvalidFormat,
            format!("plane {index}'s modifier {modifier:#x} is not the other planes'"),
        );
        return;
    }
    *place = Some(Adding {
        plane: Plane { fd, offset, stride },
        modifier,
    });
}

#[cfg(test)]
mod tests {
    use super::{Added, Checked, MOST_PLANES, Refused, check_params};
    use crate::geometry::Size;
    use crate::linux_dmabuf::Format;

    const AR24: u32 = u32::from_le_bytes(*b"AR24");
    const NV12: u32 = u32::from_le_bytes(*b"NV12");

    /// A plane at `offset` of `stride`, in a DMA-BUF of `length`.
    const fn plane(offset: u32, stride: u32, length: u64) -> Added {
        Added {
            offset,
            stride,
            modifier: 0,
            length: Some(length),
        }
    }

    /// Every format and modifier served.
    fn any(_: Format) -> bool {
        true
    }

    #[test]
    fn a_buffer_whose_planes_lie_in_their_dmabufs_is_taken() {
        // 4x4 ARGB: 16 bytes a row.
        assert_eq!(
            check_params(
                &[Some(plane(0, 16, 64)), None, None, None],
                Size::new(4, 4),
                AR24,
                0,
                any
            ),
            Ok(Checked {
                size: Size::new(4, 4),
                format: Format {
                    fourcc: AR24,
                    modifier: 0
                },
                planes: 1,
                y_inverted: false,
            })
        );
        // NV12 in one DMA-BUF: luma, then chroma at 64, one stride long.
        let checked = check_params(
            &[Some(plane(0, 16, 96)), Some(plane(64, 16, 96)), None, None],
            Size::new(16, 4),
            NV12,
            1,
            any,
        )
        .expect("taken");
        assert_eq!(checked.planes, 2);
        assert!(checked.y_inverted);
    }

    #[test]
    fn a_buffer_of_no_pixel_or_a_gap_in_its_planes_is_the_client_s_bug() {
        let one = [Some(plane(0, 16, 64)), None, None, None];
        for size in [Size::new(0, 4), Size::new(4, -1)] {
            let refused = check_params(&one, size, AR24, 0, any).expect_err("no pixel");
            assert_eq!(
                refused,
                Refused::Dimensions {
                    width: size.width,
                    height: size.height
                }
            );
            assert_eq!(refused.error(), Some(super::Error::InvalidDimensions));
        }
        assert_eq!(
            check_params(&[None; MOST_PLANES], Size::new(4, 4), AR24, 0, any),
            Err(Refused::Incomplete(0))
        );
        let gap = [Some(plane(0, 16, 64)), None, Some(plane(0, 16, 64)), None];
        let refused = check_params(&gap, Size::new(4, 4), AR24, 0, any).expect_err("a gap");
        assert_eq!(refused, Refused::Incomplete(1));
        assert_eq!(refused.error(), Some(super::Error::Incomplete));
        assert_eq!(refused.to_string(), "plane 1 was never added");
        let late = [None, None, None, Some(plane(0, 16, 64))];
        assert_eq!(
            check_params(&late, Size::new(4, 4), AR24, 0, any),
            Err(Refused::Incomplete(0))
        );
    }

    #[test]
    fn a_format_not_served_is_the_client_s_bug_and_mixed_modifiers_fail() {
        let one = [Some(plane(0, 16, 64)), None, None, None];
        let refused =
            check_params(&one, Size::new(4, 4), AR24, 0, |_| false).expect_err("not served");
        assert_eq!(
            refused,
            Refused::Unadvertised(Format {
                fourcc: AR24,
                modifier: 0
            })
        );
        assert_eq!(refused.error(), Some(super::Error::InvalidFormat));
        assert_eq!(
            refused.to_string(),
            "the format 0x34325241 with the modifier 0x0 is not served"
        );
        let tiled = Some(Added {
            modifier: 1,
            ..plane(64, 16, 96)
        });
        let refused = check_params(
            &[Some(plane(0, 16, 96)), tiled, None, None],
            Size::new(16, 4),
            NV12,
            0,
            any,
        )
        .expect_err("mixed");
        assert_eq!(refused, Refused::Mixed);
        assert_eq!(refused.error(), None);
        assert_eq!(refused.to_string(), "the planes name different modifiers");
    }

    #[test]
    fn a_plane_past_its_dmabuf_is_out_of_bounds_and_no_dmabuf_fails() {
        let refused = check_params(
            &[Some(plane(4, 16, 64)), None, None, None],
            Size::new(4, 4),
            AR24,
            0,
            any,
        )
        .expect_err("past");
        assert_eq!(
            refused,
            Refused::Outside {
                plane: 0,
                end: 68,
                length: 64
            }
        );
        assert_eq!(refused.error(), Some(super::Error::OutOfBounds));
        assert_eq!(
            refused.to_string(),
            "plane 0 ends at byte 68, past its DMA-BUF's 64"
        );
        // A later plane needs one stride after its offset.
        assert_eq!(
            check_params(
                &[Some(plane(0, 16, 96)), Some(plane(81, 16, 96)), None, None],
                Size::new(16, 4),
                NV12,
                0,
                any,
            ),
            Err(Refused::Outside {
                plane: 1,
                end: 97,
                length: 96
            })
        );
        let not = [
            Some(plane(0, 16, 64)),
            Some(Added {
                offset: 0,
                stride: 16,
                modifier: 0,
                length: None,
            }),
            None,
            None,
        ];
        let refused = check_params(&not, Size::new(4, 4), NV12, 0, any).expect_err("no DMA-BUF");
        assert_eq!(refused, Refused::NotDmabuf(1));
        assert_eq!(refused.error(), None);
        assert_eq!(refused.to_string(), "plane 1's descriptor is no DMA-BUF");
        // The largest numbers the wire carries overflow nothing.
        assert!(
            check_params(
                &[
                    Some(plane(u32::MAX, u32::MAX, u64::MAX - 1)),
                    None,
                    None,
                    None
                ],
                Size::new(i32::MAX, i32::MAX),
                AR24,
                0,
                any,
            )
            .is_ok()
        );
    }

    #[test]
    fn an_interlaced_buffer_or_an_unknown_flag_fails() {
        let one = [Some(plane(0, 16, 64)), None, None, None];
        for flags in [2, 4, 6, 8, 1 << 31] {
            let refused = check_params(&one, Size::new(4, 4), AR24, flags, any).expect_err("flags");
            assert_eq!(refused, Refused::Flags(flags));
            assert_eq!(refused.error(), None);
        }
        assert_eq!(
            Refused::Flags(2).to_string(),
            "the flags 0x2 ask for an interlaced buffer or one unknown, which is not imported"
        );
    }

    mod properties {
        //! What `check_params` takes lies inside its DMA-BUFs, whatever the
        //! client named.

        use proptest::prelude::*;

        use crate::geometry::Size;
        use crate::linux_dmabuf::params::{Added, MOST_PLANES, check_params};

        /// A plane, or none: small numbers, where it often fits, and any.
        fn plane() -> impl Strategy<Value = Option<Added>> {
            let number = prop_oneof![0u32..256, any::<u32>()];
            let length = prop_oneof![
                Just(None),
                (0u64..4096).prop_map(Some),
                any::<u64>().prop_map(Some)
            ];
            prop::option::of((number.clone(), number, 0u64..2, length).prop_map(
                |(offset, stride, modifier, length)| Added {
                    offset,
                    stride,
                    modifier,
                    length,
                },
            ))
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_buffer_taken_lies_inside_its_dmabufs(
                planes in prop::array::uniform4(plane()),
                width in prop_oneof![-2i32..64, any::<i32>()],
                height in prop_oneof![-2i32..64, any::<i32>()],
                flags in prop_oneof![0u32..8, any::<u32>()],
            ) {
                let taken: [Option<Added>; MOST_PLANES] = planes;
                if let Ok(checked) = check_params(&taken, Size::new(width, height), 0, flags, |_| true) {
                    prop_assert!(width > 0 && height > 0);
                    prop_assert!(flags & !1 == 0);
                    let added: Vec<Added> = taken.iter().flatten().copied().collect();
                    prop_assert_eq!(added.len(), checked.planes);
                    prop_assert!(taken[..checked.planes].iter().all(Option::is_some));
                    for (index, plane) in added.iter().enumerate() {
                        prop_assert_eq!(plane.modifier, checked.format.modifier);
                        let rows = if index == 0 { u64::try_from(height).expect("positive") } else { 1 };
                        let length = plane.length.expect("a DMA-BUF");
                        prop_assert!(u64::from(plane.offset) + u64::from(plane.stride) * rows <= length);
                    }
                }
            }
        }
    }
}
