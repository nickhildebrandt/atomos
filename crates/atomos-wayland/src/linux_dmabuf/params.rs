// SPDX-License-Identifier: Apache-2.0

//! `zwp_linux_buffer_params_v1`: the planes a client adds one by one, and
//! the buffer it asks to be made of them, checked as the protocol has it.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_buffer_params_v1::{
    self, Error, Flags, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, New, Resource};

use super::{Dmabuf, DmabufHandler, DmabufState, Format, Served};
use crate::compositor::exhausted;
use crate::geometry::{Buffer, Size};
use crate::locking::locked;
use crate::quota;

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

/// Why a buffer was refused, and how its client is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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

/// How many planes each client holds, added to a params object or in a
/// buffer made of them: each is a descriptor the compositor keeps open.
pub(crate) type Holdings = Mutex<HashMap<ClientId, usize>>;

/// One plane of [`quota::DMABUF_PLANES`] its client holds; given back when
/// it goes.
#[derive(Debug)]
struct Holding {
    served: Arc<Served>,
    client: ClientId,
}

impl Holding {
    /// One more plane for `client`, where it holds fewer than it may.
    fn new(served: &Arc<Served>, client: ClientId) -> Option<Self> {
        let mut holdings = locked(&served.holdings);
        let held = holdings.entry(client.clone()).or_default();
        if *held >= quota::DMABUF_PLANES {
            return None;
        }
        *held += 1;
        Some(Self {
            served: Arc::clone(served),
            client,
        })
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        // Its client's count is there: this plane is in it.
        let mut holdings = locked(&self.served.holdings);
        let left = holdings.get_mut(&self.client).map(|held| {
            *held -= 1;
            *held
        });
        if left == Some(0) {
            holdings.remove(&self.client);
        }
    }
}

/// One plane of a buffer: its DMA-BUF and where in it the plane lies.
#[derive(Debug)]
pub struct Plane {
    fd: OwnedFd,
    offset: u32,
    stride: u32,
    _held: Holding,
}

impl Plane {
    /// Its DMA-BUF.
    #[must_use]
    pub const fn fd(&self) -> &OwnedFd {
        &self.fd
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

/// How a client asked for its buffer: told by an event, or made at once
/// with the id it chose.
enum Asked {
    Create,
    Immediately(New<WlBuffer>),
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
        data_init: &mut DataInit<'_, D>,
    ) {
        let (asked, width, height, fourcc, flags) = match request {
            zwp_linux_buffer_params_v1::Request::Add {
                fd,
                plane_idx: index,
                offset,
                stride,
                modifier_hi,
                modifier_lo,
            } => {
                let modifier = u64::from(modifier_hi) << 32 | u64::from(modifier_lo);
                add(
                    client,
                    params,
                    data,
                    handle,
                    (fd, index),
                    (offset, stride, modifier),
                );
                return;
            }
            zwp_linux_buffer_params_v1::Request::Create {
                width,
                height,
                format,
                flags,
            } => (Asked::Create, width, height, format, flags),
            zwp_linux_buffer_params_v1::Request::CreateImmed {
                buffer_id,
                width,
                height,
                format,
                flags,
            } => (Asked::Immediately(buffer_id), width, height, format, flags),
            // Destroy: the planes go with the object's data. Since version
            // 6 alone, which is not served, set_sampling_device never
            // arrives.
            _ => return,
        };
        let mut gathered = locked(&data.gathered);
        if gathered.used {
            params.post_error(Error::AlreadyUsed, "a params object makes one buffer");
            return;
        }
        gathered.used = true;
        let planes = std::mem::take(&mut gathered.planes);
        drop(gathered);
        let added = planes.each_ref().map(|plane| {
            plane.as_ref().map(|adding| Added {
                offset: adding.plane.offset,
                stride: adding.plane.stride,
                modifier: adding.modifier,
                length: atomos_syscall::dmabuf::length(&adding.plane.fd),
            })
        });
        let checked = check_params(
            &added,
            Size::new(width, height),
            fourcc,
            u32::from(flags),
            |format| data.served.table.contains(format),
        );
        let made = checked
            .map_err(|refused| (refused.error(), atomos_error::said(&refused)))
            .and_then(|checked| {
                // Ordering: Relaxed -- a sequence that only makes the buffers' ids unique;
                // nothing else is published through it.
                let dmabuf = Dmabuf {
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
            });
        match (made, asked) {
            (Ok(dmabuf), Asked::Create) => {
                // The client is alive while its request is dispatched, so
                // its buffer is always made: there is no other outcome to
                // tell it.
                client
                    .create_resource::<WlBuffer, Dmabuf, D>(handle, 1, dmabuf)
                    .iter()
                    .for_each(|buffer| params.created(buffer));
            }
            (Ok(dmabuf), Asked::Immediately(id)) => {
                data_init.init(id, dmabuf);
            }
            (Err((Some(error), why)), _) => params.post_error(error, why),
            (Err((None, _)), Asked::Create) => params.failed(),
            (Err((None, why)), Asked::Immediately(_)) => {
                params.post_error(Error::InvalidWlBuffer, why);
            }
        }
    }
}

/// `zwp_linux_buffer_params_v1.add`: the plane `fd` at `index`, kept
/// where the params object is unused, the index free and in range, its
/// modifier every other plane's (from version 5), and its client holds
/// fewer planes than it may.
fn add(
    client: &Client,
    params: &ZwpLinuxBufferParamsV1,
    data: &ParamsData,
    handle: &DisplayHandle,
    (fd, index): (OwnedFd, u32),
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
    let Some(held) = Holding::new(&data.served, client.id()) else {
        exhausted(
            client,
            handle,
            "a client held more DMA-BUF planes than it may",
        );
        return;
    };
    *place = Some(Adding {
        plane: Plane {
            fd,
            offset,
            stride,
            _held: held,
        },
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

    mod holdings {
        //! A client holds at most `quota::DMABUF_PLANES` planes, each given
        //! back as it goes, whatever it adds and drops: the bound's
        //! property test.

        use std::collections::HashMap;
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;

        use proptest::prelude::*;
        use wayland_server::Display;
        use wayland_server::backend::ClientId;

        use crate::linux_dmabuf::params::Holding;
        use crate::linux_dmabuf::{Format, FormatTable, Served};
        use crate::locking::locked;
        use crate::quota;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_client_holds_its_planes_up_to_the_bound_and_no_count_outlives_them(
                steps in prop::collection::vec((0usize..2, prop::bool::weighted(0.8)), 0..1000),
            ) {
                let display = Display::<()>::new().expect("a display");
                let mut handle = display.handle();
                let mut sockets = Vec::new();
                let mut clients: Vec<ClientId> = Vec::new();
                for _ in 0..2 {
                    let (theirs, ours) = UnixStream::pair().expect("a socket pair");
                    clients.push(handle.insert_client(theirs, Arc::new(())).expect("a client").id());
                    sockets.push(ours);
                }
                let table = FormatTable::new([Format { fourcc: 1, modifier: 0 }]).expect("a table");
                let served = Arc::new(Served::new(table, None));
                let mut held: Vec<Vec<Holding>> = vec![Vec::new(), Vec::new()];
                for (client, adding) in steps {
                    if adding {
                        let taken = Holding::new(&served, clients[client].clone());
                        prop_assert_eq!(taken.is_some(), held[client].len() < quota::DMABUF_PLANES);
                        held[client].extend(taken);
                    } else {
                        held[client].pop();
                    }
                    let expected: HashMap<ClientId, usize> = clients
                        .iter()
                        .zip(&held)
                        .filter(|(_, planes)| !planes.is_empty())
                        .map(|(id, planes)| (id.clone(), planes.len()))
                        .collect();
                    prop_assert_eq!(&*locked(&served.holdings), &expected);
                }
                held.clear();
                prop_assert!(locked(&served.holdings).is_empty());
            }
        }
    }
}
