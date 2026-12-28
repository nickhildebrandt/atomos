// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h` and
//! its documentation of them (Linux 6.12).
//!
//! The atomic interface of kernel mode setting: the client capabilities a
//! program sets first, the planes and every object's properties it reads,
//! the blobs a mode and an EDID are held in, and the atomic commit that
//! changes what is shown -- tested first, then made, or a page flipped with
//! an event that carries the commit's number back. Its items are
//! [`crate::drm`]'s, re-exported there.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use super::{
    ATOMIC_ALLOW_MODESET, ATOMIC_NONBLOCK, ATOMIC_TEST_ONLY, ATTEMPTS, BlobId, ConnectorId, CrtcId,
    CrtcMask, Mode, OBJECT_CONNECTOR, OBJECT_CRTC, OBJECT_PLANE, PAGE_FLIP_EVENT, PlaneId,
    PropertyId, widened,
};
use crate::{io, raw};

/// What a program tells the kernel it understands of its device, by
/// `DRM_IOCTL_SET_CLIENT_CAP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientCapability {
    /// `DRM_CLIENT_CAP_UNIVERSAL_PLANES`: every plane listed, the primary
    /// and the cursor ones among them.
    UniversalPlanes,
    /// `DRM_CLIENT_CAP_ATOMIC`: atomic commits, and the properties only
    /// they set.
    Atomic,
    /// `DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT`: the client sets a cursor
    /// plane's hotspot (`HOTSPOT_X`, `HOTSPOT_Y`), by which a virtual GPU's
    /// host draws its own pointer; such a driver lists its cursor plane to
    /// an atomic client only with it (Linux 6.8), and every other driver
    /// refuses it (`EOPNOTSUPP`).
    CursorPlaneHotspot,
}

impl ClientCapability {
    /// The kernel's number of it; the parent's tests hold it to the
    /// header.
    pub(super) const fn number(self) -> u64 {
        match self {
            Self::UniversalPlanes => 2,
            Self::Atomic => 3,
            Self::CursorPlaneHotspot => 6,
        }
    }
}

/// A plane: the CRTC it is on, where it is on one, the CRTCs it can be
/// on, and the formats it scans out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plane {
    crtc: Option<CrtcId>,
    possible_crtcs: CrtcMask,
    formats: Vec<u32>,
}

impl Plane {
    /// A plane described, not asked -- a recorded device's, or a test's:
    /// on `crtc`, able to be on `possible_crtcs`, scanning `formats` out.
    #[must_use]
    pub const fn new(crtc: Option<CrtcId>, possible_crtcs: CrtcMask, formats: Vec<u32>) -> Self {
        Self {
            crtc,
            possible_crtcs,
            formats,
        }
    }

    /// The CRTC it is on now, if any.
    #[must_use]
    pub fn crtc(&self) -> Option<CrtcId> {
        self.crtc
    }

    /// The CRTCs it can be on.
    #[must_use]
    pub fn possible_crtcs(&self) -> CrtcMask {
        self.possible_crtcs
    }

    /// The DRM fourcc formats (`drm_fourcc.h`) it scans out, without
    /// modifiers.
    #[must_use]
    pub fn formats(&self) -> &[u32] {
        &self.formats
    }
}

/// A property: its name, its kind and flags, the values that bound it,
/// and the values an enumeration of it may take, each by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    name: String,
    flags: u32,
    values: Vec<u64>,
    enumeration: Vec<(String, u64)>,
}

/// What a property's value is, as its flags say (`DRM_MODE_PROP_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyKind {
    /// A number between its two values (`RANGE`).
    Range,
    /// A signed number between its two values, each a `__s64` in a
    /// `__u64` (`SIGNED_RANGE`).
    SignedRange,
    /// One of its enumeration's values (`ENUM`).
    Enumeration,
    /// Any of its enumeration's bits together (`BITMASK`).
    Bitmask,
    /// The ID of a blob, or none (`BLOB`).
    Blob,
    /// The ID of an object of the type its one value names (`OBJECT`).
    Object,
    /// A kind the flags name that is none of these.
    Other(u32),
}

impl PropertyKind {
    /// The kind `flags` say: the legacy kinds by their bits, the extended
    /// ones by their number in bits 6 to 15.
    #[must_use]
    pub const fn of(flags: u32) -> Self {
        if flags & PROP_RANGE != 0 {
            Self::Range
        } else if flags & PROP_ENUM != 0 {
            Self::Enumeration
        } else if flags & PROP_BLOB != 0 {
            Self::Blob
        } else if flags & PROP_BITMASK != 0 {
            Self::Bitmask
        } else {
            match flags & PROP_EXTENDED_TYPE {
                PROP_OBJECT => Self::Object,
                PROP_SIGNED_RANGE => Self::SignedRange,
                other => Self::Other(other),
            }
        }
    }

    /// The word it is said by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Range => "range",
            Self::SignedRange => "signed-range",
            Self::Enumeration => "enum",
            Self::Bitmask => "bitmask",
            Self::Blob => "blob",
            Self::Object => "object",
            Self::Other(_) => "other",
        }
    }
}

/// `DRM_MODE_PROP_RANGE`.
const PROP_RANGE: u32 = 1 << 1;

/// `DRM_MODE_PROP_IMMUTABLE`: set by the kernel alone.
const PROP_IMMUTABLE: u32 = 1 << 2;

/// `DRM_MODE_PROP_ENUM`.
const PROP_ENUM: u32 = 1 << 3;

/// `DRM_MODE_PROP_BLOB`.
const PROP_BLOB: u32 = 1 << 4;

/// `DRM_MODE_PROP_BITMASK`.
const PROP_BITMASK: u32 = 1 << 5;

/// `DRM_MODE_PROP_EXTENDED_TYPE`: the bits an extended kind's number is in.
const PROP_EXTENDED_TYPE: u32 = 0x0000_ffc0;

/// `DRM_MODE_PROP_OBJECT`, an extended kind.
const PROP_OBJECT: u32 = 1 << 6;

/// `DRM_MODE_PROP_SIGNED_RANGE`, an extended kind.
const PROP_SIGNED_RANGE: u32 = 2 << 6;

/// `DRM_MODE_PROP_ATOMIC`: shown only to an open told
/// [`ClientCapability::Atomic`].
const PROP_ATOMIC: u32 = 0x8000_0000;

impl Property {
    /// A property described, not asked -- a recorded device's, or a
    /// test's: `name`, its `DRM_MODE_PROP_*` `flags`, the `values` that
    /// bound it and its `enumeration`'s entries.
    #[must_use]
    pub const fn new(
        name: String,
        flags: u32,
        values: Vec<u64>,
        enumeration: Vec<(String, u64)>,
    ) -> Self {
        Self {
            name,
            flags,
            values,
            enumeration,
        }
    }

    /// Its name, `CRTC_ID`, `type`, `EDID`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> PropertyKind {
        PropertyKind::of(self.flags)
    }

    /// Whether only the kernel sets it.
    #[must_use]
    pub const fn is_immutable(&self) -> bool {
        self.flags & PROP_IMMUTABLE != 0
    }

    /// Whether only an atomic commit sets it.
    #[must_use]
    pub const fn is_atomic(&self) -> bool {
        self.flags & PROP_ATOMIC != 0
    }

    /// The values that bound it: a range's least and most, an object's
    /// type; an enumeration's and a bitmask's values, which
    /// [`Property::enumeration`] names.
    #[must_use]
    pub fn values(&self) -> &[u64] {
        &self.values
    }

    /// Its enumeration's entries, each name and its value, in the
    /// kernel's order.
    #[must_use]
    pub fn enumeration(&self) -> &[(String, u64)] {
        &self.enumeration
    }

    /// The value of the enumeration's entry named `name`, where it has one.
    #[must_use]
    pub fn value_named(&self, name: &str) -> Option<u64> {
        self.enumeration
            .iter()
            .find(|(entry, _)| entry == name)
            .map(|&(_, value)| value)
    }
}

/// An object whose properties are read and set: a CRTC, a connector or a
/// plane, by its ID and the kernel's `DRM_MODE_OBJECT_*` type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Object {
    id: u32,
    kind: u32,
}

impl From<CrtcId> for Object {
    fn from(crtc: CrtcId) -> Self {
        Self {
            id: crtc.0,
            kind: OBJECT_CRTC,
        }
    }
}

impl From<ConnectorId> for Object {
    fn from(connector: ConnectorId) -> Self {
        Self {
            id: connector.0,
            kind: OBJECT_CONNECTOR,
        }
    }
}

impl From<PlaneId> for Object {
    fn from(plane: PlaneId) -> Self {
        Self {
            id: plane.0,
            kind: OBJECT_PLANE,
        }
    }
}

/// An atomic commit's properties: for each object, in the order it was
/// first named, each property set and the value it is set to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtomicRequest {
    objects: Vec<(u32, Vec<(u32, u64)>)>,
}

impl AtomicRequest {
    /// A request that sets nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `object`'s `property` set to `value`; a value set before for the same
    /// property of the same object is replaced.
    pub fn set(&mut self, object: impl Into<Object>, property: PropertyId, value: u64) {
        let object = object.into();
        let index = self
            .objects
            .iter()
            .position(|(id, _)| *id == object.id)
            .unwrap_or_else(|| {
                self.objects.push((object.id, Vec::new()));
                self.objects.len() - 1
            });
        let properties = &mut self.objects[index].1;
        match properties.iter_mut().find(|(id, _)| *id == property.0) {
            Some(set) => set.1 = value,
            None => properties.push((property.0, value)),
        }
    }

    /// The arrays `DRM_IOCTL_MODE_ATOMIC` reads: the objects, how many
    /// properties each sets, and the properties and their values, in order.
    fn arrays(&self) -> (Vec<u32>, Vec<u32>, Vec<u32>, Vec<u64>) {
        let mut arrays = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (object, properties) in &self.objects {
            arrays.0.push(*object);
            arrays
                .1
                .push(u32::try_from(properties.len()).unwrap_or(u32::MAX));
            for &(property, value) in properties {
                arrays.2.push(property);
                arrays.3.push(value);
            }
        }
        arrays
    }
}

/// How an atomic commit is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    /// Only asked whether the kernel would take it as a commit that needs
    /// no mode set -- a flip's, or a plane's alone -- (`TEST_ONLY |
    /// NONBLOCK`): nothing changes. Asked as the flip it stands for would
    /// be made, non-blocking, so that a driver checks it as such and no
    /// test waits for the CRTC's commit on its way (wlroots 99da6ccc).
    Test,
    /// Only asked whether the kernel would take it, a mode set allowed
    /// (`TEST_ONLY | ALLOW_MODESET`): nothing changes.
    TestModeset,
    /// Made, a mode set allowed, and returned from once it is on the
    /// screen (`ALLOW_MODESET`, blocking).
    Modeset,
    /// Made at the next vertical blank, returned from at once, and its
    /// completion read as a [`Flip`](super::Flip) carrying the number given
    /// here, the request's `user_data` (`NONBLOCK | PAGE_FLIP_EVENT`): which
    /// commit completed is known by it, not by the CRTC alone. A mode set is
    /// refused.
    Flip(u64),
}

impl Commit {
    /// The request's flags.
    const fn flags(self) -> u32 {
        match self {
            Self::Test => ATOMIC_TEST_ONLY | ATOMIC_NONBLOCK,
            Self::TestModeset => ATOMIC_TEST_ONLY | ATOMIC_ALLOW_MODESET,
            Self::Modeset => ATOMIC_ALLOW_MODESET,
            Self::Flip(_) => ATOMIC_NONBLOCK | PAGE_FLIP_EVENT,
        }
    }

    /// The number its event carries back: a flip's own, nought otherwise,
    /// where no event is asked for.
    const fn user_data(self) -> u64 {
        match self {
            Self::Test | Self::TestModeset | Self::Modeset => 0,
            Self::Flip(number) => number,
        }
    }
}

/// `DRM_IOCTL_SET_CLIENT_CAP`: `card`'s open told that its program
/// understands `capability`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] for a device whose driver
/// has not the capability -- atomic commits on one without them -- and
/// [`Errno::INVAL`] for one this kernel does not know.
pub fn set_client_capability(card: impl AsFd, capability: ClientCapability) -> Result<(), Errno> {
    raw::drm::set_client_cap(card.as_fd(), capability.number(), 1)
}

/// `DRM_IOCTL_MODE_GETPLANERESOURCES`: the device's planes, every one where
/// the open was told [`ClientCapability::UniversalPlanes`], the overlay
/// planes alone otherwise.
///
/// # Errors
///
/// What the kernel answered, and [`Errno::AGAIN`] where the list kept
/// growing.
pub fn get_plane_resources(card: impl AsFd) -> Result<Vec<PlaneId>, Errno> {
    let card = card.as_fd();
    plane_resources_of(|answer, planes| raw::drm::get_plane_resources(card, answer, planes))
}

/// The planes `ask` lists, asked with the room the last answer said until
/// they fit, at most [`ATTEMPTS`] times.
fn plane_resources_of(
    mut ask: impl FnMut(&mut raw::drm::GetPlaneResources, &mut [u32]) -> Result<(), Errno>,
) -> Result<Vec<PlaneId>, Errno> {
    let mut planes = Vec::new();
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::GetPlaneResources::default();
        ask(&mut answer, &mut planes)?;
        let count = widened(answer.count_planes);
        if count <= planes.len() {
            planes.truncate(count);
            return Ok(planes.into_iter().map(PlaneId).collect());
        }
        planes.resize(count, 0);
    }
    Err(Errno::AGAIN)
}

/// `DRM_IOCTL_MODE_GETPLANE`: `plane`.
///
/// # Errors
///
/// What the kernel answered -- [`Errno::NOENT`] for no plane of that ID --
/// and [`Errno::AGAIN`] where its formats kept changing.
pub fn get_plane(card: impl AsFd, plane: PlaneId) -> Result<Plane, Errno> {
    let card = card.as_fd();
    plane_of(|answer, formats| raw::drm::get_plane(card, plane.0, answer, formats))
}

/// The plane `ask` describes, asked until its formats fit, at most
/// [`ATTEMPTS`] times.
fn plane_of(
    mut ask: impl FnMut(&mut raw::drm::GetPlane, &mut [u32]) -> Result<(), Errno>,
) -> Result<Plane, Errno> {
    let mut formats = Vec::new();
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::GetPlane::default();
        ask(&mut answer, &mut formats)?;
        let count = widened(answer.count_format_types);
        if count <= formats.len() {
            formats.truncate(count);
            return Ok(Plane {
                crtc: (answer.crtc_id != 0).then_some(CrtcId(answer.crtc_id)),
                possible_crtcs: CrtcMask(answer.possible_crtcs),
                formats,
            });
        }
        formats.resize(count, 0);
    }
    Err(Errno::AGAIN)
}

/// `DRM_IOCTL_MODE_OBJ_GETPROPERTIES`: `object`'s properties and their
/// values now, in the kernel's order; the atomic ones among them only where
/// the open was told [`ClientCapability::Atomic`].
///
/// # Errors
///
/// What the kernel answered -- [`Errno::NOENT`] for no such object -- and
/// [`Errno::AGAIN`] where the list kept growing.
pub fn get_properties(
    card: impl AsFd,
    object: impl Into<Object>,
) -> Result<Vec<(PropertyId, u64)>, Errno> {
    let (card, object) = (card.as_fd(), object.into());
    properties_of(|answer, properties, values| {
        raw::drm::get_object_properties(card, object.id, object.kind, answer, properties, values)
    })
}

/// The properties and values `ask` lists, asked until they fit, at most
/// [`ATTEMPTS`] times.
fn properties_of(
    mut ask: impl FnMut(&mut raw::drm::GetObjectProperties, &mut [u32], &mut [u64]) -> Result<(), Errno>,
) -> Result<Vec<(PropertyId, u64)>, Errno> {
    let (mut properties, mut values) = (Vec::new(), Vec::new());
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::GetObjectProperties::default();
        ask(&mut answer, &mut properties, &mut values)?;
        let count = widened(answer.count_props);
        if count <= properties.len() {
            return Ok(properties
                .into_iter()
                .zip(values)
                .take(count)
                .map(|(property, value)| (PropertyId(property), value))
                .collect());
        }
        properties.resize(count, 0);
        values.resize(count, 0);
    }
    Err(Errno::AGAIN)
}

/// `DRM_IOCTL_MODE_GETPROPERTY`: `property`'s name, kind and flags, the
/// values that bound it, and its enumeration's entries where it has one.
///
/// # Errors
///
/// What the kernel answered -- [`Errno::NOENT`] for no property of that ID
/// -- and [`Errno::AGAIN`] where its lists kept changing.
pub fn get_property(card: impl AsFd, property: PropertyId) -> Result<Property, Errno> {
    let card = card.as_fd();
    property_of(|answer, values, enums| {
        raw::drm::get_property(card, property.0, answer, values, enums)
    })
}

/// The property `ask` describes, asked until its values and enumeration
/// fit, at most [`ATTEMPTS`] times. A name is the bytes before the first
/// zero, as C ends it; a name of more than ASCII is read with each byte
/// that is none replaced.
fn property_of(
    mut ask: impl FnMut(
        &mut raw::drm::GetProperty,
        &mut [u64],
        &mut [raw::drm::PropertyEnum],
    ) -> Result<(), Errno>,
) -> Result<Property, Errno> {
    let (mut values, mut enums) = (Vec::new(), Vec::new());
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::GetProperty::default();
        ask(&mut answer, &mut values, &mut enums)?;
        let (value_count, enum_count) = (
            widened(answer.count_values),
            widened(answer.count_enum_blobs),
        );
        if value_count <= values.len() && enum_count <= enums.len() {
            enums.truncate(enum_count);
            values.truncate(value_count);
            return Ok(Property {
                name: c_name(&answer.name),
                flags: answer.flags,
                values,
                enumeration: enums
                    .iter()
                    .map(|entry| (c_name(&entry.name), entry.value))
                    .collect(),
            });
        }
        values.resize(value_count, 0);
        enums.resize(enum_count, raw::drm::PropertyEnum::default());
    }
    Err(Errno::AGAIN)
}

/// A name the kernel wrote into a fixed array of C: its bytes up to the
/// first zero, ASCII kept, any other byte replaced by `?`.
fn c_name(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| {
            if byte.is_ascii() {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect()
}

/// `DRM_IOCTL_MODE_GETPROPBLOB`: the bytes of `blob`.
///
/// # Errors
///
/// What the kernel answered -- [`Errno::NOENT`] for no blob of that ID --
/// and [`Errno::AGAIN`] where its length kept changing.
pub fn get_blob(card: impl AsFd, blob: BlobId) -> Result<Vec<u8>, Errno> {
    let card = card.as_fd();
    blob_of(|answer, data| raw::drm::get_blob(card, blob.0, answer, data))
}

/// The blob `ask` holds, asked with room for exactly as many bytes as the
/// last answer said, at most [`ATTEMPTS`] times: the kernel copies a blob
/// only where the room given is its length exactly
/// (`drm_mode_getblob_ioctl`), and says its length either way.
fn blob_of(
    mut ask: impl FnMut(&mut raw::drm::GetBlob, &mut [u8]) -> Result<(), Errno>,
) -> Result<Vec<u8>, Errno> {
    let mut data = Vec::new();
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::GetBlob::default();
        ask(&mut answer, &mut data)?;
        let length = widened(answer.length);
        if length == data.len() {
            return Ok(data);
        }
        data.resize(length, 0);
    }
    Err(Errno::AGAIN)
}

/// `DRM_IOCTL_MODE_CREATEPROPBLOB` of `mode`: the blob a CRTC's `MODE_ID`
/// is set to, until it is destroyed ([`destroy_blob`]) or the device is
/// closed.
///
/// # Errors
///
/// What the kernel answered.
pub fn create_mode_blob(card: impl AsFd, mode: &Mode) -> Result<BlobId, Errno> {
    let card = card.as_fd();
    created(|request| raw::drm::create_mode_blob(card, &mode.0, request))
}

/// A rectangle of a framebuffer that changed since its plane's last
/// update, in the framebuffer's pixels by its edges: `left` and `top` are
/// the first column and row in it, `right` and `bottom` the first past it
/// (`struct drm_mode_rect`). A plane's `FB_DAMAGE_CLIPS` names a blob of
/// them ([`create_damage_blob`]); the kernel refuses a commit whose clip
/// is empty or reaches past its framebuffer (`drm_atomic_plane_check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageClip {
    /// The first column in it.
    pub left: i32,
    /// The first row in it.
    pub top: i32,
    /// The first column past it.
    pub right: i32,
    /// The first row past it.
    pub bottom: i32,
}

/// `DRM_IOCTL_MODE_CREATEPROPBLOB` of `clips`: the blob a plane's
/// `FB_DAMAGE_CLIPS` is set to for one commit, until it is destroyed
/// ([`destroy_blob`]) or the device is closed; the plane's state holds its
/// own reference, so a blob destroyed once its commit was made is kept as
/// long as that state is.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for no clip -- a blob of no
/// bytes -- among them.
pub fn create_damage_blob(card: impl AsFd, clips: &[DamageClip]) -> Result<BlobId, Errno> {
    let card = card.as_fd();
    let rects: Vec<raw::drm::ModeRect> = clips.iter().map(|clip| mode_rect(*clip)).collect();
    created(|request| raw::drm::create_rects_blob(card, &rects, request))
}

/// `clip` as the kernel reads it.
const fn mode_rect(clip: DamageClip) -> raw::drm::ModeRect {
    raw::drm::ModeRect {
        x1: clip.left,
        y1: clip.top,
        x2: clip.right,
        y2: clip.bottom,
    }
}

/// `DRM_IOCTL_MODE_CREATEPROPBLOB` of `data`: the blob a property that
/// takes one -- a CRTC's `CTM`, `DEGAMMA_LUT` or `GAMMA_LUT` -- is set to,
/// until it is destroyed ([`destroy_blob`]) or the device is closed.
///
/// # Errors
///
/// What the kernel answered.
pub fn create_blob(card: impl AsFd, data: &[u8]) -> Result<BlobId, Errno> {
    let card = card.as_fd();
    created(|request| raw::drm::create_blob(card, data, request))
}

/// The blob `make` made: the ID the kernel wrote into its request.
fn created(
    make: impl FnOnce(&mut raw::drm::CreateBlob) -> Result<(), Errno>,
) -> Result<BlobId, Errno> {
    let mut request = raw::drm::CreateBlob::default();
    make(&mut request)?;
    Ok(BlobId(request.blob_id))
}

/// `DRM_IOCTL_MODE_DESTROYPROPBLOB`: `blob`, which a commit made of it
/// keeps until it is replaced.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] for no blob of that ID made on
/// this open of the device.
pub fn destroy_blob(card: impl AsFd, blob: BlobId) -> Result<(), Errno> {
    raw::drm::destroy_blob(card.as_fd(), blob.0)
}

/// `DRM_IOCTL_MODE_ATOMIC`: `request`, made as `commit` says -- every
/// property of it at once, or none.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] without DRM's master,
/// [`Errno::BUSY`] for a [`Commit::Flip`] on a CRTC whose last one has not
/// completed, [`Errno::INVAL`] for a configuration the device cannot show
/// -- which [`Commit::TestModeset`] asks without showing it -- and
/// [`Errno::NOENT`] for an object or property it has not; and
/// [`Errno::PERM`], the commit not made, for a property whose value the
/// kernel takes as an address to write to, one named `*_PTR` --
/// `OUT_FENCE_PTR` --: safe code hands the kernel no address of its memory
/// to write through.
pub fn atomic_commit(
    card: impl AsFd,
    request: &AtomicRequest,
    commit: Commit,
) -> Result<(), Errno> {
    let card = card.as_fd();
    committed(request, commit, |flags, user_data, arrays| {
        let (objects, counts, properties, values) = arrays;
        raw::drm::atomic(card, flags, user_data, objects, counts, properties, values)
    })
}

/// The arrays of an atomic request, as `DRM_IOCTL_MODE_ATOMIC` reads them.
type Arrays<'a> = (&'a [u32], &'a [u32], &'a [u32], &'a [u64]);

/// The commit `ask` makes of `request`, with `commit`'s flags and number:
/// made again, the same, where a signal interrupted it.
fn committed(
    request: &AtomicRequest,
    commit: Commit,
    mut ask: impl FnMut(u32, u64, Arrays<'_>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let (objects, counts, properties, values) = request.arrays();
    io::retry_on_intr(|| {
        ask(
            commit.flags(),
            commit.user_data(),
            (&objects, &counts, &properties, &values),
        )
    })
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{
        AtomicRequest, Commit, DamageClip, Object, Plane, Property, PropertyKind, blob_of, c_name,
        committed, created, mode_rect, plane_of, plane_resources_of, properties_of, property_of,
    };
    use crate::drm::{
        ATTEMPTS, BlobId, ConnectorId, CrtcId, CrtcMask, FramebufferId, Mode, PlaneId, PropertyId,
    };
    use crate::raw;
    use crate::raw::drm::PropertyEnum;

    /// A name as the kernel writes it into a fixed array of 32 bytes.
    fn named(name: &str) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        bytes
    }

    /// Oracle: an object made of the device's number is the object the
    /// device numbers so, in a request and as a property's value; the
    /// default mode is no monitor's, of no size.
    #[test]
    fn an_object_made_of_its_number_is_the_one_the_device_numbers_so() {
        let mut request = AtomicRequest::new();
        request.set(PlaneId::new(31), PropertyId::new(9), 41);
        let mut listed = AtomicRequest::new();
        listed.set(PlaneId(31), PropertyId(9), 41);
        assert_eq!(request, listed);
        assert_eq!(CrtcId::new(41), CrtcId(41));
        assert_eq!(CrtcId::new(41).value(), 41);
        assert_eq!(FramebufferId::new(7).value(), 7);
        assert_eq!(Mode::default().size(), (0, 0));
    }

    #[test]
    fn the_planes_are_asked_for_their_number_then_read_whole() {
        let mut rooms = Vec::new();
        let planes = plane_resources_of(|answer, planes| {
            rooms.push(planes.len());
            let listed = [31, 32, 33];
            if planes.len() >= listed.len() {
                planes[..3].copy_from_slice(&listed);
            }
            answer.count_planes = 3;
            Ok(())
        });
        assert_eq!(planes, Ok(vec![PlaneId(31), PlaneId(32), PlaneId(33)]));
        assert_eq!(rooms, [0, 3]);
        assert_eq!(
            plane_resources_of(|_, _| Err(Errno::NOTTY)),
            Err(Errno::NOTTY)
        );
        let mut asked = 0;
        let growing = plane_resources_of(|answer, planes| {
            asked += 1;
            answer.count_planes = u32::try_from(planes.len() + 1).expect("small");
            Ok(())
        });
        assert_eq!((growing, asked), (Err(Errno::AGAIN), ATTEMPTS));
    }

    #[test]
    fn a_plane_says_its_crtc_its_framebuffer_the_crtcs_it_can_be_on_and_its_formats() {
        let xrgb = u32::from_le_bytes(*b"XR24");
        let argb = u32::from_le_bytes(*b"AR24");
        let mut rooms = Vec::new();
        let plane = plane_of(|answer, formats| {
            rooms.push(formats.len());
            if formats.len() >= 2 {
                formats[..2].copy_from_slice(&[xrgb, argb]);
            }
            answer.count_format_types = 2;
            answer.crtc_id = 61;
            answer.possible_crtcs = 0b101;
            Ok(())
        })
        .expect("the plane");
        assert_eq!(rooms, [0, 2]);
        assert_eq!(plane.crtc(), Some(CrtcId(61)));
        assert_eq!(plane.possible_crtcs(), CrtcMask(0b101));
        assert_eq!(plane.formats(), [xrgb, argb]);
        // The kernel's 0 is no CRTC.
        let idle = plane_of(|_, _| Ok(())).expect("the plane");
        assert_eq!(idle.crtc(), None);
        assert_eq!(idle.formats(), [0_u32; 0]);
        assert_eq!(plane_of(|_, _| Err(Errno::NOENT)), Err(Errno::NOENT));
        let mut asked = 0;
        let growing = plane_of(|answer, formats| {
            asked += 1;
            answer.count_format_types = u32::try_from(formats.len() + 1).expect("small");
            Ok(())
        });
        assert_eq!((growing, asked), (Err(Errno::AGAIN), ATTEMPTS));
    }

    #[test]
    fn an_object_s_properties_are_read_with_their_values_in_the_kernel_s_order() {
        let mut rooms = Vec::new();
        let found = properties_of(|answer, properties, values| {
            rooms.push((properties.len(), values.len()));
            if properties.len() >= 2 {
                properties[..2].copy_from_slice(&[7, 9]);
                values[..2].copy_from_slice(&[1, u64::MAX]);
            }
            answer.count_props = 2;
            Ok(())
        });
        assert_eq!(
            found,
            Ok(vec![(PropertyId(7), 1), (PropertyId(9), u64::MAX)])
        );
        assert_eq!(rooms, [(0, 0), (2, 2)]);
        // A list that shrank between the askings is what the last said.
        let mut asked = 0;
        let shrunk = properties_of(|answer, properties, values| {
            asked += 1;
            if properties.is_empty() {
                answer.count_props = 3;
            } else {
                properties[0] = 4;
                values[0] = 5;
                answer.count_props = 1;
            }
            Ok(())
        });
        assert_eq!(shrunk, Ok(vec![(PropertyId(4), 5)]));
        assert_eq!(asked, 2);
        assert_eq!(
            properties_of(|_, _, _| Err(Errno::NOENT)),
            Err(Errno::NOENT)
        );
        let mut asked = 0;
        let growing = properties_of(|answer, properties, _| {
            asked += 1;
            answer.count_props = u32::try_from(properties.len() + 1).expect("small");
            Ok(())
        });
        assert_eq!((growing, asked), (Err(Errno::AGAIN), ATTEMPTS));
    }

    #[test]
    fn a_property_says_its_name_and_its_enumeration_s_values_by_their_names() {
        let mut rooms = Vec::new();
        let found = property_of(|answer, values, enums| {
            rooms.push((values.len(), enums.len()));
            answer.name = named("type");
            // DRM_MODE_PROP_ENUM | DRM_MODE_PROP_IMMUTABLE.
            answer.flags = 0x0c;
            answer.count_values = 3;
            answer.count_enum_blobs = 3;
            if values.len() >= 3 {
                values.copy_from_slice(&[0, 1, 2]);
            }
            if enums.len() >= 3 {
                for (room, (value, name)) in
                    enums
                        .iter_mut()
                        .zip([(0, "Overlay"), (1, "Primary"), (2, "Cursor")])
                {
                    *room = PropertyEnum {
                        value,
                        name: named(name),
                    };
                }
            }
            Ok(())
        })
        .expect("the property");
        assert_eq!(rooms, [(0, 0), (3, 3)]);
        assert_eq!(found.name(), "type");
        assert_eq!(found.value_named("Primary"), Some(1));
        assert_eq!(found.value_named("Cursor"), Some(2));
        assert_eq!(found.value_named("Underlay"), None);
        assert_eq!(found.kind(), PropertyKind::Enumeration);
        assert!(found.is_immutable());
        assert!(!found.is_atomic());
        assert_eq!(found.values(), [0, 1, 2]);
        assert_eq!(
            found.enumeration()[1],
            ("Primary".to_owned(), 1),
            "{found:?}"
        );
        assert_eq!(property_of(|_, _, _| Err(Errno::NOENT)), Err(Errno::NOENT));
        let mut asked = 0;
        let growing = property_of(|answer, values, _| {
            asked += 1;
            answer.count_values = u32::try_from(values.len() + 1).expect("small");
            Ok(())
        });
        assert_eq!((growing, asked), (Err(Errno::AGAIN), ATTEMPTS));
    }

    #[test]
    fn a_device_described_holds_what_one_asked_holds() {
        let asked = plane_of(|answer, formats| {
            answer.crtc_id = 41;
            answer.possible_crtcs = 0b11;
            answer.count_format_types = 1;
            if !formats.is_empty() {
                formats[0] = 7;
            }
            Ok(())
        });
        assert_eq!(
            asked,
            Ok(Plane::new(
                Some(CrtcId::new(41)),
                CrtcMask::new(0b11),
                vec![7]
            ))
        );
        assert_eq!(CrtcMask::new(0b11).bits(), 0b11);
        for id in [0, 41, u32::MAX] {
            assert_eq!(CrtcId::new(id).id(), id);
            assert_eq!(ConnectorId::new(id).id(), id);
            assert_eq!(PlaneId::new(id).id(), id);
            assert_eq!(PropertyId::new(id).id(), id);
        }
        let property = property_of(|answer, values, _| {
            answer.name = named("alpha");
            answer.flags = 0x02;
            answer.count_values = 2;
            if values.len() == 2 {
                values.copy_from_slice(&[0, 0xffff]);
            }
            Ok(())
        });
        assert_eq!(
            property,
            Ok(Property::new(
                "alpha".to_owned(),
                0x02,
                vec![0, 0xffff],
                Vec::new()
            ))
        );
    }

    #[test]
    fn a_property_s_kind_is_its_flags_legacy_bit_or_its_extended_number() {
        // The flags drm_mode.h gives each kind, and the atomic and
        // immutable bits beside them.
        for (flags, kind, word) in [
            (0x02, PropertyKind::Range, "range"),
            (0x08, PropertyKind::Enumeration, "enum"),
            (0x10, PropertyKind::Blob, "blob"),
            (0x20, PropertyKind::Bitmask, "bitmask"),
            (0x40, PropertyKind::Object, "object"),
            (0x80, PropertyKind::SignedRange, "signed-range"),
            (0x8000_0040, PropertyKind::Object, "object"),
            (0x0c0, PropertyKind::Other(0x0c0), "other"),
        ] {
            assert_eq!(PropertyKind::of(flags), kind, "{flags:#x}");
            assert_eq!(kind.word(), word);
        }
        let atomic = property_of(|answer, _, _| {
            answer.name = named("FB_ID");
            answer.flags = 0x8000_0040;
            answer.count_values = 0;
            Ok(())
        })
        .expect("the property");
        assert!(atomic.is_atomic());
        assert!(!atomic.is_immutable());
        assert_eq!(atomic.values(), [0_u64; 0]);
        assert_eq!(atomic.enumeration(), []);
    }

    #[test]
    fn a_name_is_its_bytes_before_the_first_zero_with_no_byte_beyond_ascii() {
        assert_eq!(c_name(&named("CRTC_ID")), "CRTC_ID");
        assert_eq!(c_name(b"EDID"), "EDID");
        assert_eq!(c_name(&[b'a', 0xff, b'b', 0, b'c']), "a?b");
        assert_eq!(c_name(&[]), "");
    }

    #[test]
    fn a_blob_is_asked_for_its_length_then_read_whole() {
        let edid: Vec<u8> = (0..=255).collect();
        let mut rooms = Vec::new();
        // The kernel's way: the bytes copied only into room of exactly
        // the blob's length.
        let kernel = |blob: &[u8], answer: &mut crate::raw::drm::GetBlob, data: &mut [u8]| {
            if data.len() == blob.len() {
                data.copy_from_slice(blob);
            }
            answer.length = u32::try_from(blob.len()).expect("small");
        };
        let read = blob_of(|answer, data| {
            rooms.push(data.len());
            kernel(&edid, answer, data);
            Ok(())
        });
        assert_eq!(read, Ok(edid.clone()));
        assert_eq!(rooms, [0, 256]);
        // A blob made is named by the ID the kernel wrote.
        let made = created(|request| {
            request.blob_id = 41;
            Ok(())
        });
        assert_eq!(made, Ok(BlobId(41)));
        assert_eq!(created(|_| Err(Errno::NOTTY)), Err(Errno::NOTTY));
        // A clip is handed to the kernel edge for edge.
        let clip = DamageClip {
            left: -3,
            top: 5,
            right: 7,
            bottom: i32::MAX,
        };
        assert_eq!(
            mode_rect(clip),
            raw::drm::ModeRect {
                x1: -3,
                y1: 5,
                x2: 7,
                y2: i32::MAX,
            }
        );
        // A blob that shrank between two askings is asked again with
        // the room it says now, not read from the room it had.
        let mut asked = 0;
        let shrunk = blob_of(|answer, data| {
            asked += 1;
            let now = if asked == 1 { &edid[..] } else { &edid[..128] };
            kernel(now, answer, data);
            Ok(())
        });
        assert_eq!(shrunk, Ok(edid[..128].to_vec()));
        assert_eq!(asked, 3);
        assert_eq!(blob_of(|_, _| Ok(())), Ok(Vec::new()));
        assert_eq!(blob_of(|_, _| Err(Errno::NOENT)), Err(Errno::NOENT));
        let mut asked = 0;
        let growing = blob_of(|answer, data| {
            asked += 1;
            answer.length = u32::try_from(data.len() + 1).expect("small");
            Ok(())
        });
        assert_eq!((growing, asked), (Err(Errno::AGAIN), ATTEMPTS));
    }

    #[test]
    fn an_atomic_request_lists_each_object_once_with_the_last_value_of_each_property() {
        let mut request = AtomicRequest::new();
        assert_eq!(request.arrays().0, [0_u32; 0]);
        request.set(ConnectorId(40), PropertyId(1), CrtcId(61).value());
        request.set(CrtcId(61), PropertyId(2), 1);
        request.set(PlaneId(70), PropertyId(3), 90);
        request.set(CrtcId(61), PropertyId(4), 41);
        // Set again: replaced, in its place.
        request.set(CrtcId(61), PropertyId(2), 0);
        let (objects, counts, properties, values) = request.arrays();
        assert_eq!(objects, [40, 61, 70]);
        assert_eq!(counts, [1, 2, 1]);
        assert_eq!(properties, [1, 2, 4, 3]);
        assert_eq!(values, [61, 0, 41, 90]);
    }

    #[test]
    fn every_object_is_named_by_its_kernel_type() {
        assert_eq!(
            Object::from(CrtcId(1)),
            Object {
                id: 1,
                kind: 0xcccc_cccc
            }
        );
        assert_eq!(Object::from(ConnectorId(2)).kind, 0xc0c0_c0c0);
        assert_eq!(Object::from(PlaneId(3)).kind, 0xeeee_eeee);
    }

    #[test]
    fn a_commit_is_tested_made_blocking_or_flipped_with_an_event() {
        assert_eq!(Commit::TestModeset.flags(), 0x0100 | 0x0400);
        assert_eq!(Commit::Modeset.flags(), 0x0400);
        assert_eq!(Commit::Flip(7).flags(), 0x0200 | 0x01);
        assert_eq!(Commit::Flip(7).user_data(), 7);
        assert_eq!(Commit::Modeset.user_data(), 0);
        assert_eq!(Commit::TestModeset.user_data(), 0);
        // A test of a commit that needs no mode set: TEST_ONLY, as the
        // flip it stands for is made, without a wait.
        assert_eq!(Commit::Test.flags(), 0x0100 | 0x0200);
        assert_eq!(Commit::Test.user_data(), 0);
    }

    #[test]
    fn a_commit_a_signal_interrupted_is_made_again_the_same() {
        // drm_mode_atomic_ioctl's interruptible modeset locks, and its
        // interruptible wait for the CRTC's earlier commit, answer EINTR
        // before the new state is swapped in.
        let mut request = AtomicRequest::new();
        request.set(PlaneId(70), PropertyId(3), 90);
        request.set(CrtcId(61), PropertyId(2), 1);
        let mut asked = Vec::new();
        let made = committed(&request, Commit::Flip(9), |flags, user_data, arrays| {
            let (objects, counts, properties, values) = arrays;
            asked.push((
                flags,
                user_data,
                objects.to_vec(),
                counts.to_vec(),
                properties.to_vec(),
                values.to_vec(),
            ));
            if asked.len() < 3 {
                Err(Errno::INTR)
            } else {
                Ok(())
            }
        });
        assert_eq!(made, Ok(()));
        let once = (
            0x0200 | 0x01,
            9,
            vec![70, 61],
            vec![1, 1],
            vec![3, 2],
            vec![90, 1],
        );
        assert_eq!(asked, [once.clone(), once.clone(), once]);
        // Any other refusal is the caller's, asked once.
        let mut refusals = 0;
        let refused = committed(&request, Commit::TestModeset, |flags, user_data, _| {
            refusals += 1;
            assert_eq!((flags, user_data), (0x0100 | 0x0400, 0));
            Err(Errno::INVAL)
        });
        assert_eq!((refused, refusals), (Err(Errno::INVAL), 1));
    }
}
