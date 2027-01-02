// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `drm/drm_mode.h` (Linux 6.12), in
//! place of the drm crate (decision 0157).
//!
//! The device's objects, each by the number the device gave it: the CRTCs,
//! connectors, encoders, framebuffers, planes, properties and blobs a card
//! names in its answers, and the set of CRTCs an encoder or a plane can be
//! on.

/// A CRTC: what scans a framebuffer out in a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CrtcId(pub(super) u32);

/// A connector: where a display is plugged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectorId(pub(super) u32);

/// An encoder: what turns a CRTC's pixels into a connector's signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncoderId(pub(super) u32);

/// A framebuffer: a buffer object as a CRTC scans it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FramebufferId(pub(super) u32);

/// A plane: a framebuffer, or a part of one, that a CRTC blends onto what
/// it shows -- the primary plane under everything, a cursor plane on top.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlaneId(pub(super) u32);

/// A property of a CRTC, a connector or a plane, by the ID the device gave
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PropertyId(pub(super) u32);

/// A blob: bytes the kernel holds for a property -- a connector's EDID, a
/// CRTC's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobId(pub(super) u32);

impl CrtcId {
    /// The CRTC the device numbers `id`: one described, not asked -- a
    /// recorded device's, or a test's. Called outside this crate by
    /// atomos-compositor's unit tests of `kms` and atomos-hardware-harness's
    /// unit tests of `capture::kms`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The number the device gave it.
    #[must_use]
    pub const fn id(self) -> u32 {
        self.0
    }

    /// The CRTC as a property's value: what a connector's or a plane's
    /// `CRTC_ID` is set to.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0 as u64
    }
}

impl ConnectorId {
    /// The connector the device numbers `id`, described, not asked. Called
    /// outside this crate by atomos-hardware-harness's unit tests of
    /// `capture::kms`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The number the device gave it.
    #[must_use]
    pub const fn id(self) -> u32 {
        self.0
    }
}

impl PlaneId {
    /// The plane the device numbers `id`, described, not asked. Called
    /// outside this crate by atomos-compositor's unit tests of `kms` and
    /// atomos-hardware-harness's unit tests of `capture::kms`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The number the device gave it.
    #[must_use]
    pub const fn id(self) -> u32 {
        self.0
    }
}

impl PropertyId {
    /// The property the device numbers `id`, described, not asked. Called
    /// outside this crate by atomos-compositor's unit tests of `kms` and
    /// atomos-hardware-harness's unit tests of `capture::kms`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The number the device gave it.
    #[must_use]
    pub const fn id(self) -> u32 {
        self.0
    }
}

impl FramebufferId {
    /// The framebuffer numbered `id`, for fakes alone ([`CrtcId::new`]).
    /// Called outside this crate by atomos-compositor's unit tests of `kms`
    /// and of `kms::cursor`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The framebuffer as a plane's `FB_ID`.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0 as u64
    }
}

impl BlobId {
    /// The blob as a property's value: what a CRTC's `MODE_ID` is set to.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0 as u64
    }

    /// The blob a property's `value` names; none for the kernel's 0, which
    /// is no blob, or a value no blob ID can be.
    #[must_use]
    pub fn of(value: u64) -> Option<Self> {
        u32::try_from(value).ok().filter(|&id| id != 0).map(Self)
    }
}

/// The CRTCs an encoder or a plane can be on: bit `n` for the `n`th CRTC
/// of the device's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrtcMask(pub(super) u32);

impl CrtcMask {
    /// The CRTCs `bits` name, described, not asked. Called outside this
    /// crate by atomos-hardware-harness's unit tests of `capture::kms`.
    #[must_use]
    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    /// Its bits: bit `n` for the `n`th CRTC.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}
