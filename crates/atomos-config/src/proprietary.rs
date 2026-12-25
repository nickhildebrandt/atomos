// SPDX-License-Identifier: Apache-2.0

//! What the project's one consent for everything proprietary takes on a
//! machine (the owner, 2026-12-18; Q-521, amending Q-068;
//! [decision 0118](../../../docs/decisions/0118-one-consent-for-everything-proprietary.md)).
//!
//! Every project writes `proprietary: true` or `proprietary: false`, a
//! choice of its own file ([`crate::choices`]): whether its images take what
//! is not free -- **processor microcode**, **non-free firmware** for the
//! hardware (graphics, wireless, audio, network and storage cards) and the
//! **codecs under patent pools** (H.264, HEVC, VC-1, AAC). It is one consent
//! rather than three: each part is somebody else's licence or patent the
//! project accepts, and the three together are what makes current hardware
//! work and keeps a processor's published flaws fixed.
//!
//! `true` is recommended (rules.md, D2, rung 2): it is best everywhere -- the
//! vendors' security fixes, hardware that comes up -- and inconvenient only
//! for a project whose licence policy or patent position forbids it. `false`
//! is a weakening the project acknowledges
//! ([`crate::warnings::PROPRIETARY_LEFT_OUT`]), said with what it costs on
//! each machine ([`left_out`]). NVIDIA's own driver is none of it, either
//! way: there is nouveau alone (Q-072).
//!
//! What the consent takes follows from what atomos knows of the hardware,
//! and from nothing else (Q-465, Q-466):
//!
//! - **On a real machine**, the microcode of both vendors -- the processor
//!   is not known when the image is built, and the other vendor's is inert
//!   -- and every firmware file the drivers of its network, its storage and
//!   each hardware category it names ask for, whose licence is not free
//!   (the `kernel` module's, from linux-firmware's release and SOF's:
//!   roadmap M24.15); the free ones it lays whatever the project says.
//! - **On a virtual machine**, neither: the kernel does not load microcode
//!   under a hypervisor -- `check_loader_disabled_bsp()` keeps the loader
//!   off where CPUID leaf 1 sets ECX bit 31 -- as the host applies its
//!   processor's, and virtual hardware needs no firmware: a `vm` target
//!   carries none, whatever hardware category it names (Q-466).
//! - **Codecs under patent pools** wherever something decodes video or
//!   sound: the graphics categories' VA-API drivers, which Debian builds
//!   with H.264, HEVC and VC-1 in them (VDPAU, whose one device is an X
//!   display's, no category takes: Q-301); and, with a desktop session,
//!   GStreamer's bad, ugly and libav sets, which its apps play through (the
//!   `media` module's, decision 0220).
//!
//! What `false` keeps out, the build holds every image to: no package of
//! Debian's `non-free` or `non-free-firmware`, none built from a source of
//! [`PATENT_POOL_SOURCES`] and none of [`PATENT_POOL_BINARIES`], whatever
//! asks for it -- and what it does not keep out is said as plainly
//! ([`RESIDUE`]): Mesa's Vulkan drivers, which a graphics category needs,
//! decode H.264 and H.265 through Vulkan Video, and Mesa's shared library
//! carries the same decoders, which nothing reaches without the VA-API and
//! VDPAU drivers.

use crate::schema::{Config, Target};

/// Whether the project's images take what is proprietary at all: its
/// `proprietary`, the consent the build holds every image to.
#[must_use]
pub fn taken(config: &Config) -> bool {
    config.proprietary.value
}

/// What a machine's image takes of what is proprietary: decided here, for
/// every module that installs any of it, and nowhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parts {
    /// On a real machine of a project that consents: the processor
    /// microcode of both vendors, loaded early from the UKI, and every
    /// firmware file whose licence is not free, of each family the machine
    /// takes -- its network's and storage's, each hardware category's. The
    /// free files are laid whatever the project says (the `kernel` module's,
    /// roadmap M24.15); a `vm` target carries neither (Q-466).
    pub microcode_and_firmware: bool,
    /// Codecs under patent pools where the machine decodes media -- a
    /// graphics category's VA-API drivers, a desktop session's
    /// GStreamer sets: in a project that consents.
    pub codecs: bool,
}

/// What the machine's image takes of what is proprietary.
#[must_use]
pub fn parts(config: &Config) -> Parts {
    let consents = taken(config);
    Parts {
        microcode_and_firmware: consents && config.target.value != Target::Vm,
        codecs: consents,
    }
}

/// The source packages of Debian's `main` whose every package carries a
/// codec under a patent pool -- H.264, HEVC, VC-1 or AAC -- each with what
/// it carries: none of their packages is in an image of a project that
/// takes nothing proprietary, whatever asks for it. Debian ships them in
/// `main` because the code is free; the patents are not, which is why they
/// are the consent's and named here, where no component says it.
pub const PATENT_POOL_SOURCES: &[(&str, &str)] = &[
    (
        "chromium",
        "a browser Debian builds with proprietary_codecs, H.264 and AAC in its own FFmpeg",
    ),
    ("faad2", "an AAC decoder"),
    ("ffmpeg", "H.264, HEVC, VC-1 and AAC, decoded and encoded"),
    (
        "gst-libav1.0",
        "GStreamer's elements of FFmpeg: H.264, HEVC, VC-1 and AAC",
    ),
    ("gst-plugins-ugly1.0", "GStreamer's H.264 encoder, x264's"),
    (
        "intel-media-driver",
        "Intel's VA-API driver: H.264, HEVC and VC-1, decoded and encoded",
    ),
    (
        "intel-vaapi-driver",
        "Intel's older VA-API driver: H.264 and VC-1",
    ),
    ("kvazaar", "an HEVC encoder"),
    ("libde265", "an HEVC decoder"),
    (
        "onevpl-intel-gpu",
        "Intel's oneVPL runtime: H.264 and HEVC, decoded and encoded",
    ),
    (
        "openh264",
        "an H.264 codec, built by Debian and so outside the licence Cisco's own build carries",
    ),
    ("vo-aacenc", "an AAC encoder"),
    ("x264", "an H.264 encoder"),
    ("x265", "an HEVC encoder"),
];

/// The packages that carry a codec under a patent pool of a source that
/// builds free ones beside them -- Mesa's -- each with what it carries:
/// refused as [`PATENT_POOL_SOURCES`]' are, by their own names.
pub const PATENT_POOL_BINARIES: &[(&str, &str)] = &[
    (
        "mesa-va-drivers",
        "Mesa's VA-API drivers, which Debian builds with H.264, HEVC and VC-1",
    ),
    (
        "mesa-vdpau-drivers",
        "Mesa's VDPAU drivers, which Debian builds with H.264, HEVC and VC-1",
    ),
];

/// What carries a codec under a patent pool and stays where a graphics
/// category is written, the project's consent or not: Debian builds no Mesa
/// without, and a graphics card has no other drivers (roadmap M3.77).
pub const RESIDUE: &str = "Mesa's Vulkan drivers, which the category needs, still decode H.264 \
                           and H.265 through Vulkan Video, which Debian builds into them, and \
                           Mesa's shared library, which OpenGL needs, carries the same decoders, \
                           which no interface reaches without the VA-API and VDPAU drivers";

/// What of a codec under a patent pool the package `name`, built from
/// `source`, carries -- where [`PATENT_POOL_SOURCES`] or
/// [`PATENT_POOL_BINARIES`] names it.
#[must_use]
pub fn patent_pool(name: &str, source: &str) -> Option<&'static str> {
    PATENT_POOL_BINARIES
        .iter()
        .find(|(binary, _)| *binary == name)
        .or_else(|| {
            PATENT_POOL_SOURCES
                .iter()
                .find(|(listed, _)| *listed == source)
        })
        .map(|(_, carries)| *carries)
}

/// What the machine goes without, where its project takes nothing
/// proprietary: each part a sentence of what it costs here -- and, where a
/// graphics category is written, what it keeps. Nothing where the project
/// consents, or where nothing proprietary would be taken -- a virtual
/// machine without a graphics category or a desktop session.
#[must_use]
pub fn left_out(config: &Config) -> Vec<String> {
    if taken(config) {
        return Vec::new();
    }
    let categories = crate::schema::hardware::chosen(&config.hardware);
    let mut out = Vec::new();
    if config.target.value != Target::Vm {
        out.push(
            "processor microcode: no fix its vendor published since the machine's own firmware \
             was made is applied -- nearly every one is a published flaw of the processor"
                .to_owned(),
        );
        out.push(
            "the general firmware under a vendor's own terms: a network or storage card whose \
             firmware is not free stays dark"
                .to_owned(),
        );
    }
    // Every category of a real machine takes firmware of its own where the
    // project consents; a `vm` target carries none (Q-466).
    let named: Vec<&str> = categories.iter().map(|category| category.word()).collect();
    if !named.is_empty() && config.target.value != Target::Vm {
        out.push(format!(
            "the firmware of {} (hardware) under a vendor's own terms: most wireless cards, \
             current graphics cards' acceleration and Intel's audio processors do not start \
             without it",
            named.join(", ")
        ));
    }
    if categories.iter().any(|category| category.is_graphics()) {
        out.push(format!(
            "hardware video decoding through VA-API: Debian builds Mesa's and Intel's drivers \
             for it with H.264, HEVC and VC-1 in them, so none is installed, and the graphics \
             card decodes no video through it, AV1 and VP9 included -- while {RESIDUE}"
        ));
    }
    if crate::media::framework(config) {
        out.push(
            "the desktop session's codecs under patent pools: GStreamer's bad, ugly and libav \
             sets are not installed, so its apps play no H.264, HEVC or AAC and decode nothing \
             through the graphics card -- nor VP8, VP9 or AV1, whose decoders are FFmpeg's and \
             the bad set's, libvpx's never played through; Vorbis, Opus, FLAC and Theora play"
                .to_owned(),
        );
    }
    out
}
