# 0223 -- The Camera reaches cameras only through the Camera portal and PipeWire, in a pipeline of its own without `camerabin`

**Date:** 2026-12-21 · **Status:** amended; accepted (the port agent's, within the
owner's decision that GNOME's apps are ported to Rust, roadmap M22.30, and
the rulebook's R22.17, R22.20 and R22.22); amended 2026-12-22 by the
owner's order of the best way for every camera (points 3 and 5, the
departure; see the amendment at the end) · **Paragraphs:** §3, §4, §12 ·
[the port's specification](../desktop/ports/camera.md) ·
[measurement 0164](../measurements/0164-the-camera-s-video-encoder.md) ·
**Amended by:** [0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md),
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (the pipeline: atomos Media in GStreamer's place),
[0421](0421-one-picture-library-of-atomos-s-own.md) (the photo's JPEG by
`atomos-jpeg`'s encoder; `jpegenc` ends); amended 2026-12-30 (a picture is
the first frame after the shutter, copied; see the amendment at the end)

> **Amended 2026-12-22** (Nick, voice, 23:43 and 23:46, D-20261222-2343,
> D-20261222-2346): a video is recorded on the graphics processor where it
> can -- H.264 where the consent to patent-pool formats is given, a free
> format otherwise -- and by libvpx on the processor as the fallback, and
> fully adjustable by the project's setting and the machine. The formats
> below are interim until the block cameraencode.

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place). The Camera still reaches cameras only
> through the Camera portal and PipeWire (R22.22), and no element of
> another's -- `camerabin` or its like -- returns. Its pipeline of
> GStreamer's goes with its port onto the engine (the briefs uimediahost3,
> uimediahost4 and the Camera's port), which deletes it in the same block:
> the camera's frames come by `atomos-pipewire`'s stream client into the
> app, a DMA-BUF handed to the compositor as it is for the viewfinder;
> videos are encoded and muxed in the confined worker `atomos-media-host`,
> the card first. FFmpeg decodes no still picture (decision 0235): a
> camera's MJPEG is decoded by atomos-picture's JPEG decoder inside the
> worker, and stills are written by atomos-picture-write -- the study's
> reading that a camera's frames are untrusted images, so the card's
> JPEG decoder is not used either, is the coordinator's to confirm. The pass-through
> element `atomoscameradmadrm`, `gtk4paintablesink`, `pipewiresrc`,
> `gstreamer-base` and `gstreamer-video` leave with it; the amendment
> below of 2026-12-22 keeps its substance -- nothing touches a frame
> between the camera and the screen -- in the rulebook's rewritten
> R22.18.
> **Amended 2026-12-27** (block stopgapwords; D-20261226-1701): that
> interim has ended. The block cameraencode built what
> [decision 0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md)
> decides (the record dated 2026-12-23): a video is recorded by the first encoder of one table the
> machine has and plays, the graphics processor's first; the formats below
> stand only as that record amends them.

## Context

GNOME Camera (Snapshot, `main` at 6a81ba8) reaches a camera through the
Camera portal and PipeWire, as R22.22 asks, but builds its pipeline on
`camerabin` from GStreamer's "bad" plugins, wraps the camera in
`wrappercamerabinsrc`, draws through `glsinkbin`, records VP8 in WebM by
default and H.264 in MP4 where an encoder exists, ignores libcamera's
mounting rotation (#364), titles its videos "Audio" (#150) and breaks the
file of a recording whose window closes (#314). Its own issue #166 proposes
replacing `camerabin` by plain PipeWire sources.

The portal of atomos's own (M22.42, its Camera in M22.44) has not landed;
Debian's xdg-desktop-portal serves the interface until then. The brief of
the first slice asked for a test on `vivid`, the kernel's virtual video
driver, which every atomos image blocks and does not ship (Q-064,
`hardening:not_shipped/test_drivers`).

## Decision

1. **The portal's standard interface, spoken through GDBus.** The program
   asks `org.freedesktop.portal.Camera` version 1 -- `AccessCamera` with a
   token unique among its requests, answered by the request's `Response`
   on the path the specification gives, subscribed to before the call, and
   `OpenPipeWireRemote` -- through GDBus on GLib's main context, as every
   GLib process of atomos speaks D-Bus (decision 0150). No `ashpd`, and no
   interface of atomos's own: M22.44 serves the same one.
2. **The cameras by GStreamer's device provider for PipeWire**, handed the
   portal's descriptor before it starts, on a worker thread; each device
   makes its own `pipewiresrc`, named by the app id. V4L2 or libcamera is
   PipeWire's choice of plugin; the program reads libcamera's location and
   rotation where they are given. The model chooses which camera and which
   mode, as a pure function of what the provider lists.
3. **A pipeline of the base and good plugins**, `camera ! capsfilter !
   [jpegdec] ! videoconvert ! videoflip ! tee`, the viewfinder a
   `gtk4paintablesink` in a `GtkGraphicsOffload` (R22.17), a picture the
   viewfinder's last frame encoded by `appsrc ! videoconvert ! jpegenc !
   filesink` apart from the stream, a video a branch added to the tee while
   it records. No `camerabin`.
4. **VP9 and Opus in WebM**, `vp9enc deadline=1 cpu-used=8 row-mt=true`
   on the machine's processors up to eight, at upstream's 0.1 bit a pixel:
   royalty-free (R22.20), and 1.3 to 43 times less processor time than
   upstream's VP8 at the same speed setting (measurement 0164). The muxer
   offsets its streams to zero and carries the file's name as its title;
   the video's sound is the session's default microphone by `pulsesrc`, as
   the Sound Recorder's (decision 0111). *Amended by 0266:* the
   microphone is the one chosen, or none; AV1 by SVT-AV1 may be chosen
   where present (measurement 0185).
5. **Orientation before the tee**: `videoflip` corrects libcamera's
   rotation, counter-clockwise as libcamera defines it, for the viewfinder,
   a picture and a video alike; the mirror of a front camera is the
   viewfinder widget's alone, and nothing written is mirrored. *Amended by
   0266:* whether the viewfinder mirrors is the person's setting, on by
   default.
6. **A recording ends by an end of stream** through its branch, and the
   branch is taken away when the file sink has it; the tee lets the branch
   go before the end enters it, since an ended branch answers further
   frames with an end the tee passes back to the camera. A window closing
   while it records waits for that, five seconds at most. A recording branch
   that fails is said and taken away, and the camera shows on.
7. **The camera-in-use indicator is the shell's reading of the PipeWire
   graph** -- a running `Video/Source` node linked to a client, the client
   named by the portal's `pipewire.access.portal.app_id` -- never the app's
   own word (roadmap M22.93).
8. **The virtual camera is a PipeWire node, and only that**
   (`pipewiresink mode=provide` with `media.class=Video/Source` and
   `media.role=Camera`, the role by which the portal's remote shows a node
   to the app): it exercises the portal and PipeWire path the app uses
   with no driver in any image. The window tests run it now, on the host:
   a PipeWire daemon of the test's own on a private runtime directory,
   with no session daemon behind it, the camera node on it, the fake
   portal handing over a connection to its socket, and the session's
   `pipewiredeviceprovider` and `pipewiresrc` taking it -- the descriptor,
   the provider, the source, a picture and a video. The QEMU acceptance
   (roadmap M22.92) runs the same node in the image. **No `vivid`**:
   Q-064 stands, and a blocked module is shipped in no image, the test
   image included (the coordinator, on the review of the first slice);
   PipeWire's V4L2 plugin, a UVC camera's formats and hot-plug are the
   test laptop's real camera's to prove (roadmap M22.33).
9. **No `IsCameraPresent`.** The program does not ask it before access: a
   camera plugged in later appears on the remote, which the device
   provider follows, where an answer of "none" taken as final left the
   window on its absent page for good.

## Consequences

- The program needs `gstreamer1.0-gtk4`, `gstreamer1.0-pipewire` and
  `gstreamer1.0-pulseaudio` beside the base and good plugins; the image's
  module (M22.92) installs them, and `ci/host-setup.sh` installs all three
  and `pipewire` for the window tests, without recommends, masking the
  user units `pipewire.socket` and `pipewire.service` where it brings
  PipeWire to the machine, so that no test leans on a session daemon.
  *Amended 2026-12-25 (block vmtools; archreview-r27, R27-10):* on a gate
  host (`ci/host-setup.sh --slots`, its group `lanes`) they are masked
  whatever was there before and stopped where they run, so that every
  gate host is in one state, and the preflight checks it (the setting
  `pipewire-session` of `ci/tools.tsv`: the socket and the service
  masked, and no PipeWire served by the run's own manager); a person's
  own machine that had PipeWire before keeps its session.
- Without a portal the Camera shows its failure page; there is no path
  around the portal (R22.22).
- **A named, temporary departure from the rulebook's [A] rules R22.17
  and R22.18** (closed in the code by the amendment of 2026-12-22; its
  proof on the laptop's camera is still M22.33's), accepted by the
  coordinator on the review of the first slice until it is measured on the
  test laptop's camera, and told to the owner: `videoconvert` and
  `videoflip` before the tee hand the viewfinder system memory, so a
  camera's DMA-BUF frames are copied once before `GtkGraphicsOffload` sees
  them, and the front camera's mirror is a CSS `transform` on the
  offloaded `GtkPicture` (`data/style.css`), which may keep GTK from
  offloading it. A UVC camera's YUY2, which `gtk4paintablesink` does not
  take from system memory on GTK 4.18, needs the conversion; a libcamera
  camera's DMA-BUF does not. Roadmap M22.33 measures the copy and the
  offload on the laptop's camera and removes the departure: a viewfinder
  branch that takes `memory:DMABuf` directly where the caps say so, its
  rotation and mirror applied by GTK.
- `pipewiresrc` waits for its stream's link within its state change, on
  the thread that plays it -- the Camera's main thread: milliseconds where
  the session manager links it, at most its 30 s where none does. *Amended
  by 0266:* the change to playing runs on `GStreamer`'s own thread.
- Hardware encoders wait for the same measurements (ME-4); AV1 in software
  was measured (measurement 0185) and is the person's choice (0266).
  *Amended 2026-12-23 by
  [decision 0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md):*
  the graphics processor's encoders by VA-API come first, by the owner's
  decision of 2026-12-22; the laptop's measurement of them is roadmap
  M22.299's, and AV1 is no longer a choice of the person's.

## Amendment (2026-12-22, block camerapath): the best way for every camera

The owner (voice, 2026-12-22 ~11:40): "the direct path always makes more
sense. Always take the best way available, for internal cameras, USB
cameras, whatever exists: the fastest, most efficient and most
sensible." The copy the first slice accepted until measured is allowed
only until then; the processor works on a frame only where nothing better
exists, and says so in the journal.

**What Debian 13's stack does, read from its sources.** PipeWire 1.4.2's
V4L2 plugin exports a UVC camera's buffers as DMA-BUFs
(`v4l2-utils.c`, `VIDIOC_EXPBUF`, where the consumer allows `DmaBuf`), and
its libcamera plugin hands over libcamera's DMA-BUFs; neither names a DRM
format modifier for their plain layout (`libcamera-utils.cpp` names one
only where it is not zero). `pipewiresrc` makes `DMA_DRM` caps only for a
format with a modifier, a mandatory property (`gstpipewireformat.c`), so it
describes these frames by system memory's caps and wraps them in
GStreamer's DMA-BUF memory, allowing `DmaBuf`, `MemFd` and `MemPtr`
(`gstpipewiresrc.c`). `gtk4paintablesink` 0.13.5 imports a DMA-BUF only
under `DMA_DRM` caps and takes no YUV format from system memory
(`frame.rs`; 0.14.2 imports DMA-BUF memory under any caps, not in Debian
13). GTK 4.18 offloads a texture under any dihedral transform, inner or
outer (`gsk/gskoffload.c`), so the first slice's CSS mirror did not keep
it from offloading; the copy did. All of this is read, not measured: the
laptop's camera confirms it (M22.33).

**Decided, amending points 3 and 5:**

1. **One pipeline, the steps' abilities choosing:** `camera !
   capsfilter ! [decoder] ! tee`, the viewfinder `queue !
   atomoscameradmadrm ! converter ! gtk4paintablesink`.
   `atomoscameradmadrm` is the Camera's own pass-through element
   (`src/dmadrm/`): for frames whose buffers show them to be DMA-BUFs --
   the first, and any after it whose memory changes -- it offers, first,
   the `DMA_DRM` caps of the linear DRM fourcc of their format -- the same
   bytes -- and system memory's after them; the sink takes the DMA-BUF
   wherever the format is among the display's DMA-BUF formats.
   The converter passes a DMA-BUF and a format GTK takes from system
   memory untouched, and converts only what GTK takes neither way -- on
   the graphics processor where it can (point 6). R22.18, reworded to its
   substance by the coordinator (2026-12-22): no element touches the frame
   between the camera and the sink; both steps pass the camera's buffer
   on as it is. No case per camera class: a UVC
   camera's YUYV or NV12, libcamera's DMA-BUFs (an IPU6 behind Debian 13's
   software ISP among them) and a virtual camera's shared memory take the
   one pipeline.
2. **JPEG decoded by the graphics processor first:** the decoders in
   order, `vajpegdec` (VA-API, where the machine's VA driver decodes JPEG)
   then `jpegdec`. The graphics decoder's own failure before the first
   frame leaves that camera to the processor's, said at `notice`: not
   made or not linked (`Error::Decoding`), not opened (its error on the
   bus as the pipeline fails to start, on `GStreamer`'s thread since
   decision 0266), the camera's caps refused (its
   answer to the caps filter's accept-caps query, said as the decoder's
   error rather than the stream's `not-negotiated`), or an error of its
   own in the stream. A camera that fails elsewhere -- its source not
   starting, its stream failing -- is the camera's failure and is not
   played again. A
   decoder whose sink template does not take the camera's caps as they
   are gets `jpegparse` before it: `vajpegdec` asks for `sof-marker`,
   `colorspace` and `sampling`, which only the frames' headers say. A
   decoder fails the stream after 30 frames in a row it could not decode
   (`max-errors`; GStreamer's default passes over every error, which
   would leave a camera the VA driver cannot decode black, not failed).
   This takes the VA plugin of the "bad" set where it is installed, beside
   point 3's base and good plugins: R22.18 names `va*dec` first already.
   Upstream registers `vajpegdec` at rank `NONE`, unproven for automatic
   choice; the laptop's UVC camera proves it (M22.33), and the fallback
   keeps a camera it fails working.
3. **Point 5 amended: the viewfinder is turned and mirrored by GTK**, the
   paintable's `orientation`, a transform of the graphics processor's
   drawing that GTK hands the compositor as the buffer's transform; the
   CSS mirror is gone. Whether it mirrors is the person's setting (decision
   0266, on by default), the same transform turned again as the setting
   changes. A picture (the tee's last frame) and a video are
   turned by `videoflip` in their own branches, never mirrored: their
   encoders are the processor's. A capture's frames from the graphics
   processor's decoder are brought to system memory by `vapostproc`.
4. **Said in the journal** once the first frame is shown: the way, and
   why not a better one -- `info` where the graphics processor does all
   of it, `notice` where the processor decodes, converts, copies or draws
   (`atomos_camera_model::path`; the diagnostics standard, the owner,
   2026-12-22). The drawing counts (the coordinator, 2026-12-22, on the
   review): GTK draws the window with the processor where its renderer is
   Cairo, and so does Mesa where the compositor offers neither
   `zwp_linux_dmabuf_v1` nor `wl_drm` -- Mesa's Wayland platform uses the
   graphics processor only through one of them and its software
   rasteriser otherwise. Both are read, not guessed: the renderer's type
   from GTK, the compositor's globals from GDK's Wayland registry. GTK
   exposes no GL renderer string, so a software GL on a compositor that
   does offer DMA-BUFs (a graphics processor without a Mesa driver) is the
   one case the line cannot name; the laptop's `GDK_DEBUG=opengl` does.
   The sink keeps no last sample: a picture is the tee's last frame, and
   the camera's buffers are not held one more time for nothing.

5. **The camera's caps are not renegotiated** once it plays: a request
   for it (a recording's branch linked to the tee asks for one) stops at
   the capsfilter, whose caps fix the camera's anyway. `pipewiresrc` 1.4
   answers one by reconnecting its stream and taking back every buffer,
   those the viewfinder and a picture still hold among them
   (`gst_pipewire_src_negotiate`: "disconnect capture"); the window tests'
   PipeWire camera crashed on it while recording.
6. **A format GTK takes neither as a DMA-BUF nor from system memory is
   converted by the graphics processor** (the coordinator, 2026-12-22,
   on the review: "the direct way, always the best path"): VA-API's
   `vapostproc` where VA serves the format, which hands GTK a DMA-BUF;
   otherwise `glupload ! glcolorconvert` where GTK draws with GL, which
   hands GTK a texture; the processor's `videoconvert` only where neither
   can, said at `notice`. The choice is the pad templates', read once:
   the converter's first element must take the frames (the camera's caps,
   or the decoder's source template), its last must hand over what the
   sink takes of a converted frame -- read from the sink once it is
   ready, when it offers GL memory only where GTK has a GL context; a
   DMA-BUF it merely passes on does not count. One converter or the other
   stands in the branch, never both: a `videoconvert` after the graphics
   processor's would let that one pass its frames on and convert them
   itself, as the window tests showed. Both of the graphics processor's
   pass a DMA-BUF GTK imports through untouched (`vapostproc` in
   passthrough, `glupload` and `glcolorconvert` on `DMA_DRM`). A
   converter whose elements cannot be made leaves the frames to the
   processor's, as a decoder does. One its templates admit but whose
   driver refuses the frames once they flow has no such fallback: the
   camera fails, said as its failure. The templates make that unlikely;
   the laptop's measurement shows whether any driver does it. What
   `GStreamer`'s negotiation then takes on real hardware -- and whether
   the GL texture costs `GtkGraphicsOffload` a DMA-BUF it would have
   handed the compositor -- the laptop measures (M22.33).

**Dependencies.** `gstreamer-base` 0.25.4 and `gstreamer-video` 0.25.4,
with the `v1_26` feature, linked against Debian 13's GStreamer 1.26, in
`atomos-camera` alone, its model knowing no GStreamer. `gstreamer-base`
is the safe binding of `GstBaseTransform`, the class
`atomoscameradmadrm` subclasses: the base transform does the pass-through,
the caps queries and the renegotiation, and the element writes only its
caps functions. `gstreamer-video` names the DMA-BUF formats: a raw
format's DRM fourcc and back (`gst_video_dma_drm_fourcc_from_format`,
`gst_video_dma_drm_fourcc_to_string`) and the `DMA_DRM` format, which the
caps are written in. Both are the same project's bindings as `gstreamer`
and `gstreamer-pbutils` (decision 0111), of the same version, and bind
libraries Debian ships with GStreamer itself. The alternatives: a plain
`gstreamer::Element` with pad functions of its own, which would
re-implement what the base transform does for every element of its kind
(allocation and caps queries, reconfiguration, passthrough); and a table
of fourccs of the Camera's own, a second copy of what GStreamer's video
library already holds. `gdk4-wayland` 0.11.5 (the coordinator's point 4
above), the same project's binding of GDK's Wayland backend, which Debian
13's GTK carries: `GdkWaylandDisplay::query_registry` says whether the
compositor offers a global, here `zwp_linux_dmabuf_v1` and `wl_drm`. The
alternatives: a Wayland client of the Camera's own beside GDK's
(`wayland-client`), a second connection for one question GDK already
answers; and reading `GL_RENDERER` through EGL, which needs `unsafe`
calls this workspace keeps to `atomos-init` and the graphics exception
crate (decision 0113), and would name GL alone, not Cairo.

**The departure.** The code no longer departs from R22.17 and R22.18 on
any camera whose frames are DMA-BUFs and whose format the display imports.
Its record stays until the laptop's camera proves it (M22.33): CPU per
frame, power, latency and rate before and after, with `GDK_DEBUG=dmabuf`
naming whether GTK imports on the graphics processor or reads through its
`mmap` downloader. That measurement needs the Camera in the laptop's image
(M22.92: `gstreamer1.0-gtk4`, `gstreamer1.0-pipewire`,
`libspa-0.2-libcamera`, `gstreamer1.0-plugins-bad` for VA and
`jpegparse`, `gstreamer1.0-gl`, and the render node in the sandbox),
which is not built. The coordinator's order (2026-12-22): M22.92 first,
then the QEMU claim on a real V4L2 camera through the test-only UVC
gadget (M22.178), then M22.33's camera case on the laptop, measured
before and after by the laptoptests lane. Where it shows the processor at
work, the journal's line says where.

**Where zero-copy ends today.** The atomos compositor serves shared memory
alone until M22.5 adds `linux-dmabuf`; until then Mesa's Wayland platform
renders an app's GL with its software rasteriser, or GTK draws with Cairo
-- the processor composites the camera's frame into the window either way,
said at `notice` (point 4) -- and the compositor receives the window, not
the camera's buffer. Once it offers `linux-dmabuf`, GTK composites the
camera's DMA-BUF on the graphics processor. Nothing in the Camera changes
when M22.5 lands: `GtkGraphicsOffload` then hands the buffer over as it
is.

**Reconciled with M22.92 (planning r19):** "no `/dev/video*` and no
`/dev/media*` in the sandbox" stands and does not conflict: the direct way
is PipeWire's DMA-BUF descriptors, passed over the portal's remote, and
the camera's device is opened by PipeWire alone. The sandbox needs the
graphics processor's render node (`/dev/dri/renderD*`), which GTK's
renderer needs anyway and VA-API decodes through; libcamera's buffers are
allocated in PipeWire's process, so no `/dev/dma_heap` or `/dev/udmabuf`
either. The portal and PipeWire stay the only way to a camera (R22.22).

**Tests.** No machine that runs the gates has a camera or a graphics
processor, and GStreamer's safe API wraps no descriptor as a DMA-BUF, so
the DMA-BUF's negotiation is held by the element's caps functions (both
directions, every raw format with a DRM fourcc), a real negotiation of
system memory through it and `DMA_DRM` caps passing `videoconvert`
untouched; the window tests hold the processor's way, the decoders' order
and fallback (none for a failure outside the decoder), all eight turns
drawn as the model corrects a frame, and the camera's rate; a unit test
holds the processor's frame budget. The QEMU claim on a virtual camera is
M22.92's: the virtual camera is a PipeWire node (point 8), which hands
over shared memory. A V4L2 loopback is out of tree (`v4l2loopback`, a DKMS
module). The one virtual camera that would take the real V4L2 way in a
guest -- `uvcvideo`, `VIDIOC_EXPBUF`, PipeWire's V4L2 plugin, hot-plug --
is the kernel's own UVC gadget (`usb_f_uvc` through `libcomposite`) on the
dummy host controller (`dummy_hcd`): Debian 13's kernel builds all three
as modules, and Q-064's blocklist names `vivid` alone. It needs a feeder
speaking the UVC gadget's events, which no Debian package ships; it is
proposed as a test-only follow-up, the owner's to allow in the test image
(the brief: "a test-only loopback is fine if it is test-only").

## Amended 2026-12-22: the indicator is the one permission service's

Point 7's reading of the PipeWire graph stands, and is told to the
permission service, whose `Uses` the shell's top bar shows for the camera
as for every other resource; the Camera portal's `AccessCamera` asks the
one decision ([decision 0274](0274-one-permission-model-one-store-two-ways-to-grant.md),
roadmap M22.175).

## Amended 2026-12-27: the photo by atomos's own JPEG encoder (decision 0421)

- Point 3's picture, "the viewfinder's last frame encoded by `appsrc !
  videoconvert ! jpegenc ! filesink`": a photo's JPEG is written by
  `atomos-jpeg`'s own encoder, ported from jpegli's methods (roadmap
  M22.695), through `atomos-picture-write`, and GStreamer's `jpegenc` ends
  with 09-jpegwriteusers (M22.697); a photo's PNG is written by
  `atomos-png` through the same writer (08-picturewriteusers).
- The 2026-12-26 amendment's "a camera's MJPEG is decoded by
  atomos-picture's JPEG decoder inside the worker" is read by decision
  0421 point 4: a camera's MJPEG frames are decoded by `atomos-jpeg` in
  the Camera's confined capture process, which holds them already
  (09-cameraportal); FFmpeg decodes no camera's MJPEG. `atomos-jpeg`
  takes the processor's decoder's place, `jpegdec`'s. Whether the
  graphics processor's JPEG decoder still comes before it (point 2 of
  the amendment of 2026-12-22, block camerapath; the 2026-12-26
  amendment left that to the coordinator) decision 0421 does not decide.

## Amended 2026-12-30: a picture is the first frame after the shutter, copied (block cameraheldframe)

The coordinator's ruling of 2026-12-30 on cameraheldframe's review,
finding 1 (a); roadmap M22.347; measurement 0246, section 5; escape
ESC-18.

- A raw camera's frames are lent: its node takes each buffer back the
  cycle after it sent it, and its device writes a later picture into it
  whoever holds it (PipeWire 1.4.2, `tee_process` and the V4L2 node's
  `impl_node_process`; on the test laptop 178,927 of a held frame's
  219,875 bytes were rewritten). The tee's last frame, held by reference
  until a picture is asked for, is no longer the frame it was.
- So point 3's picture, "the viewfinder's last frame", and the
  amendment of 2026-12-22's "a picture (the tee's last frame)" (its
  points 3 and 4) read: **a picture is the first frame that passes the
  tee after the shutter is pressed, at most one frame period late,
  copied as it passes** (`pipeline::Owned`), while the picture's own
  pipeline starts. Nothing is copied while nobody takes a picture: the
  viewfinder shows the camera's own buffers, and no frame is kept for a
  picture that may never be asked for. A JPEG camera's frames, the
  decoder's, are the pipeline's own and are kept for a picture as they
  are.
- The sink still keeps no last sample: the camera's buffers are held by
  nothing but the frame shown.
- Every branch that holds frames past their passing -- a video's, the QR
  codes' -- copies a lent frame as it enters its queue, and converts
  behind the queue, on the queue's thread (`pipeline::held_way`).

