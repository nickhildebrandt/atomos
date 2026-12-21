# 0223 -- The Camera reaches cameras only through the Camera portal and PipeWire, in a pipeline of its own without `camerabin`

**Date:** 2026-12-21 · **Status:** accepted (the port agent's, within the
owner's decision that GNOME's apps are ported to Rust, roadmap M22.30, and
the rulebook's R22.17, R22.20 and R22.22) · **Paragraphs:** §3, §4, §12 ·
[the port's specification](../desktop/ports/camera.md) ·
[measurement 0164](../measurements/0164-the-camera-s-video-encoder.md)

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
   the Sound Recorder's (decision 0111).
5. **Orientation before the tee**: `videoflip` corrects libcamera's
   rotation, counter-clockwise as libcamera defines it, for the viewfinder,
   a picture and a video alike; the mirror of a front camera is the
   viewfinder widget's alone, and nothing written is mirrored.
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
- Without a portal the Camera shows its failure page; there is no path
  around the portal (R22.22).
- **A named, temporary departure from the rulebook's [A] rules R22.17
  and R22.18**, accepted by the coordinator on the review of the first
  slice until it is measured on the test laptop's camera, and told to the
  owner: `videoconvert` and `videoflip` before the tee hand the viewfinder
  system memory, so a camera's DMA-BUF frames are copied once before
  `GtkGraphicsOffload` sees them, and the front camera's mirror is a CSS
  `transform` on the offloaded `GtkPicture` (`data/style.css`), which may
  keep GTK from offloading it. A UVC camera's YUY2, which
  `gtk4paintablesink` does not take from system memory on GTK 4.18, needs
  the conversion; a libcamera camera's DMA-BUF does not. Roadmap M22.33
  measures the copy and the offload on the laptop's camera and removes the
  departure: a viewfinder branch that takes `memory:DMABuf` directly where
  the caps say so, its rotation and mirror applied by GTK.
- `pipewiresrc` waits for its stream's link within its state change, on
  the thread that plays it -- the Camera's main thread: milliseconds where
  the session manager links it, at most its 30 s where none does. Moving
  the start off the main thread is roadmap M22.91's.
- Hardware encoders and AV1 wait for the same measurements (ME-4).
