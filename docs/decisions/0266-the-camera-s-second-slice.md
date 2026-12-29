# 0266 -- The Camera's second slice: capture settings by capability negotiation, the countdown, QR codes, the gallery in the desktop's apps

**Date:** 2026-12-22 · **Status:** amended; accepted (the lane's, within the owner's
wishes of 2026-12-22 for the Camera, roadmap M22.91, and decision 0223) ·
**Paragraphs:** §3, §4, §12 · [the port's specification](../desktop/ports/camera.md) ·
[decision 0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md) ·
[decision 0265](0265-qr-codes-read-by-atomos-qr-adopted-from-rqrr.md) ·
[decision 0241](0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md) ·
[measurement 0185](../measurements/0185-the-camera-s-av1-encoder.md) ·
**Amended by:** [0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md),
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (points 2 and 9, the microphones' reader)

> **Amended 2026-12-22** (Nick, voice, 23:43 and 23:46, D-20261222-2343,
> D-20261222-2346): a video is recorded on the graphics processor where it
> can -- H.264 where the consent to patent-pool formats is given, a free
> format otherwise -- and by libvpx on the processor as the fallback, and
> fully adjustable by the project's setting and the machine. The formats
> below (VP9 by default, AV1 where present, never H.264) are interim until
> the block cameraencode.
>
> **Superseded in part 2026-12-23 by
> [decision 0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md)**
> (block cameraencode): item 2's video formats -- a video is recorded by
> the first encoder of one table the machine has and plays, the graphics
> processor's first -- and the settings `video-format` and `camera-modes`,
> removed by the coordinator's ruling on archreview-r31 (R31-5) under the
> owner's rule of 2026-12-23 02:51 (D-20261223-0251-3): no format setting,
> and a camera's mode chosen in the preferences holds while the window is
> open.

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place). With the Camera's port onto the
> engine (the briefs uimediahost3, uimediahost4 and the Camera's port):
> - point 2: SVT-AV1 encodes by libavcodec's `libsvtav1` in the confined
>   worker, part of every image with atomos Media, not where GStreamer
>   has `svtav1enc`; a camera's modes are those its PipeWire stream
>   offers;
> - point 9: the camera's stream starts and stops on the engine's own
>   thread, off the main thread, a stop after a start under way and never
>   before it, a refusal reaching the window as any failure;
> - the microphones' reader: `atomos-microphones` reads the sound
>   server's sources from `atomos-pipewire`'s registry (decision 0332),
>   whose stream client captures them, so the list and the capture stay
>   one client of one protocol (the brief uiportmicrophones). The
>   reasons below for `pulsedeviceprovider` fall: no recording loads
>   libpulse any more.
> **Amended 2026-12-27** (block stopgapwords; D-20261226-1701): the
> interim the first note names has ended with that record, decision 0330
> (dated 2026-12-23), which the block cameraencode built: item 2's video
> formats are superseded by it, as the note above says, and stand no
> more.
>
> **Amended 2026-12-28** (block soundnames, the coordinator's ruling 3 (B)
> on its review): the Sound Recorder and the Camera list one entry for
> each source, named by its active port through the one function the
> Settings and the quick settings name it by
> (`atomos_pulseaudio::choices`, its names `atomos-device-presentation`'s),
> and the name follows as the port changes. No app switches a port: a
> source's port is chosen in the Settings and the quick settings alone,
> because switching it from an app would move the microphone under a call
> running beside it. A microphone so has the same name everywhere for the
> state it is in. To read the cards and ports that name needs,
> `atomos-microphones` follows the sound server through
> `atomos-pulseaudio`'s packets, on a read-only GIO connection of its own
> (its `server`), in `pulsedeviceprovider`'s place, which gives neither;
> the channel count the Sound Recorder resolves its setting against is a
> source's volume's channels, which the server keeps one for each. The
> reasons below for `pulsedeviceprovider` fall with it. The reader the
> note of 2026-12-26 names, on `atomos-pipewire`'s registry, which is not
> built, is to name its sources by the same rule and function, whose
> devices and cards are the protocol's today.

## Context

The owner asked (voice, 2026-12-22 ~12:35) for the Camera as a normal PC
camera app: photos with a countdown of off, 3 or 10 seconds; videos with
sound; switching between cameras and choosing the microphone; the usual
settings -- resolution, frame rate, photo format, video container and codec
as the platform offers, by capability negotiation; no filters. The
coordinator added GNOME Snapshot's useful parts: QR-code detection with an
action, never automatic; a grid; a mirror toggle for the preview; a shutter
sound setting; Space for the shutter. Roadmap M22.91 adds the gallery
(opening in the Image Viewer and the Video Player), upstream 51's idle
inhibitor, the camera's start off the main thread (decision 0223's
consequence) and the kit naming a primary menu's toggle itself.

Upstream (Snapshot, `main` at 6a81ba8) keeps a gallery of its own that loads
every picture through glycin, offers "Open Link" for any URI the system
has a handler for,
mirrors every non-back camera with no way to turn it off (#261, #72), takes
one integer countdown, and starts its pipeline on the main thread.

## Decision

1. **The countdown is a state of the model.** `Countdown` is off, three or
   ten seconds (an enumeration the schema refuses any other value of);
   `State::Counting` is entered from the viewfinder by `Command::Count` in
   the picture and video modes, left by `Command::Cancel` (the shutter
   pressed again) or `Event::Elapsed`, after which the window gives the
   command it deferred. While it counts no camera is switched and no mode
   changed: the picture would not be the one framed.
2. **Every capture setting is negotiated, never assumed.** A camera's
   resolutions and rates are those its device's caps offer
   (`mode::sizes`, `mode::rates`); the person's choice is kept per camera by
   its `node.name` and held where the camera still offers it, in the format
   needing the least conversion, else the automatic choice
   (`mode::preferred`) -- a choice never leaves a camera dark. Pictures are
   JPEG (upstream's) or PNG; videos VP9 and Opus in WebM by default, AV1 by
   SVT-AV1 at preset 11, its fastest, where `GStreamer` has `svtav1enc` --
   2.0 to 2.6 times VP9's processor time for no smaller file (measurement
   0185, on a build VM, seven runs each) -- a setting carried to a
   machine without it recording VP9. VP8 is not offered (measurement
   0164), H.264 never (decision 0118). A video's sound may be turned off;
   its microphone is the sound server's source by name, as the Sound
   Recorder records (decision 0111), listed and followed by
   `atomos-microphones`, the one reader and choice of microphones both apps
   share, monitors of an output left out. A chosen microphone not
   connected as a video starts is not a failed video: it records from the
   default, said in a toast, as the Sound Recorder does.
3. **Cameras are chosen as upstream offers them**: a switch for two, a menu
   of their names for three or more (`win.camera`, stateful).
4. **QR codes are read in upstream's third mode, by `atomos-qr`**
   (decision 0265): a branch of the tee converts the frames to luminance
   and reads at most five a second on its own queue's thread, which keeps
   one frame and drops the rest, so that reading never holds the
   viewfinder. The branch is built with the pipeline, behind a valve open
   in the code mode alone. Closed, the valve still hands on the stream's
   sticky events, its end among them; it lets no frame in, so that nothing
   is done for codes outside the code mode -- the graphics processor's
   frames (decision 0223's amendment: `vajpegdec`'s, which GTK takes as
   they are) are brought to system memory by `vapostproc` behind the valve
   and the rate alone, five frames a second while codes are read and none
   otherwise. The camera is never asked to negotiate again by the branch:
   0223's caps filter drops every such request, which `pipewiresrc` would
   answer by reconnecting its stream. A code read is shown in a bottom
   sheet; nothing happens until
   the person acts, and a sheet the person closed is not opened again for
   the same code. **Open Link only for `http` or `https` in printable
   ASCII** with an authority -- no other scheme, and no internationalised
   name that may imitate another, which stays text to copy; the text shown
   has controls and bidirectional controls replaced by U+FFFD; Copy copies
   the code as it is; a link opens through GTK's `GtkUriLauncher` (the
   `OpenURI` portal).
5. **The gallery is the desktop's apps.** The gallery button opens the
   last capture in its type's app by D-Bus activation, the one way every
   launcher opens a file (decision 0239): `atomos_activation`'s
   `for_content_type` and `ask`, the type's app chosen once for Files and
   the Camera (0239's amendment). Its thumbnail is the frame
   the viewfinder showed as the capture began, kept in memory -- no file is
   read back, no image decoded in the Camera; at the start the newest
   capture of the person's folders is the gallery's, shown by its kind's
   icon. Upstream's in-app gallery is not ported.
6. **The shutter's sound is upstream's**, carried in the program and played
   by `giostreamsrc ! wavparse ! audioconvert ! audioresample` on the
   session's default output as an event sound; on by default, as upstream.
7. **The viewfinder's mirror is the person's** (`mirror-viewfinder`, on by
   default): every camera but a back one mirrored, nothing written ever
   mirrored (the port's D2). The mirror is GTK's, the paintable's
   orientation that also corrects the mounting (decision 0223's
   amendment, point 3), turned again as the setting changes; no CSS
   class. The composition guidelines draw the rule of
   thirds over the picture as it is fitted, not over the bars.
8. **The session is held through the kit's inhibitor** (decision 0209): the
   screen on (`Reason::Playing`) while the viewfinder shows a camera in a
   window that is not suspended -- upstream 51 -- and the session's end and
   sleep off (`Reason::Writing`) while a video records.
9. **The camera starts and stops off the main thread**: the pipeline's
   changes to playing and back run on `GStreamer`'s own thread
   (`gst_element_call_async`), a stop after a start under way and never
   before it, and a refusal reaches the window on the bus as any failure;
   `pipewiresrc`'s wait for its link no longer holds the window, neither
   as the camera starts nor as it is switched away from or closed.
10. **The kit names the primary menu's toggle** for a screen reader as it
    completes the menu, so the Calculator, the Clocks, the Sound Recorder,
    the System Monitor and the Camera carry no copy of it.
11. **Keys**: Space as well as T for the shutter (the port's D3), C for the
    guidelines, Ctrl+G for the gallery, Ctrl+, for the preferences. The
    shutter's keys are the window's own, not the application's: Space is
    also the key that presses a focused button, so a control the person
    moved to by the keyboard, or a dialog, keeps it -- as the Sound
    Recorder hands Space on.

## Consequences

- The schema gains `countdown`, `play-shutter-sound`,
  `show-composition-guidelines`, `enable-audio-recording` and
  `picture-format` under upstream's names, and `mirror-viewfinder`,
  `microphone`, `video-format` and `camera-modes` of the port's own; the
  capture mode takes upstream's `qr-detection`.
- The QEMU claim of the Camera on a virtual camera stays roadmap M22.92:
  no image carries the Camera or a Camera portal yet (decision 0223's
  item 8). The camera-in-use indicator stays M22.93, and asking for the
  microphone through the one permission model is the permission lane's
  (the owner, 2026-12-22, "12-permissions"): the microphone has no portal
  today, and the Camera reaches it as the Sound Recorder does.
- The viewfinder keeps decision 0223's CPU path until the camera path's
  block (06-camerapath) measures and replaces it; this slice changes the
  pipeline only where it branches.
- The camera's stream stops while the window is suspended -- minimised,
  or hidden on the compositor's word -- as upstream's does, and opens
  again on its return: no camera light, no power spent and no code read
  unseen (the coordinator, 2026-12-22). A countdown is cancelled then; a
  video being recorded, or a picture being written, keeps the camera
  until it is finished.
- The microphones are listed by one reader for the Sound Recorder and the
  Camera, `atomos-microphones` (its `Found::of`, its follower and its
  choice), moved out of the Sound Recorder by this slice. It reads
  `GStreamer`'s `pulsedeviceprovider` (decision 0143), not decision 0241's
  `atomos-pulseaudio`, the Settings' and the shell's client of the same
  `PulseAudio` protocol, for three reasons:
  - **A recorder speaks the protocol already.** `pulsesrc`, which every
    recording of both apps is made by, is libpulse's client inside
    `GStreamer`'s `pulseaudio` plugin, and `pulsedeviceprovider` is the
    same plugin's. `atomos-microphones` speaks no protocol: it reads the
    devices that client lists. Listing through `atomos-pulseaudio` would
    open a second connection to the same server in the same process,
    beside the libpulse that recording loads whatever lists the sources.
    The protocol would be spoken twice there, not once.
  - **0241's reason does not reach a recorder.** 0241 wrote its own client
    so that no libpulse, and no C parser of what the server sends, is in
    the Settings' process. That holds for the Settings and the shell,
    which record nothing, and cannot hold for a process that records with
    `pulsesrc`.
  - **What `atomos-pulseaudio` lacks for this.** It is the protocol's
    packets without a connection: the Settings' connection on GIO is the
    program's own. It passes over a source's sample specification, so it
    gives no channel count, which the Sound Recorder resolves its channels
    setting against; the device provider gives it (`audio.channels`, or
    its caps).

  Where the two meet, they agree: both name a source by the server's own
  name, so the Settings, the Sound Recorder and the Camera show and choose
  the same sources (0143; 0241, §1).
