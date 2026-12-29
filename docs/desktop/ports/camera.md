# Porting GNOME Camera (Snapshot, main at 6a81ba8)

The porting specification of `atomos-camera` and `atomos-camera-model`
([the playbook](../porting.md), step 0.2): which upstream is ported and why,
the map of its files to Rust modules, its window, settings and
translations, what is dropped or waits, and the list of upstream's bugs and
weaknesses the port fixes (**F**) or leaves to a product decision (**D**).
It is the plan of the Camera's **first slice** (roadmap M22.30) and its
**second** (M22.91, [decision 0266](../../decisions/0266-the-camera-s-second-slice.md));
where the port departs from it, the crates' documentation is right and
this page is the record of what was planned.

## 1. Which upstream

GNOME Camera is developed as **Snapshot** (`org.gnome.Snapshot`) in
<https://gitlab.gnome.org/GNOME/snapshot>, Rust on GTK 4, libadwaita and
GStreamer, with its camera library **Aperture** in the same repository. The
port follows `main` at **6a81ba8908c2** (2026-12-07), past the 51.0 release
(whose notes add an idle inhibitor while the viewfinder runs and H.264 in MP4
as the preferred recording format). Its 88 open issues were read on
2026-12-21; the ones the port answers are named below.

The app keeps its generic name, **Camera** (R1.1), as upstream's desktop
entry and metainfo name it.

| | |
|---|---|
| App id | `de.ts13.atomos.Camera` |
| Domain | `atomos-camera` |
| Program | `atomos-camera` |
| Upstream licence | GPL-3.0-or-later (the code), CC0-1.0 (the metainfo) |
| Port's licence | GPL-3.0-or-later (decision 0103) |

## 2. Architecture map

Upstream is about 7,900 lines of Rust: the app (`src/`, 4,851 lines in 22
files) and Aperture (`aperture/src/`, 3,025 lines in 9 files), seven
interface definitions (1,100 lines) and a stylesheet. Aperture builds a
`camerabin` pipeline (GStreamer's "bad" plugins) around a `wrappercamerabinsrc`
of the camera's `pipewiresrc`, a `gtk4paintablesink` in a `glsinkbin`, a
QR-code branch and its own encoding profiles.

| Upstream file | What it holds | Rust target (first slice) |
|---|---|---|
| `src/main.rs`, `src/application.rs` | the application, its keys, the forced dark style | app `main.rs`, `application.rs`, `keys.rs` |
| `src/widgets/window.rs` | the window, the portal through `ashpd`, the toasts, the about dialog | app `window/` (its `suspension.rs` stops the stream while the window is suspended, as upstream's does), `portal.rs`, `messages.rs` |
| `src/widgets/camera.rs`, `camera_controls.rs`, `shutter_button.rs`, `flash_bin.rs` | the camera page, its breakpoints and controls, the shutter, the flash | app `window/`, `data/ui/window.ui`, `data/style.css`; model `capture` |
| `src/utils.rs` | file names, folders, debug text | model `naming`; app `places.rs` |
| `src/enums.rs` | capture mode, picture format, shutter mode | model `capture::Mode` |
| `aperture/src/device_provider.rs`, `camera.rs` | cameras listed by `pipewiredeviceprovider` on the portal's descriptor, infrared cameras ignored | app `devices.rs`; model `camera` |
| `aperture/src/utils.rs`, `lib.rs` | the choice of a camera's mode, the bit rate, infrared caps | model `mode`; app `modes.rs` (caps to offers and back) |
| `aperture/src/viewfinder.rs`, `pipeline_tee.rs` | `camerabin`, the viewfinder, pictures, videos, the encoders' settings, the front camera's mirror | app `pipeline/`, `window/`; model `orientation`; the encoders, steps and settings `atomos-encoding`'s (M22.213) |
| `aperture/src/enums.rs` | viewfinder state, camera location, video format | model `capture::State`, `camera::Location` |
| `src/widgets/gallery_button.rs` | the gallery's button, its thumbnail | app `gallery.rs`, `window/capture.rs` |
| `src/widgets/gallery*.rs`, `video_player.rs`, `sliding_view.rs` | the gallery's own viewer | not ported: the Image Viewer and the Video Player open a capture (§9) |
| `src/widgets/qr_bottom_sheet.rs`, `qr_screen_bin.rs`, `aperture/src/code_detector.rs` | code detection, the code's sheet | app `pipeline/` (the branch), `window/codes.rs`; model `code`; `atomos-qr` (rqrr, decision 0265) |
| `src/widgets/preferences_window.rs`, `camera_row.rs` | preferences, the camera menu | app `preferences/`, `window/view.rs`; model `mode` (sizes, rates, the wanted mode); the microphones by `atomos-microphones`, the Sound Recorder's and the Camera's one reader |
| `src/widgets/guidelines_bin.rs` | the composition guidelines | app `window/view.rs` |
| `src/widgets/camera_controls.rs` (countdown) | the countdown button and its time | app `window/capture.rs`; model `countdown`, `capture::State::Counting` |
| `data/sounds/camera-shutter.wav` | the shutter's sound | app `sound.rs`, the same file |
| `data/*.gschema.xml.in` | eleven keys | app `data/de.ts13.atomos.Camera.gschema.xml` (§5) |
| `data/*.desktop.in.in`, `*.metainfo.xml.in.in`, `data/icons/` | entry, AppStream, icons | app `data/` |
| `po/` (64 catalogues) | translations | app `po/` |

The model, `atomos-camera-model`, holds every decision without a screen or
GStreamer: which mode of a camera, which camera and in which order, the
files' names, the orientation, and the states of capture with the commands
each allows. The encodings -- the table of encoders, the quality steps,
every encoder's settings and the sentences that explain a choice -- are
`atomos-encoding`'s, the one catalogue (roadmap M22.213), which the
Converter shares. The program holds the portal client, GStreamer and the
widgets.

## 3. The camera's path (decision 0223)

```text
portal: AccessCamera (handle_token) -> Request.Response -> OpenPipeWireRemote (fd)
PipeWire remote (fd) -> pipewiredeviceprovider -> Video/Source devices -> model: camera, mode
camera ! capsfilter ! [jpegparse ! vajpegdec | jpegdec] ! tee
    tee. ! queue leaky ! atomoscameradmadrm ! converter ! gtk4paintablesink
                                       -> GtkGraphicsOffload > GtkPicture, turned and mirrored by GTK
    tee. ! [copy of a lent frame] ! queue leaky ! vapostproc ! va*enc ! [h264parse|av1parse] ! mp4mux|webmmux ! filesink
                                                (while recording, on the graphics processor)
    tee. ! [copy of a lent frame] ! queue leaky ! [vapostproc] ! videoconvert ! videoflip ! I420 ! vp9enc|svtav1enc ! [av1parse] ! webmmux ! filesink
                                                (while recording, on the processor; one rule for every branch that holds
                                                 frames: a raw camera's lent frame copied as it enters the queue, the
                                                 conversion behind the queue, on its thread; a JPEG camera's decoded
                                                 frames are copied nowhere)
    the encoder: the first row of atomos_encoding::recording::ROWS the registry has and a ranked decoder plays,
        the chosen video format's rows first (decision 0330 and its amendment)
    a row whose branch fails before its first frame reached the file gives way to the next (journal says so)
    pulsesrc device=<chosen> ! queue leaky ! audioconvert ! audioresample ! avenc_aac|opusenc ! the muxer   (if sound)
    sound and picture begin together: the sound held behind its queue until the picture begins, the picture begun no earlier than the first sample
    tee. ! valve ! [copy of a lent frame] ! queue leaky max-size-buffers=1 ! videorate max-rate=5 drop-only ! [vapostproc] ! videoconvert ! GRAY8 ! fakesink
           valve open in the QR mode alone; handoff -> atomos_qr::read -> bus: atomos-camera-code
picture: the tee's first frame after the shutter, at most a frame period late, copied as it passes while the picture's pipeline starts (nothing copied while nobody takes a picture) -> appsrc ! [vapostproc] ! videoconvert ! videoflip ! jpegenc|pngenc ! filesink
shutter: giostreamsrc (the wav in the program) ! wavparse ! audioconvert ! audioresample ! pulsesink
```

- **The best way to the screen, by negotiation, for every camera**
  (decision 0223, amended 2026-12-22; the owner: "always the best way
  available"). One pipeline for every camera; what each step can do
  decides, never a case per camera class:
  - *A raw camera's DMA-BUF is handed to GTK as it is.* PipeWire exports a
    UVC camera's V4L2 buffers (`VIDIOC_EXPBUF`) and hands over libcamera's,
    but names no modifier for their plain layout, so `pipewiresrc` 1.4
    describes them by system memory's caps; Debian 13's `gtk4paintablesink`
    (gst-plugins-rs 0.13.5) imports a DMA-BUF only under `DMA_DRM` caps. The
    Camera's element of its own, `atomoscameradmadrm` (`src/dmadrm/`),
    passes the frames on untouched and offers them downstream as the DMA-BUF
    they are, first; the sink takes it wherever the format is among the
    display's DMA-BUF formats (`GdkDisplay:dmabuf-formats`), and GTK draws
    it on the graphics processor and hands it to the compositor through
    `GtkGraphicsOffload`. The first frame decides, since PipeWire agrees the
    buffers' kind after the caps, and a later frame of another memory
    decides again. Caveat, stated: GTK lists beside the formats its renderer
    imports those it can only read through the processor (its `mmap`
    downloader, the one a software renderer has); for those the copy is
    GTK's, not the Camera's, and `GDK_DEBUG=dmabuf` names it. The laptop
    measures which its camera gets (M22.33).
  - *A JPEG camera is decoded by the graphics processor* through VA-API
    (`vajpegdec`, GStreamer's VA plugin, where the machine's VA driver
    decodes JPEG) into a DMA-BUF, after `jpegparse`, since its pads ask for
    the `sof-marker`, `colorspace` and `sampling` that only the frames'
    headers say (the parser goes where a decoder's sink template does not
    take the camera's caps as they are), and by the processor (`jpegdec`)
    where there is none. The graphics decoder's own failure before the first
    frame leaves the camera to the processor's, said in the journal: not
    made, not linked, not opened (its error read off the bus as the pipeline
    fails to start), the camera's caps refused (its answer to the caps
    filter's accept-caps query, said as its own error rather than the
    stream's `not-negotiated`), or its own error in the stream; a camera
    that fails elsewhere -- a source that does not start, a stream that
    fails -- is the camera's failure. A decoder fails the stream after a
    second of frames it could not decode (`max-errors` 30; GStreamer's
    default passes over every error, which would leave the viewfinder
    black). Upstream ranks `vajpegdec` `NONE`, unproven for automatic
    choice; the laptop proves it on a UVC camera's 4:2:2 JPEG (M22.33).
  - *The graphics processor converts, the processor only where it cannot*
    (the coordinator, 2026-12-22: "the direct way, always the best path"): a
    format GTK takes neither as a DMA-BUF nor from system memory (I420, YUY2
    where the renderer imports no DMA-BUF of it, the processor's decoder's
    I420) is converted by `vapostproc` where VA serves the format, otherwise
    by `glupload ! glcolorconvert` where GTK draws with GL, and by
    `videoconvert` only where neither can, said at `notice`. The choice is
    the pad templates': the converter's first element takes the frames, its
    last hands over what the sink, once ready, takes of a converted frame --
    GL memory only where GTK has a GL context. One converter stands in the
    branch, never two: a `videoconvert` behind the graphics processor's
    would let that one pass the frames on and convert them itself. A format
    GTK takes from system memory (libcamera's software ISP's `BGRx`) gets no
    converter's work and is uploaded by GTK unconverted.
  - *Turned and mirrored by GTK*: the sensor's mounting and a front
    camera's mirror, where the person's Mirror Viewfinder has it (D2), are
    the paintable's `orientation`, a dihedral transform of GTK's drawing,
    turned again as the setting changes, which GTK 4.18 hands the
    compositor as the buffer's own transform (`gsk/gskoffload.c`: every
    dihedral transform offloads). Pictures and videos are turned by `videoflip` in their own
    branches, whose encoders need system memory anyway.
  - *The camera's caps are not renegotiated* once it plays: the request
    a recording's branch makes as it is linked to the tee stops at the
    capsfilter, whose caps fix the camera's anyway. `pipewiresrc` 1.4
    answers one by reconnecting its stream and taking back every buffer,
    those the viewfinder still holds among them ("disconnect capture");
    the PipeWire camera's window test crashed on it.
  - *A raw camera's frames are lent* (roadmap M22.347): PipeWire 1.4.2's
    V4L2 node takes each buffer back the cycle after it sent it, whoever
    holds it, and its device writes a later picture into it (the output
    port's `tee_process` leaves the buffer's id in the node's `io`,
    `v4l2-source.c`'s `impl_node_process` queues it to the driver again;
    no busy mark is read; the link's number of buffers sets only how soon).
    On the test laptop's camera a frame held by
    reference had 178,927 of its 219,875 bytes rewritten. What holds a
    frame past its passing holds a copy made at once behind the source,
    on its thread, before any queue (`pipeline::Owned`): a picture, and
    by one rule every branch that holds frames -- the copy as a frame
    enters the branch's queue, the queue, then the conversion on the
    queue's thread, whichever unit converts, so that the memcpy alone
    runs on the camera's thread -- a video's frames and the frames the
    QR branch reads. A frame that cannot be copied is
    dropped and said once. The viewfinder alone shows the camera's own
    buffers. A JPEG camera's frames are the decoder's, the pipeline's own,
    copied by nothing. Upstream held them by reference (escape ESC-18).
  - *Said in the journal* once the first frame is shown: the way taken --
    who decoded, who converted, what GTK was handed -- and how the window
    reaches the screen, and why not a better one; at `info` only where the
    graphics processor does all of it, at `notice` where the processor
    decodes, converts, copies or draws (`atomos_camera_model::path`). The
    drawing is read, not guessed: Cairo from GTK's renderer, and Mesa's
    software rasteriser where the compositor offers neither
    `zwp_linux_dmabuf_v1` nor `wl_drm` (GDK's Wayland registry; Mesa's
    Wayland platform uses the graphics processor only through one of them).
    A software GL on a compositor that does offer DMA-BUFs -- a graphics
    processor without a Mesa driver -- is the one case the line cannot name:
    GTK exposes no `GL_RENDERER`.
  - *The sink keeps no last sample*: a picture is a copy of its own, so
    the sink holds none of the camera's buffers besides the one it shows.
  - *Where the zero-copy way ends today:* the atomos compositor serves only
    shared memory until M22.5's `linux-dmabuf`, so Mesa renders an app's GL
    with its software rasteriser, or GTK draws with Cairo -- the processor
    composites the camera's frame into the window, said at `notice` -- and
    the compositor receives the window, not the camera's buffer. The last
    step, the compositor scanning the camera's buffer out, waits for M22.5.

- **Only the portal and PipeWire** (R22.22, ME-15): the program never opens
  `/dev/video*`. It speaks `org.freedesktop.portal.Camera` version 1, the
  standard interface, through GDBus (decision 0150), so that atomos's own
  front end (M22.42, its Camera in M22.44) replaces Debian's
  xdg-desktop-portal under it unchanged.
- **A bus without the portal is a state, not a failure** (M22.305): an
  image may carry no Camera portal (until M22.44 or M22.92). The bus's
  refusal of the call -- `ServiceUnknown`, or `NameHasNoOwner` -- is judged
  by asking the bus itself whether a connection owns the portal's name
  (`NameHasOwner`) and whether it can start one (`ListActivatableNames`),
  because `dbus-broker` refuses a name whose activation failed with
  `NameHasNoOwner` as well. Only a name nobody owns and no service provides
  is the page of its own, `unserved`, said once at `warning`; a portal that
  runs, one the bus can start, or one that answers wrongly is the failure
  page at `err`. The window then follows the bus's `NameOwnerChanged` for
  the name, and asks the portal that comes, as a camera plugged in later is
  shown (decision 0223, point 9). GIO's watch of a name is not used: as the
  connection closes, at the session's end, it hands its callback no
  connection, which gio-rs takes for one, and the program would abort.
  An app with no session bus at all asks no portal: its failure page says
  so -- "The camera portal could not be reached: there is no session bus"
  -- rather than that a portal failed.
- **V4L2 or libcamera** is PipeWire's choice, not the program's: a USB
  camera is a node of PipeWire's V4L2 plugin, a sensor behind an image
  signal processor one of `pipewire-libcamera` (Debian 13: libcamera 0.4.0,
  `pipewire-libcamera` 1.4.2). The choice, stated: **both** -- a UVC
  camera through the V4L2 plugin, which Debian's PipeWire has always
  carried, and a sensor behind an ISP through libcamera, which alone runs
  its image processing; where both plugins see one UVC device, the image's
  WirePlumber configuration leaves libcamera's UVC handler out, so that it
  is offered once (M22.92), and the model lists a camera once by its node's
  name all the same. The program reads `api.libcamera.location` and
  `api.libcamera.rotation` where libcamera gives them. The images'
  packages and WirePlumber's choice are the image's (M22.92).
- **No `camerabin`**: the pipeline above is base and good plugins plus
  `gtk4paintablesink` (`gstreamer1.0-gtk4`), the VA plugin of the bad
  ones where it is installed (`gstreamer1.0-plugins-bad`, M22.92 decides
  the image's package) and, in the session, `pipewiresrc`
  (`gstreamer1.0-pipewire`) and `pulsesrc`. Upstream itself
  proposes dropping `camerabin` (#166); the media research cuts the bad
  plugins where it can (desktop-quality `media.md` §2).

### The camera-in-use indicator: the contract with the desktop shell

Whether a camera is in use is read by the desktop shell **from the PipeWire graph**,
never told by the app: an app could not then hide its use, and every app
-- the browser, a video call -- is shown alike. The contract is:

1. **The graph is the interface.** A camera is in use while a node of
   `media.class` `Video/Source` is in the state `running` with a link to a
   client's stream (as GNOME Shell's camera monitor reads the graph).
2. **The client is named by the portal, not by itself.** A client that
   reached the camera through the portal has the PipeWire properties
   `pipewire.access.portal.app_id` and `pipewire.access.portal.media_roles`
   set by the portal on its connection, which the client cannot change; the
   indicator names that app id's desktop entry. A client without them is
   named by its process, through `pipewire.sec.pid`.
3. **The Camera's part**: it reaches the camera only through the portal's
   remote, so that rule 2 names it, and its source carries
   `client-name` `de.ts13.atomos.Camera`, which the graph shows beside the
   portal's name, and says what its stream is: `media.type` `Video`,
   `media.category` `Capture`, `media.role` `Camera` and the app's
   `application.icon-name` (`devices::declared`, the one function the
   Camera and the measurement of a held frame, `tests/held_frame.rs`,
   call). The session manager places a stream by them -- WirePlumber 0.5.8
   answered a stream that named no `media.type` "target not found" on the
   test laptop (2026-12-29) -- and a policy tells a camera's stream from a
   screen's by its role. Upstream names none of them; a source that cannot
   carry them is refused, its sentence in the journal.

The desktop shell's reader of the graph -- the indicator in the top bar and its
privacy menu -- is roadmap **M22.93**, with M22.12's top bar.

## 4. Windows

| Surface | Widgets | Actions and keys |
|---|---|---|
| Window | `AdwApplicationWindow` 360 by 294 at the smallest, `AdwToastOverlay` over an `AdwBottomSheet` whose sheet, over the whole window, its bottom bar too, is a code read with Copy to Clipboard and Open Link, and whose content is an `AdwToolbarView` with a header bar over the viewfinder (the countdown's menu at the start, the main menu, `primary`, F10, at the end), a `GtkStack` of `asking` (`AdwSpinner`), `unserved`, `refused`, `absent`, `failed` (`AdwStatusPage`s) and `camera` (`GtkGraphicsOffload` over a `GtkPicture`, the composition guidelines, the recording's time above the bottom bar by the bar's height, the countdown's seconds, the flash), a bottom bar of the mode toggles (`AdwToggleGroup`: picture, video, QR code) over the gallery's button (the last capture's thumbnail, 48 by 48 whatever the frame's size), the shutter, and the camera's switch (two cameras) or menu (three or more) | `win.shutter` T and Space, `win.mode::picture` P, `win.mode::video` R, `win.switch-camera`, `win.camera` (stateful), `win.countdown` (stateful), `win.show-composition-guidelines` C, `win.gallery` Ctrl+G, `win.copy-code`, `win.open-code`; `app.preferences` Ctrl+,; the kit's `app.quit` Ctrl+Q, `app.shortcuts` Ctrl+?, `app.help` F1, `app.about`, `window.close` Ctrl+W |
| Preferences | `AdwPreferencesDialog`, one page: General (Shutter Sound, Composition Guidelines, Mirror Viewfinder), the camera's (Resolution, Frame Rate, as it offers them), Pictures (Picture Format, Picture Quality), Video Recording (Video Format, Video Quality, Record Audio, Sound Quality, Input Device: "Default Microphone" first, the session's microphones, one chosen and unplugged kept as "… (not connected)", the words `atomos-device-presentation`'s, the Sound Recorder's and Settings', clarity round 4, K6); every row of an encoding's or a mode's choice the kit's `ChoiceRow`, "Automatic (recommended)" first, each choice explained by its sentence, the size a minute or a picture takes and who does the work (decision 0330 amended 2026-12-25; D-20261224-0145-3) | Ctrl+, |
| Shortcuts | the kit's dialog, from the keys table | |
| About | the kit's dialog | |
| Help | the manual's page `desktop/camera` | F1 |

Upstream's four breakpoint layouts (`AdwMultiLayoutView`: single or dual
controls, portrait or landscape) are one bottom bar here, which fits every
width down to 360 pixels, the gallery's button at its start as in
upstream's portrait layout. A PC's window is wider than tall; the
landscape layout with the controls at the side is a phone's, and waits
for a phone image.

## 5. Settings

`de.ts13.atomos.Camera`, path `/de/ts13/atomos/Camera/`:

| Key | Type, default | Whose |
|---|---|---|
| `capture-mode` | enum `picture`, `video`, `qr-detection`; `picture` | upstream's |
| `last-camera-id` | a camera's PipeWire `node.name`, which survives PipeWire's restart, where upstream kept the node's serial, which does not | upstream's, by another value |
| `countdown` | enum `off`, `three-seconds`, `ten-seconds`; `off` | upstream's key, an enumeration where upstream took any integer |
| `play-shutter-sound` | `true` | upstream's |
| `show-composition-guidelines` | `false` | upstream's |
| `mirror-viewfinder` | `true` | the port's (D2) |
| `enable-audio-recording` | `true` | upstream's |
| `microphone` | `(ss)`: a source's name, empty for the sound server's default, and its description, shown while it is not connected | the port's, as the Sound Recorder's |
| `picture-format` | enum `automatic`, `jpeg`, `png`; `automatic`, which is JPEG | upstream's, with the automatic choice first (decision 0330 amended 2026-12-25) |
| `picture-quality` | enum `automatic`, `smallest`, `small`, `standard`, `high`, `best`; `automatic`, which is Best, none below upstream's quality 95 (decision 0330's amendment) | the port's (D-20261224-0145-3) |
| `video-format` | enum `automatic`, `h264`, `av1`, `vp9`; `automatic`, the machine's best | the port's (D-20261224-0145-3) |
| `video-quality` | the quality steps as `picture-quality`; `automatic`, which is Standard, the lowest step at least upstream's recording (measurement 0366's addendum) | the port's (D-20261224-0145-3) |
| `sound-quality` | the quality steps as `picture-quality`; `automatic`, which is Standard, upstream's LAME V4 | the port's (D-20261224-0145-3) |

The window's size is the compositor's, which keeps every window's place
and size (R23.13, decision 0361). Upstream's `enable-hardware-encoding` is not taken: the graphics
processor encodes wherever it can, whichever format is chosen, and a
format chosen that fails before its first frame gives way to the
machine's next (decision 0330 and its amendment of 2026-12-25). A camera's
resolution and frame rate chosen in the preferences hold while the window
is open, no key keeping them (the coordinator on archreview-r31,
2026-12-23).

## 6. Command line

`--version` (`-v`) prints the version and ends.

The tree is declared in the model, `atomos-camera-model`'s `command_line`
(`COMMAND_LINE`, D-20261223-0659-4), and is what the program will read its
words by, as GNU's `getopt_long` reads them and before the toolkit sees
any, once the own application library takes the hand-over to the first
instance (uiapplication1); until then GLib reads the command line as
above. The tree says `atomos-camera [OPTION]...`: no option of the
Camera's own and no operand, so that every launch it takes is an
activation; `--help` is written from the tree, in English as every atomos
command line's help (CLI-074), and a word the tree does not take is
refused in GNU's words with status 2. What the tree changes, and why: the
version is GNU's `--version` alone, as in every program of atomos, and the
app's `-v` is refused; none of GApplication's own options is taken but
`--gapplication-service`, the switch every app's unit starts it with,
which every app's tree takes from its one declaration beside the help and
the version (`atomos_arguments::APP_SERVICE`, decision 0239): its name is
GLib's as long as GLib reads the words, and the own application library
changes that one declaration (uiapplication1).

The application is unique, and a second start presents the first window.
GStreamer is started first in `main`, before the application (R12.4 as
amended 2026-12-25, decision 0111's amendment, measurement 0347); the
portal is asked after the window's first frame, and the cameras' device
provider started then on a worker thread (R12.4).

## 7. Tests, and what was measured

- **The model**: unit and property tests of every module; upstream's own
  tests of `aperture/src/utils.rs` as rows with their upstream line (the
  rows that differ on purpose say why); every `Orientation`'s `videoflip`
  word proven against composed pixel maps; the way to the screen's line in
  the journal for every way, and the processor named exactly where it
  works; the choice of a mode and the
  list of cameras held to one result in every order of their input; the
  states over random sequences of events; and the fuzz target
  `describe_camera`, which feeds the model what `PipeWire` writes of a
  camera -- its name, properties and modes -- as another process may
  write them.
- **The program**: window tests on the harness's display, with a Camera
  portal of the tests' own on the harness's bus and a device provider of
  the tests' own in PipeWire's place, whose cameras are live test patterns
  (raw, JPEG, failing): every page the portal's answers lead to (granted,
  refused, no camera, failing, malformed, a remote without its
  descriptor, a portal that answers `ServiceUnknown` itself), a bus
  without the portal and the portal that comes to it later, a window
  closed before it comes, the provider that cannot start, a stream that fails, a
  picture written and read back by GDK in its size, turned by a back
  camera's quarter turn and never mirrored, a video discovered in the
  format the machine's table chooses -- VP9 and Opus in WebM on the build
  machines, which have no graphics processor -- at the quality steps
  chosen and with no tag (roadmap M22.213), every encoder of the table the machine has recording a video a
  player reads, MP4 with AAC, a window closed while it
  records, a recording that never ends left after its bound, captures
  that cannot be written, cameras plugged in, out and switched, the last
  camera opened again, the keys, the primary menu, §23's conformance, the
  smallest size, the command line, and reference pictures and
  accessibility trees of each page. The way to the screen: a camera in
  shared memory converted only where GTK takes not its format and passed
  unconverted where it does, a JPEG camera's decoder the first installed,
  the processor's taking over where a graphics decoder cannot link, does
  not open, refuses the camera's caps or fails before the first frame, a
  failing processor's decoder, a source that does not start and a stream
  failing outside the decoder each failing the camera once, a camera
  without a decoder failing, a converter of the graphics processor's
  (`videoconvert` standing in for one) chosen where GTK takes not the
  format, passed by where it does and passed over where it takes not the
  frames, the sink keeping no last sample, the window's drawing by the
  processor on the tests' compositor said at `notice`, every one of the
  eight turns drawn by GTK as the model corrects a frame and as no other
  turn, and the camera's rate kept in the viewfinder.
- **The element of the Camera's own** (`atomoscameradmadrm`): its caps
  both ways for every raw format with a DRM fourcc, a list, none, tiled
  formats and memory of other kinds; a real negotiation through it; and
  the frame budget of the processor's way, a 1080-line YUY2 frame
  converted in less than a frame's period at 30 frames a second, and a
  format the sink takes passed untouched; `DMA_DRM` caps passing
  `videoconvert` untouched; the converters' choice as a decision table
  over VA, GL and the sink's caps, against `GStreamer` 1.26's templates;
  a front that cannot be linked failing as the decoder's own. A DMA-BUF
  itself no build
  machine has -- no camera, no graphics processor, and the safe GStreamer
  API wraps no descriptor as one -- so its negotiation is held by the
  element's caps functions, and the real camera's by the test laptop
  (M22.33).
  accessibility trees of each page. The second slice's
  (`tests/window/features.rs`): the countdown counted and cancelled, a PNG
  read back, a video without sound, the encoder by the machine -- SVT-AV1's
  AV1 once VP9's decoders are ranked out, libvpx's VP9 said as unplayed
  once AV1's are too, no video and a toast without any encoder -- the
  shutter's sound played or not, the
  guidelines drawn at the thirds of the picture as it is fitted in, and
  the mirror, the gallery's thumbnail, the gallery at the start, a link
  and a text read from a test camera that shows a QR code
  (`tests/fixtures/codes`), the picture and the link handed to fake apps
  reached by D-Bus activation (the testkit's `activation::App`, asked by
  `Open` with the URI) and said where none answers, code messages without
  a text and frames the codes' sink cannot read passed over, the screen
  and the session held and let go through the harness's session manager,
  the camera menu for three cameras, a chosen size and rate held per
  camera, selected again as the preferences reopen, and dropped where no
  longer offered, a mode chosen during a recording kept back until the
  camera next opens, a camera that refuses to play, a speaker that cannot
  be made, the shutter's keys by focus and held down, a start queued
  after a stop, the microphones listed and followed -- a monitor and an
  output left out -- a video recording from the chosen microphone by its
  name and from the default once it is unplugged, said in a toast. In
  `tests/window/rest.rs`: the window's main loop turning while a camera's
  source waits in its start, and the camera at rest while the window is
  suspended -- stopped, its countdown cancelled, a recording kept until it
  ends -- and opened again on its return.
- **`atomos-qr`**: its own tests and the fuzz target `read_qr_code`
  (decision 0265); the model's `code` decides what a code read may open.
- **PipeWire itself, on the host**: one window test starts a PipeWire
  daemon of its own on a private runtime directory -- no session daemon
  behind it -- with a camera node of `media.class` `Video/Source` and
  `media.role` `Camera` that a test pipeline provides (`pipewiresink
  mode=provide`); the fake portal hands over a connection to the daemon's
  socket, and the session's `pipewiredeviceprovider` and its
  `pipewiresrc` take it: the descriptor, the provider, the source, a
  picture of the frame sent and a VP9 video. No session manager runs:
  the test links the Camera's stream to the node, as WirePlumber does --
  the stream it finds in PipeWire's registry (through `atomos-pipewire`)
  saying it is a camera's video capture, so that a stream that said
  nothing would be linked to nothing.
- **Not written here, and why**: the QEMU test with the same virtual
  camera, and the sandbox test that `/dev/video*` is unreachable: the app
  is in no image yet, its sandbox profile is M22.3's and the Camera portal
  M22.44's; both are M22.92. The brief's virtual V4L2 device, `vivid`, is
  blocked and shipped in no atomos image, the test image included (Q-064,
  `hardening:not_shipped/test_drivers`): PipeWire's V4L2 plugin and
  hot-plug are the test laptop's real camera's (M22.33, decision 0223).

**The encoder** (measured 2026-12-21 on the workstation, an AMD Ryzen 7 PRO
8700G under a load of 20 to 35 from other lanes, so processor time rather
than wall time is the figure; 300 frames, 10 s at 30 frames a second, of
three test patterns, encoded as the program does on 4 processors with the
bit rate of 0.1 bit a pixel): see the table in decision 0223. VP9 at
`deadline=1 cpu-used=8 row-mt=true` costs no more processor time than VP8
at the same speed setting on these inputs, so the processor's encoder is
VP9 rather than upstream's VP8; since decision 0330 it is the fallback
where the graphics processor encodes nothing.

## 8. Translations

Domain `atomos-camera`. Each language's catalogue is taken from upstream's
`po/` at 6a81ba8, by context and identifier, translated and not fuzzy
entries only; the translators' addresses are taken out of the headers. The
template has upstream's messages the port shows, the kit's, and the port's
own new ones. Every language of `po/LINGUAS` translates every message,
as R9.5 says.

## 9. Dropped, and why

- **`camerabin`**, `wrappercamerabinsrc`, `glsinkbin` and Aperture's
  `PipelineTee`: the port's pipeline (§3).
- **H.264 by the processor** (upstream's `x264enc` and `openh264enc`):
  H.264 in MP4, upstream's preferred format since 49, is recorded by the
  graphics processor alone, whose drivers every image carries with the
  codecs under patent pools (decision 0118 as amended); a card that cannot
  leaves the processor to libvpx's VP9, by the owner's order (decision
  0330).
- **The development profile** and its icon.
- **`ashpd`**: the portal is spoken through GDBus (decision 0150).
- **The forced dark style's** reason stays: a viewfinder reads best on
  black, as upstream forces it.
- **The in-app gallery** (`gallery*.rs`, `video_player.rs`,
  `sliding_view.rs`, glycin): the Image Viewer (M22.27) and the Video
  Player (M22.28) open a capture by D-Bus activation (decision 0238), so
  that no image is decoded in the Camera.
- **`enable-hardware-encoding`**: §5.

## 10. Improvement list

Legend: **F** = fixed without asking, **D** = a change a person would see,
left as upstream has it until it is decided. Issues are
`https://gitlab.gnome.org/GNOME/snapshot/-/issues/N`.

### 10.1 Capture

1. **F** A window closed while it records leaves a file that cannot be
   played (#314): the window ends the recording by an end of stream and
   closes once the muxer finished the file, within five seconds; so does
   a camera unplugged, failed or switched away from while it records, and
   a recording stopped whose end never reaches its file is ended as failed
   after the same five seconds. The tee lets the branch go before its end
   of stream enters it, since a branch that ended answers further frames
   with an end the tee passes back to the camera; a recording stopped
   before its encoder took its first frame -- none came, or each was
   dropped on its way or held until the sound began -- is said as failed
   at once, its time at nought, and no frame is taken after it. The
   branch opens its file before it joins the pipeline, so that a file
   that cannot be opened leaves no failed state change behind, which
   would keep every later recording from starting; the microphone is
   readied before it, so that a sound server that does not answer is
   said as that, not as the file.
   A branch taken away -- finished, failed, stopped before its first frame
   or refused as it joins -- is held out of the pipeline's state changes
   first, then stopped, then removed (GStreamer's locked state): a branch
   added to a playing camera makes the pipeline wait for it to preroll,
   and the pipeline's return to playing would start a branch already
   stopped again, to be freed with its threads still running in it (the
   Camera's crash, roadmap M22.362).
   A video that fails leaves no empty file behind, and keeps what was
   written of it. A picture that fails, or is cut off because its camera
   is given up (the window closed, the camera unplugged or failed) before
   it is written, leaves no file at all, and the person is told.
2. **F** Videos are titled "Audio" in players (#150): the muxer carried the
   file's name as its title until 2026-12-25; encoders and muxers now
   write content only (roadmap M22.213), and the title returns with the
   metadata library, `atomos-metadata`, which writes the tags (the
   metadata engine's draft 0315, point 4; the metadata apps' blocks, the
   briefs 05- and 06-metadataapps). Until then a video carries no title,
   which players show as its file's name.
3. **F** libcamera's `api.libcamera.rotation` is ignored, so a sensor
   mounted upside down shows and records upside down (#364): GTK turns the
   viewfinder's drawing by libcamera's correction, counter-clockwise, and
   `videoflip` a picture's and a video's frames.
4. **F** Pictures can come out mirrored where the viewfinder is (#360): the
   mirror is the viewfinder's drawing alone, and nothing written is
   mirrored.
5. **F** A capture's directory that cannot be made is ignored and the
   capture fails unsaid (`src/utils.rs`, "TODO ... return a result"): the
   failure is said, and a file is made new, never over another.
6. **F** The choice of a camera's mode depends on the order the device
   lists its caps, and compares 16:9 through a truncated float: the
   model's choice is a pure function of the set of modes, and 16:9 is
   `width * 9 == height * 16`.
7. **F** The last camera is remembered by PipeWire's serial, which a
   restart of PipeWire renumbers, and as soon as it is chosen, so that a
   camera that does not open is chosen again on every start: by its
   `node.name`, once its first frame is drawn. A camera that fails is left
   for the next one plugged in, and the switch moves on from it.
8. **F** A camera unplugged while it is shown leaves the viewfinder on its
   last frame: the next camera is shown, or the absent page.
9. **F** A recording whose sound or encoder fails stalls the viewfinder
   through the tee: the recording's branch drops frames rather than block,
   its failure is said, and the camera shows on.
10. **F** "Open Link" is offered for any URI the system has a handler
    for, whatever its scheme (`src/widgets/qr_bottom_sheet.rs`,
    `gtk::UriLauncher::can_launch`): only `http` and `https` in
    printable ASCII with an authority; any other code, an
    internationalised name included, is text to copy, shown with its
    control and bidirectional characters replaced, so that a code cannot
    make its text read as another (model `code`).
11. **F** The countdown cannot be cancelled once started, and the camera
    can be switched under it: the shutter cancels it, and while it counts
    nothing else changes what will be captured (model `capture`).
12. **F** The gallery reads every capture back from disk and decodes it
    (glycin) to draw its thumbnail: the middle of the frame shown as the
    capture began is drawn once at the button's size, 48 by 48 times the
    window's scale (model `thumbnail`), and that square alone is kept in
    memory, no frame and no camera buffer.
13. **F** The pipeline is set playing on the main thread, so a camera
    slow to answer holds the window (decision 0223): `GStreamer`'s own
    thread starts and stops it.
14. **F** A camera's resolution and rate are the program's choice alone:
    the person may choose any the camera offers, kept per camera, and a
    choice the camera no longer offers falls back to the automatic one.
15. **F** A closed code sheet opens again five times a second while the
    same code is in view: it opens again only for another code.
16. **F** T, an application key, is taken before the focused widget;
    Space, added (D3), is the window's own key, handed on to a control the
    person moved to by the keyboard and to a dialog.
17. **F** T held down repeats the shutter with the key's repetition: a
    countdown just started is cancelled, a recording just started
    stopped. A shutter key held down is one press until it is released.

### 10.2 Decisions for the owner

| | Upstream's behaviour, kept | Recommendation |
|---|---|---|
| D1 | A picture's name carries the microseconds, `Photo from 2026-12-21 09-05-59.123456.jpeg` | the seconds alone, a taken name numbered as the port already does (`places::reserved`) |
| D2 | The viewfinder of every camera but a back one is mirrored, with no way to turn it off (#261, #72) | decided 2026-12-22 (the coordinator's brief): Mirror Viewfinder in the preferences, on by default; nothing written is mirrored |
| D3 | The shutter is T; Space does nothing | decided 2026-12-22: Space as well |
| D4 | The mode toggles and the switch have no keys of their own beyond P and R | keep |

## 11. Interaction review

| Pattern | Upstream | The port now | Departure, and why |
|---|---|---|---|
| Header bar (R23.1) | none over the camera: window controls in the controls' frame, a main menu button over the viewfinder | a flat header bar over the viewfinder with the main menu, the controls in a bottom bar | the rulebook's header bar, the viewfinder still full height under it |
| Primary menu (R23.2) | Preferences, Keyboard Shortcuts, About Camera | the kit's standard group: _Preferences, _Keyboard Shortcuts, _Help, _About Camera | |
| Keys (R7.3) | T, P, R, Ctrl+G, C, Ctrl+, | T and Space, P, R, Ctrl+G, C, Ctrl+, and the common keys | Space (D3) |
| Breakpoints (R23.7) | four layouts by aspect ratio | one bar, 360 by 294 held by a test | the landscape layout with a phone image |
| Preferences (R23.10) | an `AdwPreferencesDialog`: Shutter Sound, Composition Guidelines, Record Audio, hardware encoding | an `AdwPreferencesDialog` (§4) | the camera's resolution and rate, the picture format, the microphone and the mirror added; hardware encoding no switch: always where it can (§5, decision 0330) |
| Countdown | a menu button among the controls: None, 3 s, 5 s, 10 s | a menu button at the header bar's start: None, 3 s, 10 s | the owner's three choices (2026-12-22); the bottom bar keeps its width for 360 pixels |
| Bottom sheet | QR code's sheet with Copy and Open | the same, Open only for a web link | §10.1, 10 |
| Help (R23.11) | none | F1 opens `desktop/camera` | new |
| About (R23.12) | from the metainfo, with release notes | the kit's dialog | |
| Window state (R23.13) | `window-width`, `window-height`, `is-maximized` | none of the app's: the compositor keeps every window's place and size (decision 0361) | |
