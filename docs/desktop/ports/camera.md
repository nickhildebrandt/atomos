# Porting GNOME Camera (Snapshot, main at 6a81ba8)

The porting specification of `atomos-camera` and `atomos-camera-model`
([the playbook](../porting.md), step 0.2): which upstream is ported and why,
the map of its files to Rust modules, its window, settings and
translations, what is dropped or waits, and the list of upstream's bugs and
weaknesses the port fixes (**F**) or leaves to a product decision (**D**).
It is the plan of the Camera's **first slice** (roadmap M22.30); where the
port departs from it, the crates' documentation is right and this page is
the record of what was planned.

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
| `src/widgets/window.rs` | the window, the portal through `ashpd`, the toasts, the about dialog | app `window/`, `portal.rs`, `messages.rs` |
| `src/widgets/camera.rs`, `camera_controls.rs`, `shutter_button.rs`, `flash_bin.rs` | the camera page, its breakpoints and controls, the shutter, the flash | app `window/`, `data/ui/window.ui`, `data/style.css`; model `capture` |
| `src/utils.rs` | file names, folders, debug text | model `naming`; app `places.rs` |
| `src/enums.rs` | capture mode, picture format, shutter mode | model `capture::Mode` |
| `aperture/src/device_provider.rs`, `camera.rs` | cameras listed by `pipewiredeviceprovider` on the portal's descriptor, infrared cameras ignored | app `devices.rs`; model `camera` |
| `aperture/src/utils.rs`, `lib.rs` | the choice of a camera's mode, the bit rate, infrared caps | model `mode`; app `modes.rs` (caps to offers and back) |
| `aperture/src/viewfinder.rs`, `pipeline_tee.rs` | `camerabin`, the viewfinder, pictures, videos, the encoders' settings, the front camera's mirror | app `pipeline.rs`, `window/`; model `orientation`, `profile` |
| `aperture/src/enums.rs` | viewfinder state, camera location, video format | model `capture::State`, `camera::Location` |
| `src/widgets/gallery*.rs`, `video_player.rs`, `sliding_view.rs`, `gallery_button.rs` | the gallery | second slice, M22.91 |
| `src/widgets/qr_*.rs`, `aperture/src/code_detector.rs` | code detection | second slice, M22.91 |
| `src/widgets/preferences_window.rs`, `guidelines_bin.rs`, `camera_row.rs` | preferences, guidelines, the camera menu | second slice, M22.91 |
| `data/*.gschema.xml.in` | eleven keys | app `data/de.ts13.atomos.Camera.gschema.xml` (two keys and the kit's three) |
| `data/*.desktop.in.in`, `*.metainfo.xml.in.in`, `data/icons/` | entry, AppStream, icons | app `data/` |
| `po/` (64 catalogues) | translations | app `po/` |

The model, `atomos-camera-model`, holds every decision without a screen or
GStreamer: which mode of a camera, which camera and in which order, the
files' names, the profiles, the orientation, and the states of capture with
the commands each allows. The program holds the portal client, GStreamer
and the widgets.

## 3. The camera's path (decision 0223)

```text
portal: AccessCamera (handle_token) -> Request.Response -> OpenPipeWireRemote (fd)
PipeWire remote (fd) -> pipewiredeviceprovider -> Video/Source devices -> model: camera, mode
camera ! capsfilter ! [jpegdec] ! videoconvert ! videoflip ! tee
    tee. ! queue leaky ! gtk4paintablesink                     -> GtkGraphicsOffload > GtkPicture
    tee. ! queue leaky ! videoconvert ! vp9enc ! webmmux ! filesink   (while recording)
    pulsesrc ! audioconvert ! audioresample ! opusenc ! webmmux.
picture: the sink's last sample -> appsrc ! videoconvert ! jpegenc ! filesink
```

- **Only the portal and PipeWire** (R22.22, ME-15): the program never opens
  `/dev/video*`. It speaks `org.freedesktop.portal.Camera` version 1, the
  standard interface, through GDBus (decision 0150), so that atomos's own
  front end (M22.42, its Camera in M22.44) replaces Debian's
  xdg-desktop-portal under it unchanged.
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
  `gtk4paintablesink` (`gstreamer1.0-gtk4`) and, in the session,
  `pipewiresrc` (`gstreamer1.0-pipewire`) and `pulsesrc`. Upstream itself
  proposes dropping `camerabin` (#166); the media research cuts the bad
  plugins where it can (desktop-quality `media.md` §2).

### The camera-in-use indicator: the contract with the shell

Whether a camera is in use is read by the shell **from the PipeWire graph**,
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
   `client-name` `de.ts13.atomos.Camera` (`window/mod.rs`, as upstream's
   `create_element`), which the graph shows beside the portal's name.

The shell's reader of the graph -- the indicator in the top bar and its
privacy menu -- is roadmap **M22.93**, with M22.12's top bar.

## 4. Windows

| Surface | Widgets | Actions and keys |
|---|---|---|
| Window | `AdwApplicationWindow` 360 by 294 at the smallest, `AdwToastOverlay`, `AdwToolbarView` with a header bar over the viewfinder (the main menu, `primary`, F10), a `GtkStack` of `asking` (`AdwSpinner`), `refused`, `absent`, `failed` (`AdwStatusPage`s) and `camera` (`GtkGraphicsOffload` over a `GtkPicture`, the recording's time, the flash), a bottom bar of the mode toggles (`AdwToggleGroup`), the shutter and the camera's switch | `win.shutter` T, `win.mode::picture` P, `win.mode::video` R, `win.switch-camera`; the kit's `app.quit` Ctrl+Q, `app.shortcuts` Ctrl+?, `app.help` F1, `app.about`, `window.close` Ctrl+W |
| Shortcuts | the kit's dialog, from the keys table | |
| About | the kit's dialog | |
| Help | the manual's page `desktop/camera` | F1 |

Upstream's four breakpoint layouts (`AdwMultiLayoutView`: single or dual
controls, portrait or landscape) are one bottom bar here, which fits every
width down to 360 pixels; the landscape layout with the controls at the
side waits for M22.91, with the gallery button it places.

## 5. Settings

`de.ts13.atomos.Camera`, path `/de/ts13/atomos/Camera/`: `capture-mode`
(enum `picture`, `video`; default `picture`) and `last-camera-id` (a
camera's PipeWire `node.name`, which survives PipeWire's restart, where
upstream kept the node's serial, which does not); and the kit's
`window-width`, `window-height` and `window-maximized`. Upstream's
`play-shutter-sound`, `show-composition-guidelines`,
`enable-audio-recording`, `enable-hardware-encoding`, `countdown`,
`picture-format` and its `qr-detection` mode wait for the preferences of
M22.91: until then a video always records sound, as upstream's default
does.

## 6. Command line

`--version` (`-v`) prints the version and ends. The application is unique,
and a second start presents the first window. The portal is asked after the
window's first frame, and GStreamer started then on a worker thread
(R12.4).

## 7. Tests, and what was measured

- **The model**: unit and property tests of every module; upstream's own
  tests of `aperture/src/utils.rs` as rows with their upstream line (the
  rows that differ on purpose say why); every `Orientation`'s `videoflip`
  word proven against composed pixel maps; the choice of a mode and the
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
  descriptor), the provider that cannot start, a stream that fails, a
  picture written and read back by GDK in its size, turned by a back
  camera's quarter turn and never mirrored, a video discovered as VP9 and
  Opus in WebM with its name as its title, a window closed while it
  records, a recording that never ends left after its bound, captures
  that cannot be written, cameras plugged in, out and switched, the last
  camera opened again, the keys, the primary menu, §23's conformance, the
  smallest size, the command line, and reference pictures and
  accessibility trees of each page.
- **PipeWire itself, on the host**: one window test starts a PipeWire
  daemon of its own on a private runtime directory -- no session daemon
  behind it -- with a camera node of `media.class` `Video/Source` and
  `media.role` `Camera` that a test pipeline provides (`pipewiresink
  mode=provide`); the fake portal hands over a connection to the daemon's
  socket, and the session's `pipewiredeviceprovider` and its
  `pipewiresrc` take it: the descriptor, the provider, the source, a
  picture of the frame sent and a VP9 video. No session manager runs:
  the test links the Camera's stream to the node, as WirePlumber does.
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
at the same speed setting on these inputs, so the royalty-free default
(R22.20) is VP9, as ME-4 asks, rather than upstream's VP8.

## 8. Translations

Domain `atomos-camera`. Each language's catalogue is taken from upstream's
`po/` at 6a81ba8, by context and identifier, translated and not fuzzy
entries only; the translators' addresses are taken out of the headers. The
template has upstream's messages the port shows, the kit's, and the port's
own new ones, listed in `po/untranslated.tsv` with why.

## 9. Dropped, and why

- **`camerabin`**, `wrappercamerabinsrc`, `glsinkbin` and Aperture's
  `PipelineTee`: the port's pipeline (§3).
- **H.264 in MP4** (upstream's preferred format since 49) and its
  encoders: a patent-pool codec, which a project that takes nothing
  proprietary does not install (R22.20, decision 0118).
- **The development profile** and its icon.
- **`ashpd`**: the portal is spoken through GDBus (decision 0150).
- **The forced dark style's** reason stays: a viewfinder reads best on
  black, as upstream forces it.
- **Waiting for the second slice (M22.91)**: upstream 51's idle inhibitor
  while the viewfinder runs (`src/widgets/camera.rs:585`), whose test needs
  a session manager the window tests do not serve yet; until then the
  screen may blank during a long recording, which goes on.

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
   before its first frame is said as failed at once. The branch opens its
   file before it joins the pipeline, so that a file that cannot be opened
   leaves no failed state change behind, which would keep every later
   recording from starting; the microphone is readied before it, so that
   a sound server that does not answer is said as that, not as the file.
   A video that fails leaves no empty file behind, and keeps what was
   written of it. A picture that fails, or is cut off because its camera
   is given up (the window closed, the camera unplugged or failed) before
   it is written, leaves no file at all, and the person is told.
2. **F** Videos are titled "Audio" in players (#150): the muxer carries the
   file's name as its title.
3. **F** libcamera's `api.libcamera.rotation` is ignored, so a sensor
   mounted upside down shows and records upside down (#364): `videoflip`
   turns the stream by libcamera's correction, counter-clockwise, before
   the viewfinder, a picture and a video take it.
4. **F** Pictures can come out mirrored where the viewfinder is (#360): the
   mirror is the viewfinder widget's alone, and nothing written is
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

### 10.2 Decisions for the owner

| | Upstream's behaviour, kept | Recommendation |
|---|---|---|
| D1 | A picture's name carries the microseconds, `Photo from 2026-12-21 09-05-59.123456.jpeg` | the seconds alone, a taken name numbered as the port already does (`places::reserved`) |
| D2 | The viewfinder of every camera but a back one is mirrored, with no way to turn it off (#261, #72) | a View Options toggle, mirrored by default for front and external cameras |
| D3 | The shutter is T; Space does nothing | Space as well, as every camera app takes it |
| D4 | The mode toggles and the switch have no keys of their own beyond P and R | keep |

## 11. Interaction review

| Pattern | Upstream | The port now | Departure, and why |
|---|---|---|---|
| Header bar (R23.1) | none over the camera: window controls in the controls' frame, a main menu button over the viewfinder | a flat header bar over the viewfinder with the main menu, the controls in a bottom bar | the rulebook's header bar, the viewfinder still full height under it |
| Primary menu (R23.2) | Preferences, Keyboard Shortcuts, About Camera | the kit's standard group: _Keyboard Shortcuts, _Help, _About Camera | no preferences in the first slice |
| Keys (R7.3) | T, P, R, Ctrl+G, C, Ctrl+, | T, P, R and the common keys; the gallery's and guidelines' with M22.91 | |
| Breakpoints (R23.7) | four layouts by aspect ratio | one bar, 360 by 294 held by a test | the landscape layout with M22.91 |
| Help (R23.11) | none | F1 opens `desktop/camera` | new |
| About (R23.12) | from the metainfo, with release notes | the kit's dialog | |
| Window state (R23.13) | `window-width`, `window-height`, `is-maximized` | the kit's keys | |
