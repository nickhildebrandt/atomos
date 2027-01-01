# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| snapshot | git+https://gitlab.gnome.org/GNOME/snapshot | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | GPL-3.0-or-later |

This crate, the Camera of the atomos Desktop, is a port of **GNOME Camera**
(Snapshot) and of **Aperture**, the camera library in its repository, as
their `main` branch stands at the point the manifest follows (repository
<https://gitlab.gnome.org/GNOME/snapshot>);
`docs/desktop/ports/camera.md` says why and what. GNOME is named here as
the origin only.

It ports the application, the window and the camera's page, Aperture's
device provider and viewfinder, the portal's use, the countdown, the
gallery's button, the composition guidelines, the code's sheet, the camera
menu, the preferences and Aperture's code detector to Rust in `src/`
(`## Files` names each upstream file and the module it is in), on a
pipeline of the port's own in place of `camerabin`; what decides without
`GStreamer`, GIO or GTK is the sibling crate `atomos-camera-model`, which
carries its own `ATTRIBUTION.md`. Upstream's interface definitions
`data/resources/ui/window.ui`, `camera.ui`, `camera_controls.ui` and
`qr_bottom_sheet.ui` are rewritten as `data/ui/window.ui`, and
`preferences_window.ui` as `data/ui/preferences.ui`, in their words; the
shortcuts window's titles are the kit's shortcuts dialog's. The
stylesheet's rules the port's widgets use are `data/style.css`; the
settings schema, the desktop entry and the AppStream metainfo are in
`data/`; upstream's `po/*.po` are kept by (context, msgid) in this crate's
`po/`.

## Licence

GNOME Camera and Aperture are licensed GPL-3.0-or-later (`LICENSE`,
`aperture/LICENSE`, the workspace manifest's `license`, and the SPDX line
each source file carries). This crate is GPL-3.0-or-later, as every port of
the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Camera.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Authors

The GNOME Project, as upstream's manifests name its authors; as its about
dialog names them (`src/widgets/window.rs`): Maximiliano Sandoval and Jamie
Murphy (developers), Tobias Bernard (designer). Copyright 2023 Sophie
Herold, 2023 Christopher Davis and 2023 Lubosz Sarnecki, as the files that
carry a notice say.

### Icons and sounds

The app icons `org.gnome.Snapshot.svg` and `org.gnome.Snapshot-symbolic.svg`
and the action icons `camera-timer-symbolic.svg`, `qr-code-symbolic.svg`
and `external-link-symbolic.svg` are renamed for the port's application
ID, under `data/icons/`; the shutter's sound is
`data/sounds/camera-shutter.wav`, unchanged.

The two app icons, the three action icons and the shutter's sound carry no
licence of their own in upstream's tree and are therefore taken under
upstream's GPL-3.0-or-later, as the rest.

## What atomos changed

- The camera's pipeline is the base and good plugins' alone, with the VA
  plugin and `jpegparse` where the graphics processor works through them
  (`src/pipeline/`): no `camerabin`, `wrappercamerabinsrc` or `glsinkbin`,
  and a camera's DMA-BUF handed to GTK as it is.
- Upstream's choice of encoder is not taken: the port records by the
  catalogue of encodings, H.264 in MP4 on the graphics processor where the
  card encodes it, AV1 or VP9 in WebM on it with a card without H.264, VP9
  by libvpx on the processor where the card encodes none (the rulebook,
  R22.20, `src/pipeline/`); the hardware encoders' measurements wait for
  the test laptop (roadmap M22.33).
- The portal is spoken through GDBus, not `ashpd` (decision 0150); the
  Camera never runs without it (R22.22).
- Codes are read with `atomos-qr`, adopted from `rqrr` (decision 0265),
  and a link is offered to open only where it is `http` or `https`.
- The gallery's own viewer and glycin are not taken: the Image Viewer and
  the Video Player of the atomos Desktop open a capture by D-Bus
  activation (decision 0266).
- The settings schema keeps the capture mode, last camera, countdown,
  shutter sound, guidelines, audio recording and picture format; the
  window's size and maximised state are the compositor's to keep (decision
  0361).
- One profile is built: no development profile, its icon
  (`org.gnome.Snapshot.Devel.svg`) or its style class; no meson build, no
  GResource bundle, no Flatpak manifests, no screenshots and no release
  history.

## Not taken

- `snapshot:aperture/src/pipeline_tee.rs` -- Aperture's `PipelineTee`:
  the port's pipeline of its own takes its place (`src/pipeline/`).
- `snapshot:src/widgets/video_player.rs` -- the gallery's own video
  player: the Video Player of the atomos Desktop opens a capture
  (decision 0266).
- `snapshot:src/widgets/sliding_view.rs` -- the gallery's own sliding view,
  with its `gallery*.rs`: the Image Viewer of the atomos Desktop opens a
  capture, so that no image is decoded in the Camera (decision 0266).

## Files

- `snapshot:src/application.rs` -> `src/application.rs` -- `Application`, unique as upstream's, the dark style forced; the actions and the primary menu the kit's, the portal asked after the window's first frame: R7.1, R23.2 and R12.4
- `snapshot:src/main.rs` -> `src/application.rs` -- the program's start, `GStreamer` started before the application and the settings opened at launch: a missing schema is said on the command line
- `snapshot:src/widgets/window.rs` -> `src/application.rs` -- the about dialog's developers and designer, shown by the kit's dialog: R23.2
- own -> `src/codes.rs` -- a code's text converted by its designated character set and cleaned of what hides or reorders it (decision 0265)
- `snapshot:aperture/src/device_provider.rs` -> `src/devices.rs` -- the cameras listed by `GStreamer`'s `PipeWire` device provider on the portal's descriptor, the microphone beside them: which device is a camera is the model's
- own -> `src/dmadrm/imp.rs`
- own -> `src/dmadrm/mod.rs` -- the viewfinder's element of its own, a camera's DMA-BUF presented to GTK as it is, where upstream wrapped the sink in `glsinkbin`
- `snapshot:src/widgets/gallery_button.rs` -> `src/gallery.rs` -- the last capture shown round and opened in its type's app by D-Bus activation, its thumbnail kept in memory: the atomos Desktop has an app for each kind (decision 0239, roadmap M22.91)
- own -> `src/journal.rs`
- `snapshot:src/application.rs` -> `src/keys.rs` -- the accelerators, in one table with the shortcuts dialog's, Space the shutter too: R7.3, the port's D3
- `snapshot:data/resources/ui/shortcuts.ui` -> `src/keys.rs` -- the shortcuts' sections and titles, the dialog built by the kit from the same table: R7.3
- own -> `src/lib.rs`
- own -> `src/main.rs`
- `snapshot:src/utils.rs` -> `src/messages.rs` -- the translators' notes of the files' names, word for word: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `snapshot:src/widgets/qr_bottom_sheet.rs` -> `src/messages.rs` -- the code's toast, untranslated, the port's own messages beside it: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `snapshot:data/resources/ui/shortcuts.ui` -> `src/messages.rs` -- the shortcuts' titles and their context, untranslated: the shortcuts dialog is the kit's (R7.3)
- `snapshot:aperture/src/utils.rs` -> `src/modes.rs` -- `utils::caps`, the device's caps read into the model's offers and its choice written back as caps: the choice is the model's
- own -> `src/pipeline/failure.rs`
- `snapshot:aperture/src/viewfinder.rs` -> `src/pipeline/mod.rs` -- the viewfinder, the pictures and the videos, an explicit pipeline of the base and good plugins in place of `camerabin`, as upstream itself proposes (#166): no "bad" plugin but `jpegparse` and VA
- `snapshot:aperture/src/code_detector.rs` -> `src/pipeline/mod.rs` -- the code branch reading the Y plane as upstream's, handed to `atomos-qr`: decision 0265
- own -> `src/pipeline/tests.rs`
- own -> `src/pipeline/untaken.rs`
- `snapshot:src/utils.rs` -> `src/places.rs` -- `pictures_dir` and `videos_dir`; a directory that cannot be made fails the capture, said, and a file is never written over: upstream carried on where it could not
- `snapshot:src/widgets/window.rs` -> `src/portal.rs` -- the Camera portal asked for access and its `PipeWire` remote opened, through GDBus, without `IsCameraPresent`: `ashpd` not taken (decision 0150), and a camera plugged in later appears on the remote
- `snapshot:src/widgets/preferences_window.rs` -> `src/preferences/imp.rs` -- the dialog's rows and what each list stands for, as a GTK 4 subclass: the template is the port's `data/ui/preferences.ui`
- `snapshot:src/widgets/preferences_window.rs` -> `src/preferences/mod.rs` -- `PreferencesWindow`, every choice what the machine and the camera offer, asked as the dialog opens: the owner's "by capability negotiation" (2026-12-22)
- `snapshot:data/resources/ui/preferences_window.ui` -> `src/preferences/mod.rs` -- the shutter's sound, the guidelines and the formats, with the mirror, sizes, rates, quality and microphone new: R23.10
- `snapshot:data/org.gnome.Snapshot.gschema.xml.in` -> `src/settings.rs` -- the schema's identifier and keys, the encodings' choices by their words in the catalogue of encodings: decision 0361 leaves the window's size to the compositor
- `snapshot:src/widgets/camera.rs` -> `src/sound.rs` -- the shutter's sound, played by a pipeline of the base and good plugins as an event sound: no media backend of GTK's
- `snapshot:src/widgets/window.rs` -> `src/window/capture.rs` -- the toasts of a capture that failed: a failure reaches the person
- `snapshot:src/widgets/camera.rs` -> `src/window/capture.rs` -- pictures and videos taken in the format and at the steps chosen, the flash faded by the kit: R20.6
- `snapshot:src/widgets/shutter_button.rs` -> `src/window/capture.rs` -- the shutter and its countdown, pressed again to cancel: the model's `Command::Count`
- `snapshot:src/widgets/camera_controls.rs` -> `src/window/capture.rs` -- the countdown's menu, off, 3 and 10 seconds: the owner's choice (2026-12-22)
- `snapshot:src/widgets/flash_bin.rs` -> `src/window/capture.rs` -- the flash a picture is taken with: the kit's fade out (R20.6)
- `snapshot:src/widgets/qr_screen_bin.rs` -> `src/window/codes.rs` -- the code mode, the frames read while it is on: nothing is done with a code until the person acts
- `snapshot:src/widgets/qr_bottom_sheet.rs` -> `src/window/codes.rs` -- the code's sheet, its text without what hides or reorders it, the part of a message cut into several, Open Link only where the model offers it: a code is anyone's to print
- `snapshot:src/widgets/window.rs` -> `src/window/imp.rs` -- the window's children and state, as a GTK 4 subclass: the template is the port's `data/ui/window.ui`
- `snapshot:src/widgets/camera.rs` -> `src/window/imp.rs` -- the camera page's children and state, as a GTK 4 subclass: one template for the window and its page
- `snapshot:src/widgets/window.rs` -> `src/window/mod.rs` -- `Window`, the portal asked after the first frame, every step an event of the model's states, each state said in the journal: what the window shows follows from the state alone
- `snapshot:src/widgets/camera.rs` -> `src/window/mod.rs` -- `Camera`, the camera the model chooses shown, the screen held on while it shows: the kit's one way of inhibiting
- `snapshot:data/resources/ui/window.ui` -> `src/window/mod.rs` -- the window's pages, written by the port's template: one template for the window and its page
- `snapshot:data/resources/ui/camera.ui` -> `src/window/mod.rs` -- the camera page's viewfinder, mode toggles, gallery and shutter, written by the port's template: one template for the window and its page
- `snapshot:src/widgets/window.rs` -> `src/window/suspension.rs` -- the stream stopped while the window is suspended, a recording kept until it is finished: no camera light and no power spent while nobody sees the viewfinder (decision 0266)
- `snapshot:src/widgets/guidelines_bin.rs` -> `src/window/view.rs` -- the composition guidelines over the picture the viewfinder shows: drawn over the viewfinder's own picture
- `snapshot:src/widgets/camera_controls.rs` -> `src/window/view.rs` -- the camera's switch for two, a menu for more: unchanged
- `snapshot:src/widgets/camera_row.rs` -> `src/window/view.rs` -- the cameras by their names in the camera menu: unchanged
