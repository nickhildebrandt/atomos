# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| snapshot | git+https://gitlab.gnome.org/GNOME/snapshot | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | GPL-3.0-or-later |

This crate, the model of the Camera of the atomos Desktop, is a port of
parts of **GNOME Camera** (Snapshot) and of **Aperture**, the camera
library in its repository, as their `main` branch stands at the point the
manifest follows (repository <https://gitlab.gnome.org/GNOME/snapshot>):
what upstream decides without `GStreamer`, `PipeWire` or GTK. GNOME is
named here as the origin only. Everything that needs them is the program's
(`atomos-camera`), whose `ATTRIBUTION.md` names what of upstream the app
does not take.

## Licence

GNOME Camera and Aperture are licensed GPL-3.0-or-later (`LICENSE`,
`aperture/LICENSE`, the workspace manifest's `license`, and the SPDX line
each source file carries). This crate is GPL-3.0-or-later, as every port of
the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Authors

The GNOME Project, as upstream's manifests name its authors; and as its
about dialog names them (`src/widgets/window.rs`): Maximiliano Sandoval and
Jamie Murphy (developers), Tobias Bernard (designer). The files this crate
ports carry no copyright line of their own.

## What atomos changed

- A sensor's mounting is corrected by libcamera's rotation (upstream issue
  #364), and the viewfinder's mirror is a setting.
- The states of capture and the commands each allows are one state
  machine, where upstream spreads them over Aperture's `ViewfinderState`,
  the viewfinder's `is_recording` and the shutter's mode.
- The camera's sizes and rates are offered for a choice, and a choice is
  held where it is still offered; a camera is known by more than its
  `object.serial`.
- A file's name is made only from a translation that can be one, and a
  name already taken is numbered rather than written over.
- A code's link is offered to open only where it is `http` or `https`,
  written in printable ASCII with an authority.
- What a capture is encoded as -- upstream's `jpegenc` settings, its video
  profiles, its `PictureFormat` and its bit rate of a tenth of a bit per
  pixel (`recording_bitrate`) -- is the catalogue of encodings',
  `atomos-encoding`, atomos's own work under Apache-2.0: the picture
  formats, the table a video's encoder is chosen from (decision 0330) and
  the quality steps measured for every encoder, upstream's values replaced
  by the measured ones (decision 0296, roadmap M22.213).
- Upstream's tests of the choice of a mode and of an infrared camera's caps
  are rows of `tests/mode.rs` and `tests/camera.rs`, each with its line.

## Not taken

None.

## Files

- `snapshot:aperture/src/camera.rs` -> `src/camera.rs` -- `Camera`, a camera's name, location and whether it sees infrared: known by more than its `object.serial`, which `PipeWire` numbers anew
- `snapshot:aperture/src/device_provider.rs` -> `src/camera.rs` -- `is_camera`, `is_ir_camera` and `contains_ir`, the cameras listed in one order and the one chosen first: the program hands their descriptions here
- `snapshot:aperture/src/enums.rs` -> `src/camera.rs` -- `CameraLocation`: unchanged, `camera::Location`
- `snapshot:aperture/src/utils.rs` -> `src/camera.rs` -- an infrared camera's caps, `is_infrared`: upstream's cases kept as test rows
- `snapshot:aperture/src/enums.rs` -> `src/capture.rs` -- `ViewfinderState` as `capture::State`, new states beside it: one state says what the window shows and which commands it takes
- `snapshot:src/enums.rs` -> `src/capture.rs` -- `CaptureMode` as `capture::Mode`, with the code mode: the code mode is a mode of its own
- `snapshot:src/widgets/camera_controls.rs` -> `src/capture.rs` -- the countdown's state, `capture::State::Counting`: the model's one function moves the state
- `snapshot:src/widgets/shutter_button.rs` -> `src/capture.rs` -- the shutter's countdown as a state: the model's one function moves the state
- `snapshot:src/widgets/qr_bottom_sheet.rs` -> `src/code.rs` -- whether a code is a link, offered to open only where it is `http` or `https` in printable ASCII with an authority: a code is anyone's to print, and upstream opened any scheme
- own -> `src/command_line.rs`
- `snapshot:src/widgets/camera_controls.rs` -> `src/countdown.rs` -- the countdown's menu, off, 3 and 10 seconds as an enumeration: the owner's choice (2026-12-22)
- `snapshot:src/widgets/shutter_button.rs` -> `src/countdown.rs` -- the shutter's countdown, the whole seconds still to go rounded up: a countdown of three shows 3, 2 and 1
- `snapshot:data/resources/ui/camera.ui` -> `src/countdown.rs` -- the `countdown` setting's menu, upstream's 5 seconds left out: the owner's choice (2026-12-22)
- own -> `src/lib.rs`
- `snapshot:aperture/src/utils.rs` -> `src/mode.rs` -- `best_mode`, `filter_caps` and `limit_fps` on the model's offers rather than on caps, sizes and rates offered for a choice: the preferences choose by capability negotiation
- `snapshot:aperture/src/lib.rs` -> `src/mode.rs` -- `SUPPORTED_ENCODINGS`, `PREFERRED_FORMATS` and `MAXIMUM_RATE`: unchanged, upstream's choice kept
- `snapshot:src/utils.rs` -> `src/naming.rs` -- `picture_file_name`, `video_file_name` and `DATE_FORMAT`, a translation used only where it can be a file's name and a name taken numbered: upstream's `formatx!` panicked on a translation it could not fill
- `snapshot:aperture/src/viewfinder.rs` -> `src/orientation.rs` -- the front camera's mirror, a setting, with a sensor's mounting corrected by libcamera's rotation: upstream issue #364
- own -> `src/path.rs` -- the way a camera's frames take to the screen, new in the port (R22.17, R22.18)
- `snapshot:src/utils.rs` -> `src/text.rs` -- the two messages of the files' names, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `snapshot:src/widgets/gallery_button.rs` -> `src/thumbnail.rs` -- the last capture's thumbnail, the middle of the frame scaled to cover the button and cut to it: the frame's own size made the bottom bar grow (roadmap M22.412)
