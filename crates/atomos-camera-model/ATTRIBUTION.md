# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| snapshot | git+https://gitlab.gnome.org/GNOME/snapshot | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | GPL-3.0-or-later |

This crate, the model of the Camera of the atomos Desktop, is a port of
parts of **GNOME Camera** (Snapshot) and of **Aperture**, the camera
library in its repository, as their `main` branch stands at commit
**6a81ba8908c2** (2026-12-07) (repository
<https://gitlab.gnome.org/GNOME/snapshot>). GNOME is named here as the
origin only.

## Licence

GNOME Camera and Aperture are licensed GPL-3.0-or-later (`LICENSE`,
`aperture/LICENSE`, the workspace manifest's `license`, and the SPDX line
each source file carries). This crate is GPL-3.0-or-later, as every port of
the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## Authors

The GNOME Project, as upstream's manifests name its authors; and as its
about dialog names them (`src/widgets/window.rs`): Maximiliano Sandoval and
Jamie Murphy (developers), Tobias Bernard (designer). The files this crate
ports carry no copyright line of their own.

## What was ported, file by file

- `aperture/src/utils.rs` and `aperture/src/lib.rs` (`SUPPORTED_ENCODINGS`,
  `PREFERRED_FORMATS`, `MAXIMUM_RATE`) -> `mode` (the choice of a camera's
  mode, `best_mode`, `filter_caps` and `limit_fps`) and `camera` (an infrared camera's caps,
  `is_infrared`); their tests -> `tests/mode.rs` and `tests/camera.rs`, a
  row per upstream case with its line.
- `aperture/src/camera.rs` and `aperture/src/device_provider.rs` (`is_camera`,
  `is_ir_camera`, `contains_ir`) -> `camera` (a camera's name, location and
  whether it sees infrared, the list of cameras and the one chosen first).
- `aperture/src/enums.rs` (`CameraLocation`, `ViewfinderState`) ->
  `camera::Location` and `capture::State`.
- `aperture/src/viewfinder.rs` (the front camera's mirror) ->
  `orientation`.
- `src/utils.rs` (`picture_file_name`, `video_file_name`, `DATE_FORMAT`) ->
  `naming`, and its two messages -> `text`.
- `src/enums.rs` (`CaptureMode`) -> `capture::Mode` (with the code mode).
- `src/widgets/camera_controls.rs` and `shutter_button.rs` (the countdown)
  -> `countdown` and `capture::State::Counting`.
- `src/widgets/qr_bottom_sheet.rs` (whether a code is a link) -> `code`.

New in the port, with no upstream counterpart: the correction of a
sensor's mounting by libcamera's rotation (`orientation`; upstream issue
#364), the states of capture and the commands each allows (`capture`), the camera's sizes and rates offered
for a choice and a choice held where still offered (`mode`), and the
viewfinder's mirror as a setting (`orientation`).

Not here any more (decision 0296, roadmap M22.213): what a capture is
encoded as -- upstream's `jpegenc` settings, its video profiles, its
`PictureFormat` and its bit rate of a tenth of a bit per pixel
(`recording_bitrate`) -- is the catalogue of encodings', `atomos-encoding`,
atomos's own work under Apache-2.0: the picture formats, the table a video's
encoder is chosen from (decision 0330) and the quality steps measured for
every encoder, upstream's values replaced by the measured ones.
