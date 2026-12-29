# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| snapshot | git+https://gitlab.gnome.org/GNOME/snapshot | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | 6a81ba8908c29692a04e0f40cc1b954b84915f56 | GPL-3.0-or-later |

This crate, the Camera of the atomos Desktop, is a port of **GNOME Camera**
(Snapshot) and of **Aperture**, the camera library in its repository, as
their `main` branch stands at commit **6a81ba8908c2** (2026-12-07)
(repository <https://gitlab.gnome.org/GNOME/snapshot>);
`docs/desktop/ports/camera.md` says why and what. GNOME is named here as
the origin only.

## Licence

GNOME Camera and Aperture are licensed GPL-3.0-or-later (`LICENSE`,
`aperture/LICENSE`, the workspace manifest's `license`, and the SPDX line
each source file carries). This crate is GPL-3.0-or-later, as every port of
the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Camera.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The two app icons, the three action icons and the shutter's sound carry no
licence of their own in upstream's tree and are therefore taken under
upstream's GPL-3.0-or-later, as the rest.

## Authors

The GNOME Project, as upstream's manifests name its authors; as its about
dialog names them (`src/widgets/window.rs`): Maximiliano Sandoval and Jamie
Murphy (developers), Tobias Bernard (designer). Copyright 2023 Sophie
Herold, 2023 Christopher Davis and 2023 Lubosz Sarnecki, as the files that
carry a notice say.

## What was taken

- **Code**: the application, the window and the camera's page
  (`src/application.rs`, `src/widgets/window.rs`, `src/widgets/camera.rs`,
  `src/widgets/camera_controls.rs`, `src/widgets/shutter_button.rs`),
  Aperture's device provider and viewfinder (`aperture/src/device_provider.rs`,
  `aperture/src/viewfinder.rs`, `aperture/src/camera.rs`) and the portal's
  use (`src/widgets/window.rs`, through `ashpd`), the countdown, the
  gallery's button, the composition guidelines, the code's sheet, the
  camera menu and the preferences (`src/widgets/camera_controls.rs`,
  `gallery_button.rs`, `guidelines_bin.rs`, `qr_bottom_sheet.rs`,
  `camera_row.rs`, `preferences_window.rs`) and Aperture's code detector
  (`aperture/src/code_detector.rs`), ported to Rust in `src/`
  on a pipeline of the port's own in place of `camerabin`; what decides
  without `GStreamer`, GIO or GTK in the sibling crate `atomos-camera-model`,
  which carries its own `ATTRIBUTION.md`.
- **Interface definitions**: `data/resources/ui/window.ui`, `camera.ui`,
  `camera_controls.ui` and `qr_bottom_sheet.ui`, rewritten as
  `data/ui/window.ui`, and `preferences_window.ui` as
  `data/ui/preferences.ui`, in their words;
  the shortcuts window's titles, as the kit's shortcuts dialog shows them.
- **Assets**: the stylesheet's rules the port's widgets use,
  `data/style.css`; the app icons `org.gnome.Snapshot.svg` and
  `org.gnome.Snapshot-symbolic.svg` and the action icons
  `camera-timer-symbolic.svg`, `qr-code-symbolic.svg` and
  `external-link-symbolic.svg`, renamed for the
  port's application ID, under `data/icons/`; the shutter's sound
  `data/sounds/camera-shutter.wav`, unchanged.
- **Data**: the settings schema (its capture mode, last camera, countdown,
  shutter sound, guidelines, audio recording and picture format; the
  window's size and maximised state are the compositor's to keep, decision
  0361), the desktop entry
  and the AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## What was left out, and what waits

- The gallery's own viewer (`gallery*.rs`, `video_player.rs`,
  `sliding_view.rs`) and glycin: the Image Viewer and the Video Player of
  the atomos Desktop open a capture (decision 0266).
- `rqrr` through upstream's code detector: the port reads codes with
  `atomos-qr`, adopted from `rqrr` (decision 0265).
- The development profile, its icon (`org.gnome.Snapshot.Devel.svg`) and
  its style class.
- Upstream's choice of encoder: the port records by the catalogue of
  encodings, H.264 in MP4 on the graphics processor where the card encodes
  it (the rulebook, R22.20, `src/pipeline/`); the hardware encoders'
  measurements wait for the test laptop (roadmap M22.33).
- `camerabin`, `wrappercamerabinsrc` and `glsinkbin`: the port's pipeline
  is the base and good plugins' alone (`src/pipeline/`).
- The meson build, the GResource bundle, the Flatpak manifests, the
  screenshots and the release history.
