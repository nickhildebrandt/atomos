# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| vocalis | git+https://gitlab.gnome.org/World/vocalis | 902c7ee099f63c91d5c8b901987825b869c0fffa | 902c7ee099f63c91d5c8b901987825b869c0fffa | GPL-2.0-or-later |

This crate, the Sound Recorder of the atomos Desktop, is a port of
**GNOME Sound Recorder**, as its `main` branch stands at commit **902c7ee**
(2026-09-03), where the project is named Vocalis (repository
<https://gitlab.gnome.org/World/vocalis>, formerly
<https://gitlab.gnome.org/GNOME/gnome-sound-recorder>), to Rust. Its last
release is 43.beta (2022); `docs/desktop/ports/sound-recorder.md` says why
the port follows `main`. GNOME is named here as the origin only; the
product is "Sound Recorder" of the atomos Desktop.

## Authors, as upstream lists them

- Developers (the about dialog, `src/application.ts`): Christopher Davis,
  Meg Ford, Bilal Elmoussaoui, Felipe Borges, Kavan Mevada.
- Artists (the same dialog): Reda Lazri, Garrett LeSage, Hylke Bons, Sam
  Hewitt.
- Copyright, as the dialog states it: 2013-2019 Meg Ford, 2019-2020 Bilal
  Elmoussaoui and Felipe Borges, 2024 Christopher Davis.
- Copyright holders named in the headers of `src/*.ts`: Meg Ford (2013;
  `application.ts`, `main.ts`, `recorder.ts`, `utils.ts`, `waveform.ts`,
  `window.ts`), Giovanni Campagna (2013; `main.ts`), Kavan Mevada (2020;
  `waveform.ts`, which names code from Pitivi as its base).
- The translations: the translators named in the header of each upstream
  `po/*.po`, of `main` and of 43.beta.

The about dialog (the kit's) credits upstream's developers and artists as
upstream's own dialog lists them, without their addresses, under "Authors
of GNOME Sound Recorder", and names upstream's copyright as that dialog
states it, its licence (GPL-2.0-or-later) and the port's.

## Licence

GNOME Sound Recorder is licensed GPL-2.0-or-later as a whole (`COPYING`,
`meson.build`, the metainfo's `project_license`). Its files say more
closely: `application.ts`, `recorder.ts`, `utils.ts`, `waveform.ts` and
`window.ts` are LGPL-2.0-or-later, which its section 3 lets be conveyed
under the GPL, version 2 or later; of the other files of `src/`, none
carries a licence header save `main.ts`, which is BSD-3-Clause and which
the port does not take (the program's `main.rs` is the kit's start-up, as every port's). This
crate is GPL-3.0-or-later, as every port of the atomos Desktop is (decision
0103), which both allow; the text is in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.SoundRecorder.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The two app icons carry no licence of their own in upstream's tree and are
therefore taken under upstream's GPL-2.0-or-later, and conveyed here under
GPL-3.0-or-later with the rest.

## What was taken

- **Code**: the application in `src/*.ts` -- the application, the window,
  the recorder and its page, the recordings and their list, the rows, the
  waveform -- ported to Rust in `src/`; what decides without GStreamer,
  GIO or GTK in the sibling crate `atomos-sound-recorder-model`, which
  carries its own `ATTRIBUTION.md`.
- **Interface definitions**: `data/ui/window.ui`, `recorder.ui` and
  `row.ui`, rewritten as `data/ui/window.ui`, `recorder_page.ui` and
  `row.ui` for the port's widgets; the main menu's Format and Channel
  submenus, rewritten as the preferences, `data/ui/preferences.ui`, in
  their words.
- **Assets**: the stylesheet `data/style.css`; the app icons
  `app.drey.Vocalis.svg` and `app.drey.Vocalis-symbolic.svg`, renamed for
  the port's application ID, under `data/icons/`.
- **Data**: the settings schema (its two keys that something reads; the
  window's size and maximised state are the compositor's to keep, decision
  0361, not upstream's), the
  desktop entry and the AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po` of `main` and of 43.beta, whose
  messages this crate's `po/` keeps by (context, msgid).

## What was left out

- The development profile: its ID, its icon (`app.drey.Vocalis.Devel.svg`)
  and its style class.
- The help overlay (`data/ui/help-overlay.ui`), whose place the kit's
  shortcuts dialog takes.
- Upstream's own skip icons (`skip-back-symbolic.svg`,
  `skip-forward-symbolic.svg`); the rows show Adwaita's seek icons.
- The `PULSE_PROP_*` environment, whose properties go on the capture's own
  element.
- The M4A profile, which no setting reaches, and the `window-size` and
  `window-position` keys, which nothing reads.
- The GJS launcher, the GResource bundle, the screenshots and the release
  history.
