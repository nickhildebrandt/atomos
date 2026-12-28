# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| mutter | git+https://gitlab.gnome.org/GNOME/mutter | 41875922dabba1b03afd2edf3a5b5da8ad02ef9a | - | GPL-2.0-or-later |
| kwin | git+https://invent.kde.org/plasma/kwin | 1f5167d7627a43e9bed07b1b5a893c12d5d37a87 | - | GPL-2.0-or-later |

This crate, the monitors of the atomos Desktop without a device (decision
0341), follows **Mutter 51.1** (repository
<https://gitlab.gnome.org/GNOME/mutter>, the tree of commit
`41875922dabba1b03afd2edf3a5b5da8ad02ef9a`) in behaviour, and KWin's
output configuration store (<https://invent.kde.org/plasma/kwin>, the tree
of commit `1f5167d7627a43e9bed07b1b5a893c12d5d37a87`, its `master` when
decision 0341's study read it) in its identification of a monitor and its
placement tracker, read for it and not translated. GNOME and KDE are
named here as the origin only. Its first module, the EDID reader and the monitor's mode and scale, was the
compositor's `monitor` module, moved here whole (roadmap M22.354); the
type of a scale itself went to the Apache leaf `atomos-display-scale`,
which this crate chooses and keeps scales in.

## Licence

Mutter is licensed GPL-2.0-or-later, KWin GPL-2.0-or-later. This crate is
GPL-3.0-or-later, which both permit (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What was followed, file by file

No code of Mutter's or KWin's is in the crate. Each module follows these
files in what it decides:

- `src/backends/meta-monitor.c` (`meta_monitor_calculate_mode_scale`,
  `meta_monitor_spec_equals`) -> the crate root: the mode preferred and
  the scale from the density; `set`: the monitor's key, without the
  connector Mutter compares.
- `src/backends/meta-monitor-config-manager.c` (`create_linear`,
  `meta_monitors_config_key_equal`) and `meta-monitor-config-store.c`
  (`monitors.xml`) -> `layout`: a set's configuration remembered and the
  row no one arranged; `configuration`: what `ApplyMonitorsConfig` takes.
- `src/backends/meta-monitor-manager.c` (`ensure_configured`,
  `DEFAULT_DISPLAY_CONFIGURATION_TIMEOUT`, `is_lid_closed`) -> `layout`'s
  order of fallbacks, `trial`'s 20 seconds, `set::counted`.
- `src/core/window.c` (`meta_window_update_for_monitors_changed`) ->
  `places`: a window on a monitor gone put on the primary at its place
  relative to it.
- KWin's `src/outputconfigurationstore.cpp` (`findOutputIndex`,
  `generateLidClosedConfig`) -> `set`'s identification, the connector
  last; `layout`'s reduced set.
- KWin's `src/placementtracker.cpp` -> `places`: each window's place kept
  per layout and given back when it returns.

## Test data

Two of the EDIDs the reader is tested and fuzzed against
(`fuzz/corpus/read_edid/`) are real displays' with a gamut wider than
sRGB's, from the Linux Hardware Project's EDID collection
(<https://github.com/linuxhw/EDID>, CC-BY-4.0, the text in
`LICENSES/CC-BY-4.0.txt`), each serial number written as nought and its
serial descriptor's text as `0`, its checksums made anew (decision 0430):

| File | Display | Source |
| --- | --- | --- |
| `apple-imac-appae31.edid` | Apple iMac's panel, APPAE31 | `Digital/Apple/APPAE31/0E2A52E2FFC2` |
| `apple-studio-display-appae3a.edid` | Apple Studio Display, APPAE3A | `Digital/Apple/APPAE3A/13C3057226B7` |

`displayid-2-states-another-gamut.edid` is the test laptop's base block
with a `DisplayID` 2.0 extension whose Display Parameters block states
Display P3 -- a display stating two gamuts --, written for the reader's
tests and read back by `edid-decode` as those primaries.
