# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | - | GPL-2.0-or-later |

This crate, what the desktop shell and its providers share
(decision 0262), ports nothing of GNOME's: the interfaces
`de.ts13.atomos.DesktopShell.LiveItems1` and `de.ts13.atomos.DesktopShell.DateMenu1` are
atomos's own, since no standard covers an app's live items or its entries
in a date menu. Their shape follows **GNOME Shell**'s own provider
interface, `org.gnome.Shell.SearchProvider2` (`main` at commit `9f080c59`,
<https://gitlab.gnome.org/GNOME/gnome-shell>,
`data/dbus-interfaces/org.gnome.ShellSearchProvider2.xml`): a list of
`a{sv}` dictionaries answered by a method and named by string keys. The
search's interface, `de.ts13.atomos.DesktopShell.SearchProvider1`, is that
interface's introspection under atomos's own name, its time stamp the
activation token (`search`; decision 0262's amendment below point 3,
proposed by the coordinator on 2026-12-31, awaits the owner, Q-736). GNOME
is named here as
the origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later. This crate is GPL-3.0-or-later,
as the shell and the apps that use it are (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

- None. The interfaces' introspection (`interface`), the reading and
  writing of an item list as a `GVariant` (`items`) and the serving of a
  list on a connection (`serving`) are atomos's own.
