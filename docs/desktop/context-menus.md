# Where a right click opens a menu

This is the table of every place in atomos's own apps and in the shell
where a person may right-click. For each place it says what the person
expects to see, and what opens today. The rule for each row is what a
person expects at that spot from the desktops they know, and from what
the spot shows. GNOME's choice at the same spot does not settle it. A
place that has no menu, and should have none, gives the reason. A place
that should have a menu but has none names its carrier: the roadmap row
that builds it.

The owner's report started this table (2026-12-29 11:25): a right click
on the touchpad did nothing in Files and in the Text Editor. Roadmap row
M22.739 holds the clicks themselves. How a menu is made, held and opened
is the rulebook's [R23.18](rules.md). Each menu opens on a secondary
click: a right click of a mouse, a press at the lower right of a
touchpad, or a tap of two fingers. Where the place holds the keyboard's
focus, Shift+F10 and the Menu key open the same menu.

The same action keeps the same label in every menu, and every menu of
an item follows one order: Open first, then Open in New Tab and Open in
New Window, then the item's own actions, with what takes it away --
Remove, Delete, Move to Trash -- last. Another desktop's order is no
reason for an exception (the coordinator, 2026-12-29): Files's menu of a
selection has Star and Earlier Versions before Move to Trash.

The table was surveyed on 2026-12-29 (block secondaryclick). It is kept
up to date with every new menu and every new place.

## Files

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| An item, or the selection, in the grid or the list | Open, Open in New Tab, Open in New Window; the actions apps offer on files (R23.17); Cut, Copy; Rename, Star or Unstar; Earlier Versions (in an earlier version: Restore to Current Folder), Restore From Trash in the trash; Properties; Move to Trash (in the trash: Delete Permanently) | All but Properties | Properties: no dialog exists (M22.558) |
| The background of the grid or the list | New Folder, Paste, Select All; Empty Trash in the trash; Earlier Versions where the place keeps them; Properties of the place. New Folder and Paste are on only where the place takes files: a folder read, not Recent, Starred, the trash, a search's hits, a folder that could not be read or an earlier version | All but Properties | Properties: as above |
| The page of an empty folder, of a search with no results, of a place that cannot be read | The background's menu, as over the grid (Select All off, with nothing to select) | The background's menu (since 2026-12-29) | -- |
| The page of a read or a search still running, shown once it has run a second without a find | The background's menu, as over the grid | The background's menu (since 2026-12-29) | -- |
| A tab | Its tab menu | Its tab menu | -- |
| A place in the sidebar | Open, Open in New Tab, Open in New Window; Empty Trash on the trash while it holds a file | All (since 2026-12-29) | -- |
| A folder of the path bar | Open, Open in New Tab, Open in New Window | All (since 2026-12-29) | -- |
| A text field (location, search, rename) | GTK's text menu | GTK's text menu | -- |

## Text Editor

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| The text | GTK's text menu (Cut, Copy, Paste, Delete, Select All, Undo, Redo, emoji); the document's own item, Trim Trailing Whitespace | All | -- |
| A tab | Its tab menu | Its tab menu | -- |
| A file or folder in the folder pane | Open (a file opened, a folder unfolded), Open in Files (a folder opened there, a file's folder opened; the file not yet marked, M22.23) | All (since 2026-12-29) | -- |
| A recent document in the open popover | -- | None | Its one action, Remove, is the button on the row; activating the row opens it |

## Console

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| The terminal | Copy, Paste, Select All, Show in Files; Open Link and Copy Link Address over a link | All | -- |
| A tab | Its tab menu | Its tab menu | -- |

## Calculator

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A row of the history | Copy Result, Copy Calculation | All | -- |
| The display | GTK's text menu | GTK's text menu | -- |
| A field of the converter | Copy, Paste | All | -- |
| A tab | Its tab menu (Move to New Window, Close) | Its tab menu | -- |
| The keypad | -- | None | Each key is one action. There is nothing to choose |

## System Monitor

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A process | Properties, Memory Maps, Open Files, Pause, Resume, End, Force Stop | All | -- |
| A column's header | The columns to show | The columns to show | -- |
| The resources' graphs | -- | None | They show; they are not acted on |
| A file system's row | -- | None | A file system is opened in Files. The row is read, not acted on |

## Archive Manager

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| An entry of the archive | Open, Open With and Open Item Location on a file, Extract, Rename, Delete | All | -- |
| The sidebar | -- | None | Its menu was dropped (D9): the list's menu does the same |

## Document Scanner

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A page | Rotate Left, Rotate Right, Crop (its choices), Move Left, Move Right, Delete; the page clicked selected first | All (since 2026-12-29) | -- |

## Clocks

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A city of the world clocks | -- | None | Its one action, Delete, is the button on the row |
| An alarm, a timer | -- | None | Its actions are on the row: its switch, its Delete button |
| The stopwatch | -- | None | Its actions are its buttons. There is no object to choose |

## Weather

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A place | -- | None | Its one action, Remove Place, is the button on the row |
| A day | -- | None | Its one action, showing its parts, is the row itself |

## Sound Recorder

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A recording | -- | None | Play, Rename, Export and Delete are all on the row |

## Camera, Settings, the greeter

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| Camera's viewfinder and gallery | -- | None | There is nothing to act on beyond the buttons shown |
| Settings' panel list | -- | None | It navigates, and each panel is one place |
| The greeter's accounts and power button | -- | None | The actions are on the element itself |

## Dialogs the apps share

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| A file or a place in the file chooser (Open, Save As) | GTK's own menus of the file chooser | GTK's own menus | -- |
| The prompt for an administrator's password | -- | None | Its one field and its two buttons are the actions |

## The shell

| Place | Expected | Today | Carrier or reason |
| --- | --- | --- | --- |
| An app of the dock | Its open windows, New Window, Quit, App Details. No pinning (D-20261224-1450-2) | None | The dock's port to the library (M22.574) |
| An app of the app grid | New Window, App Details | None | The overview's port to the library (M22.575) |
| The desktop's background | Display Settings, Settings | None | The compositor draws it as a colour today, and nothing on it takes a click. Change Background follows once a picture can be set. The shell's layer surfaces on the library (M22.573) |
| A search result, a workspace's thumbnail, a window's thumbnail | -- | None | They are chosen by a click. Closing a window has its own button |
| The top bar, quick settings, the date menu | -- | None | Each is itself a menu, opened by a primary click |
| A notification | -- | None | Its actions and its close button are on it |
