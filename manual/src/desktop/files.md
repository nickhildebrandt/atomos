---
type: reference
area: desktop
offscreen: [Who may read your files, From a terminal, What Files does not do yet]
awaiting:
  Earlier versions: M22.412
---

# Files

Files shows your folders and the files in them, opens a file with the app
for its type, and copies, moves, renames and puts files in the trash. It
is GNOME Files 52.alpha, GNOME's file manager, rewritten in Rust. This
first part of Files browses and manages files; disk usage, the drives'
health, archives opened as folders, tabs and the network come in later
parts (see [What Files does not do yet](#what-files-does-not-do-yet)).

{{#picture files-grid}}

Like every app of the desktop, Files takes its light or dark style from
the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture files-dark}}

## The window

The window has two parts:

- The **sidebar** on the left lists the places you go to most, which are
  **Home**, **Recent**, **Starred**, your own folders such as Documents,
  Downloads, Music, Pictures and Videos, and the **Trash**; under them,
  the drives that are mounted, such as a USB stick. Its header holds the
  main menu, and its bottom shows the work in progress (see
  [Long work](#long-work-and-closing-the-window)).
- The **view** on the right shows the files of the place you are in, as a
  grid of icons or as a list. Over it, the header bar holds, from the
  left, the button that shows or hides the sidebar, **Back** and
  **Forward**, and **New Folder**. In its middle is the **path bar**,
  which names the folder you are in, from your home folder or from the
  root of the system down; each of its parts opens that folder, and the
  **Search** button follows it. Each place in the sidebar and each part
  of the path bar has a menu, opened by a right click: it opens the
  place in this tab, a new tab or a new window, and on the **Trash** it
  empties the trash too. At the header bar's right end are the
  button that switches between the grid and the list and the **View
  Options**, and, while the sidebar is hidden, the work in progress and
  the main menu.

{{#picture files-wide}}

A narrow window rearranges itself, so that the same window works beside
another one or on a phone's screen:

- Narrower than about 720 pixels, the list shows the names alone, and the
  size and date of each file, and the folder it is in where the view
  shows files of several folders, in a line under its name.
- Narrower than about 600 pixels, the sidebar hides, and opens over the
  view when you ask for it.
- Narrower than about 400 pixels, **Back**, **Forward**, **New
  Folder** and the button that chooses the view leave the header bar;
  Alt+Left, Alt+Right, Shift+Ctrl+N, Ctrl+1 and Ctrl+2 still do what they
  did, and the **View Options** still offer the grid and the list.

{{#picture files-narrowest}}

## Go to a place

Choose a place in the sidebar, or open a folder from the view by
double-clicking it or by pressing Enter. Alt+Left and Alt+Right go back
and forward, Alt+Up goes up a folder, and Alt+Home goes to your home
folder.

Ctrl+L turns the path bar into a text field, where you type the place to
go to; Escape returns the path bar. Pressing `/` or `~` in the view opens
the same field with `/` or `~/` already typed. The field takes:

| You type | Files goes to |
| --- | --- |
| `~` or `~/Documents/notes` | Your home folder, or a folder below it |
| `/etc/apt` | That folder, from the root of the system |
| `projects/site` | A folder below the one you are in |
| `file:///home/ana/My%20Files` | The folder that URI names on this computer |
| `recent:///`, `starred:///` or `trash:///` | Recent, Starred or the Trash |

{{#picture files-location}}

A path is read as written: `..` takes out the folder before it, and a
symbolic link in the path is not resolved first. A folder that is not
there, or that you may not read, is said in the view itself, and Back
returns you to where you were.

## Choose what the view shows

The **View Options** button, at the right of the header bar, holds how
the view shows the place:

- **List View** and **Grid View** choose the list or the grid.
- **A-Z**, **Z-A**, **Last Modified**, **First Modified**, **Size** and
  **Type** sort the files. Folders always come first.
- **Show Hidden Files**, or Ctrl+H, shows the files and folders that are
  hidden.

The button beside it switches between the **grid**, a grid of icons, and
the **list**, a list with the size and date of each file; Ctrl+1 and
Ctrl+2 choose the list and the grid. Files remembers these choices, and
shows the next folder and the next window the same way.

The grid fills its window as GNOME Files does: each row holds as many
icons as fit, and shares its width between them, so that the room between
the icons grows and shrinks with the window; an icon moves to the next row
only when its row has no more room for it. A folder with fewer items than
a row holds shows them at the start of the row.

{{#picture files-list}}

A file is hidden by three conventions, the same as in GNOME Files:

- Its name starts with a dot, such as `.git` or `.config`. On Linux and
  the other Unix systems such a name marks a file that programs keep for
  themselves, such as a version history, settings or caches, not a file a
  person made.
- Its name ends with `~`, such as `notes.txt~`: the backup copy an editor
  leaves.
- Its folder holds a file called `.hidden` that lists its name, one name a
  line. This hides a file whose name you cannot change, such as a folder
  another system needs at the top of a USB stick.

Hidden is not gone: a hidden file is copied, moved and put in the trash
with its folder, as any other file.

In **Recent**, **Starred**, the **Trash** and a search, the list has a
**Location** column too, the folder each file is in.

Files lists at most 1,000,000 files of a folder, and at most 100,000 in
the **Trash**. A folder that holds more shows those whose names come first
by their bytes, which is not the view's order, and a bar over the view
says so: a name that begins with a letter outside the English alphabet,
such as a German U with two dots, comes after every name that begins with
one inside it. The Trash shows your home folder's trash first, then each
disk's.

## Thumbnails

A picture in PNG or JPEG format is shown by a small copy of itself, its
thumbnail, instead of the icon of its type. A picture larger than 50
megabytes keeps its icon.

{{#picture files-thumbnails}}

The size follows the freedesktop.org Thumbnail Managing Standard, which
GNOME, KDE and other desktops share. It names four sizes, by the longest
side of the thumbnail: *normal*, 128 pixels; *large*, 256 pixels;
*x-large*, 512 pixels; and *xx-large*, 1024 pixels. Files makes *large*
thumbnails on an ordinary screen, *x-large* where a screen draws at twice
the scale, and *xx-large* beyond that, so that a thumbnail stays sharp on the
sharpest screen attached; it draws each in the place of the icon it
replaces.

A picture is data from anyone: a web page, a message or a USB stick may
bring one made to attack the program that reads it, through a bug in the
code that decodes its format. Files therefore guards it twice. The
decoders are written in Rust, which keeps a malformed picture from writing
outside the memory it was given, so a broken picture is refused rather
than corrupting anything. And Files never decodes a picture itself. For
each thumbnail it starts the decode helper, `atomos-picture-loader`, the
same program that decodes a picture for the Image Viewer, hands it the
picture already opened and one channel to answer on, and waits for the
answer at most five seconds. The helper decodes the picture, reduces it
to the thumbnail's size and hands the pixels back; Files turns them as
the photo's orientation says, as the Image Viewer does, and ends the
helper. Each picture has a helper of its own.

{{#diagram files-makes-a-thumbnail}}

Before the helper reads the first byte of the picture, it locks itself in,
in five layers:

- **Limits**: how much memory it may take, how many files it may hold
  open and how long it may compute; no file may grow. A helper that goes
  beyond a limit is ended by the kernel.
- **No capabilities**: whatever special rights of the kernel it was
  started with -- none, when the Files app starts it -- it gives up.
- **No new privileges**: no program it could start gains rights its
  starter does not have, and no other program of yours may look into its
  memory.
- **Landlock**, the Linux kernel's sandbox for unprivileged programs: the
  helper may open no file, make none, run no program and reach no network
  port.
- **seccomp**, the kernel's filter of system calls: the helper may make
  only the few calls its work needs, listed from a trace of that work when
  it was built. Any other call ends it at once.

Whatever a picture does to the decoder, it does it in a program that can
reach nothing; Files sees no thumbnail, never a crash of its own. A
picture the helper refuses -- one too large, or damaged -- keeps its
icon.

Two caveats remain. Files makes thumbnails for PNG and JPEG pictures
alone, so far.
It keeps no thumbnail on the disk yet, in `~/.cache/thumbnails` as the
standard describes, so it makes them again each time it shows a folder.

## Search a folder

Press Ctrl+F, or start typing while the view has the focus, and the path
bar becomes a search field. The view then lists the files whose names
contain every word you type, in the folder you are in and every folder
below it, whatever the case of the letters, each with the folder it is
in. Escape ends the search and returns the folder.

{{#picture files-search}}

In your home folder, Files asks the desktop's search service, whose index
of names holds the folder already, and walks itself only the folders the
index leaves out, such as a project's `node_modules` or a cache. A folder
outside your home folder, or one the index does not hold yet, Files walks
itself. Either way the view lists what is found as it comes, and sorts it
as it sorts any folder. A search reaches every depth. It follows no
symbolic link into another folder, enters no folder on another file
system, such as a USB stick mounted below your home folder, and skips
hidden files unless they are shown.

A search stops after 10,000 results or 30 seconds, whichever comes first,
and a bar over the results says which: that it shows the first 10,000
results and there are more, or that it stopped after 30 seconds. A walk
that finds more than 1,000,000 folders waiting to be searched leaves the
rest out, and the bar says that there may be more. The bar names a folder
the search could not read, such as one you may not open, and how many
there were: "1 folder could not be searched: “locked”." Where a search
found nothing, the page in the view's place says the same, and says "No
Results Found" only where Files knows the search searched everything.
Where the search service does not answer, Files says so and searches
nothing, rather than walking the folder in its place, so that a broken
index is seen.

Caveat: in your home folder, a folder the search service's index could
not read itself, such as one you may not open, is not named yet; the
search service does not tell Files of it. Files names only the folders it
walks itself. Where a search through the index finds nothing, the page
says so: "Nothing was found, but the search service may have left out
folders it could not read."

A search ignores the case of letters and their accents either way round:
a plain `e` finds a name with an accented `e`, and a typed accented `e`
finds a plain one.

## Open a file

Double-click a file, or select it and press Enter or Ctrl+O, and Files
opens it in the app set as the default for its type. Files does not start
the app itself. It asks the app, over the session's message bus (D-Bus),
to open the file, the way the freedesktop.org Desktop Entry Specification
calls D-Bus activation:

- The app's desktop entry, the file that describes an app to the desktop,
  says `DBusActivatable=true`. Its name without `.desktop`, such as
  `de.ts13.atomos.TextEditor`, is the name the app answers to on the bus.
- Files calls the app's `Open` method, a part of the standard
  `org.freedesktop.Application` interface every such app has, with the
  file's address and a token that lets the app's window come to the
  front.
- If the app is not running, the bus starts it first, as the service its
  own D-Bus service file names: a service installed with the app, under
  `/usr`, the app's own unit (`app-<name>.service`), which runs it with no
  new privileges, as every app runs.

{{#diagram files-opens-a-file}}

This has consequences you can rely on:

- The app is not a part of Files. Closing Files, or Files crashing, leaves
  the app open.
- The system sees the app as itself: the same service whoever opens a
  file in it, the file manager, the dock or a link. Its memory and
  processor time are counted for that service, and `systemctl --user
  status` shows it under its own name.
- Files gives the app only the file and the token. It chooses no command
  line, no environment and no folder for the app.

Files offers only apps that can be reached this way. When the default app
of a type cannot, Files takes the first of the type's other apps that
can; when none can, Files says that it could not open the file.

Every app of the atomos Desktop can be reached this way, as can many GNOME
apps. The token brings the app's window to the front and gives it the
keyboard, where you pressed no key or button since you opened the file
and the app shows its window within 30 seconds. Where you did, or the
screen is locked, the window does not take your work from you: it asks
for your attention instead, and you bring it to the front yourself.

A file is never run, whatever its permissions: a program or a script is
opened with the app its type has, such as an editor for a script,
or Files says that no app is installed for its type. To run a program,
start it from a terminal.

{{#picture files-no-app}}

Each file you open is added to your recent files, which **Recent** lists.

Caveat: several files opened at once are asked of their app one by one,
even where the app could take all of them in one call.

## Actions of other apps

An app can offer an action on files that Files shows in its context menu,
the menu of a secondary click or of the Menu key, and that the Text
Editor shows in its main menu for the file it has open. The Console offers
**Open in Console** on a folder, and on the folder you are in when nothing
is selected. Such an action stands in the menu's second group, after
**Open**, or after **New Folder** in the menu of the folder itself, and
only where it fits:

- It takes the files you selected, by their type and their number: an
  action for pictures is not offered for a picture and a text together,
  nor an action for one file for two.
- The action made for the files' own type comes first, then one for a
  broader type, then one for every picture or every sound, then one for
  every file; actions that fit as closely stand in the order of their
  names. The first three are in the menu, the rest under **More
  Actions**. The order never changes with what you used last.
- No action is offered in the Trash. With nothing selected, none is
  offered in **Recent**, **Starred** or a search's results either, which
  are no folder; the files you select there are offered actions as
  anywhere.
- An action named like one of the menu's own items, such as **Move to
  Trash**, is never shown, and where two apps offer actions of the same
  name, neither is shown.

{{#picture files-actions-menu}}

Choosing the action is your consent to it. Files hands the app exactly
the files you chose, nothing beside them, and the app runs as itself, in
its own service, started over the session's message bus as when a file
opens in it (see [Open a file](#open-a-file)). An app's action that
changes the files it is given is handed only files you may change; Files
says **Could not run** with the action's name otherwise, and when the app
does not run it.

Caveat: apps are not yet confined. Files hands an action only the files
you chose and checks that you may read or change them, but an app can
still reach your other files by itself until a later release runs every
app in its own confinement, with a grant for the handed files alone.

What an app offers is written in its desktop entry, in the group
`[de.ts13.atomos.FileAction1]`, which the entry names in its
`Implements=` key:

```text
[Desktop Entry]
Implements=de.ts13.atomos.FileAction1;

[de.ts13.atomos.FileAction1]
Name=Open in Console
Action=open-folders
MimeType=inode/directory;
Count=1
```

`Name` is what the menu says; `Action` the app's own action, which is
handed the files' addresses; `MimeType` the types it takes, such as
`image/*` for every picture or `inode/directory` for a folder; `Count`
how many files at once, as `1`, `2-5` or `1-`; and `Changes=true` says
that it writes the files. Files reads these entries without starting the
apps, and only those the system installed, beneath its read-only `/usr`:
an entry in your own `~/.local/share/applications`, or in any other
directory, offers nothing. An entry that does not read
as described here offers nothing either, and the system journal says
why.

## Copy, move and rename

Select files and press Ctrl+C to copy them or Ctrl+X to cut them, go to
another folder and press Ctrl+V to paste them there. Cut and pasted files
are moved. **New Folder**, or Shift+Ctrl+N, makes a folder, and
**Rename**, or F2, renames the file selected. A right click in a
folder, beside its files or in an empty folder, opens the folder's menu
with **New Folder** and **Paste**. Both are offered only where files can
go: not in **Recent**, **Starred** or the **Trash**, not over a search's
results, and not in a folder that cannot be read. The dialog that asks for
the name refuses a name with a `/`, the names `.` and `..`, a name longer
than 255 bytes and a name already in the folder, and warns that a name
starting with a dot hides the file.

{{#picture files-rename}}

Files never replaces a file. Where a name is taken in the folder a file
goes to, the file gets a free name: `report (2).txt`, then
`report (3).txt`. A file pasted into its own folder is a copy beside it:
`report (Copy).txt`, then `report (Copy 2).txt`. Two programs that make a
file of the same name at the same moment never replace each other's
either, because Files gives a name only where nothing has it, in one
step the kernel guarantees.

A copy is whole or not there. Each file is written under a hidden name
in the folder it goes to, beginning with `.atomos-files-`, and takes its
own name only once all of it is written and on the disk. A copy that
fails, that you stop, or that ends with the computer's power never leaves
a cut-off file under a name that looks complete. A move within one file
system renames the file, at once; a move to another file system copies
it, and removes the original only once the copy is whole. It removes only
what it copied: a file that changed or arrived in a folder after the copy
read it stays where it was, as do pipes, sockets and devices, which are
not copied, and the folder that holds them.

A copy keeps each file's permissions and times, and copies symbolic links
as links. It never follows a link into a folder it was not asked to
copy, and does not keep the set-user-ID, set-group-ID and sticky bits.

## The trash

**Move to Trash**, or the Delete key, puts the selected files in the
trash. A message at the bottom of the window says so, with **Undo**. In
the **Trash**, **Restore From Trash** puts a file back where it was.

The trash is the one of the freedesktop.org Trash Specification 1.0,
which GNOME, KDE and other desktops share, so a file you put in the trash
with one of them is in the trash of the others. It is a folder in your
home folder with two folders in it:

```text
~/.local/share/Trash/
    files/
        report.pdf               the file itself
    info/
        report.pdf.trashinfo     where it was, and when it was put there
```

```text
[Trash Info]
Path=/home/ana/Documents/report.pdf
DeletionDate=2026-12-21T14:05:09
```

Files writes the `.trashinfo` file first, whole and on the disk, and
moves the file into `files/` after it, under the same name: whatever
stops Files between the two steps, no file is ever in the trash without
the record of where it came from. A file restored never replaces a file
now in its place.

Files reaches every name in the trash without following a symbolic link.
Even a trash in which someone planted links cannot make Files act on a
file outside it: the class of flaw a crafted USB stick used against GNOME
Files in 2026.

To empty the trash, open Trash and choose **Empty Trash** in the banner
over its files, or **Empty Trash** in the menu its background opens on
a right click; to delete only some files for good, select them in Trash and
choose **Delete Permanently** in their menu. Files asks first, as either
cannot be undone, and an undo of putting a file in the trash is no longer
offered once the trash is emptied; an emptying that stopped short keeps
it.

{{#picture files-trash}}

A file on a USB stick or another disk goes into that disk's own trash,
a folder at the top of the disk: `.Trash/<your user number>` where the
disk's owner made a shared `.Trash` folder that passes the specification's
checks, else `.Trash-<your user number>`. The **Trash** lists the trash of
every disk that may keep one, and **Empty Trash** empties them all. Such a
file keeps taking room on its disk until the trash is emptied.

Caveat: a disk that keeps no trash refuses a file, which stays where it
is. Such a disk is one mounted read-only, one that lives in memory such as
`tmpfs`, a network share other than NFS, such as a Windows (SMB) share or
a folder mounted over SSH, any file system Files does not name as a disk,
such as a CD or a system image, and a disk whose top folder lets you make
no trash folder of your own there, such as a second disk whose top folder
only the administrator may write to.

## Earlier versions

Where your home folder, or another folder of yours, is a dataset of one
of the computer's ZFS pools and the computer's backup goes to a hub, the
computer keeps earlier versions of your files: the backup takes a
snapshot of every dataset of the pool it backs up as often
as the project's `backup.every` says, each day unless it says otherwise,
and keeps each snapshot on the computer for two weeks (see
[Backups](../concepts/backups.md)). A snapshot is the whole dataset as it
was at one moment, read-only.

Select one file or folder and choose **Earlier Versions…** in its menu,
or choose it in the menu of the folder you are in. The dialog first says
what the backup does on this computer, as its own
settings say: how often a version is kept -- once a day, once a week or
every few days -- and that each stays at least 14 days, and when the
oldest was kept; or that the backup does not include this place, or that
the computer has no backup, and then that the versions kept before are
not removed. It lists the versions by day, newest first:
a file's each **Kept at** the time it was kept, with its size and when it
was **Changed**; a folder's as **Show Folder as It Was at** that time,
with the number of items it held. A version that is the same as the file
now is not listed, and a file that did not change from one snapshot to
the next is listed once.

- Choose a version to open it, as any file: in the app for its type,
  read-only. A folder's version opens in the window, under a banner that
  says when it was kept, where nothing can be cut, renamed, put in the
  trash, made or pasted; **Show Current Folder** in the banner returns
  to the folder as it is now. The versions of the top of a dataset, such
  as your home folder itself, are only shown, never copied back whole, as
  their rows say: save copies of what is in them.
- **Restore** puts the version in the file's place: the file now goes to
  the trash first, so that it can be brought back from there. One Ctrl+Z
  brings the file back to its place and puts the version's copy in the
  trash, so that nothing you changed in it since is lost.
- **Save a Copy** copies the version beside the file now, named by the
  moment it was kept, such as `report (2026-12-15 02-00).txt` -- digits
  and no colon, so that the copy can go to a USB stick or another system
  later -- and the file now stays as it is; where the file is gone, the
  copy takes its own name.

A file you deleted is found through its folder: open the folder's
earlier versions, open the version that still holds the file, select it
and choose **Save a Copy in This Folder**, which copies it to the folder
as it is now, under its own name where that is free and named by the
moment otherwise.

Files reads the snapshots where ZFS shows them, in the hidden folder
`.zfs/snapshot` at the top of each dataset, with your own rights and no
others:

- Only the person who owns the dataset is offered its versions.
- A version is read with the rights its file had when it was kept: a file
  that was not yours to read then is not listed, and the dialog says how
  many it found so. A file in a folder you could not open then is not
  found at all.
- A snapshot cannot be written; nothing you do to a version changes it.
- An encrypted dataset's versions can be read only while it is unlocked.

Where there is no version, the dialog says why, and what the backup
keeps. A snapshot that is removed while you have a version open stays
until you close it; the backup removes it at a later run.

Before an item is deleted for good -- from the trash, or by undoing a
copy -- the question says whether it can still be found: "It stays in
its folder's earlier versions at least until" the last day before the
newest snapshot that holds it may be removed, where a snapshot holds it
as it is now. Where a snapshot holds only an earlier state of it, or it
is a folder, the question says that it stays only as it was then, and
that what changed since cannot be restored. Where no backup removes
snapshots, no day is named. Where no snapshot holds it, the question
says "It cannot be restored."

Caveats:

- Snapshots are taken only on a computer whose backup goes to a hub, so
  a computer without one has no earlier versions.
- A home folder that is a dataset of the computer's pool is yours: the
  computer gives it to you each time it starts, and its versions are
  offered. Where the pool is encrypted, the home is opened after that
  moment and still belongs to the system, so its versions are not offered
  yet; the dialog says that earlier versions are shown only of your own
  files. Another folder of yours that is a dataset you own offers them.
- **Restore** is offered for a file, not a folder: a copy of a folder's
  version is saved beside the folder. It is offered only where the file
  is on the same file system as your trash, which takes no file of
  another; in a folder of yours that is a dataset of its own, the dialog
  says so, and you save a copy beside the file now instead.
- The versions are of the file at its place: a file that was renamed or
  moved since is found under its old name, through its folder.
- Files does not offer earlier versions in a properties dialog yet, as
  it has none; the menu is the way.

## Undo and redo

Ctrl+Z undoes what you did last, and Shift+Ctrl+Z redoes what you undid;
**Undo** and **Redo** are in the main menu too. Files keeps the last 32
things you did, for all its windows together:

| What you did | Undo |
| --- | --- |
| Copied | Deletes the copies for good, once you agree; they do not go to the trash |
| Moved | Moves each file back to the folder it came from |
| Renamed | Renames it back |
| Put in the trash | Restores those very files from the trash; a file the trash has since given another's place to is left alone |
| Restored an earlier version | Puts the version's copy in the trash and brings the file back from it, in one step |
| Made a folder | Deletes the folder; one that holds files since, once you agree |

{{#picture files-undo-copy}}

Doing something new forgets what you could redo. Where a file is in the
way, an undo does not replace it, and says so. An undo that fails says
why and is forgotten, so that the next Ctrl+Z reaches what you did before
it; one you stop keeps what it had not reached, to undo again. What an
undo or redo did before it stopped can be redone or undone in turn.

## Starred files and recent files

**Star** marks a file you want to find again, and **Starred** in the
sidebar lists every file you starred; **Unstar** takes the mark off.
GNOME Files keeps stars in the database of its search indexer. Files runs
no indexer and keeps them in a file of its own,
`~/.local/share/atomos-files/starred`, one file a line. A star follows its
file when you rename or move it in Files. Only files in your home folder
can be starred, as in GNOME Files.

{{#picture files-starred}}

**Recent** lists the files you opened recently, with Files or another
app, from the list of recent files the apps of the desktop share.

## Drives

Under the places, the sidebar lists the drives that are mounted where you
reach them, such as USB sticks, memory cards and disks the system
mounted for you, and file systems mounted below your home folder. Choose
one to see its files. The list follows as drives come and go.

{{#picture files-drive}}

One caveat remains. Files cannot unmount or eject a drive yet, nor mount
one that is not mounted.

## Long work and closing the window

Copying, moving, putting in the trash, restoring, renaming, making a
folder, undoing and redoing take time on many or large files. Every app
of the atomos Desktop shows such work in one place, the **operations
indicator**:

- With the sidebar shown, the indicator is at the sidebar's bottom and
  lists the operations by name, with a small pie that fills as each goes
  on. With the sidebar hidden, it is a button with one pie of all the
  work, in the header bar beside the main menu.
- Press it to see every operation, with what it is doing now and a
  **Cancel** button each.
- An operation appears once it has run for a second, so that short work
  never flickers past.

{{#picture files-operations}}

The window never freezes while work runs. Closing a window does not stop
its work: you asked for those files, and stopping half way would leave
nothing usable. While any work runs, Files keeps running even with no
window open. Ctrl+Q quits, and cancels all the work still running.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
| Ctrl+N | Opens a new window on the same place |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Enter, Ctrl+O | Opens the selected files |
| Shift+F10, Menu | Opens the menu of the selected files, or of the folder |
| Shift+Ctrl+N | Makes a new folder |
| Ctrl+X | Cuts the selected files |
| Ctrl+C | Copies the selected files |
| Ctrl+V | Pastes files into the folder |
| F2 | Renames the selected file |
| Delete | Puts the selected files in the trash |
| Ctrl+Z | Undoes |
| Shift+Ctrl+Z | Redoes |
| Ctrl+1 | Shows the list |
| Ctrl+2 | Shows the grid |
| F5, Ctrl+R | Reads the folder again |
| Ctrl+H | Shows or hides hidden files |
| F9 | Shows or hides the sidebar |
| Ctrl+A | Selects every file |
| Alt+Left | Goes back |
| Alt+Right | Goes forward |
| Alt+Up | Goes up a folder |
| Alt+Home | Goes to your home folder |
| Ctrl+L | Lets you type the place to go to |
| / | Lets you type a place from the root of the system |
| ~ | Lets you type a place below your home folder |
| Ctrl+F | Searches the folder and the folders below it |
| Escape | Ends the search, or the typing of a place |

{{#picture files-shortcuts}}

Files has no Preferences yet: it remembers the choices of its views by
itself.

## Who may read your files

What you save is yours alone: every app, the Console and a login over SSH
make a file that only you may read and write, `0600`, and a folder that
only you may open, `0700`. Nobody else with an account on the computer
reads it, by its mode as by your home folder, which is yours alone too. A
file keeps the mode it has: atomos never changes one by itself, so a file
copied in with its permissions keeps what it had.

In the Console, `ls -l` shows a file's mode, and `chmod` changes it:
`chmod go-rwx report.odt` takes every permission of the group and of
others away, and `chmod -R go-rwx Documents` does so for a folder and
everything in it. A file you give others a permission of on purpose keeps
it; giving one never opens your home folder to them.

## From a terminal

`atomos-files` opens a window on each folder you name, as a path or a
`file:` URI, and on your home folder where you name none.
`atomos-files --version` prints its version. A second `atomos-files`
hands its folders to the one already running.

## What Files does not do yet

This is the first part of Files. Later parts bring tabs; zooming the
icons; bookmarks, other locations and the network; unmounting and ejecting
drives; a dialog that asks what to do with a file of the same name;
thumbnails kept on the disk and for more formats; a quick preview on the
space bar; dates said as "Today" or "Yesterday"; disk usage and the
drives' health; archives opened as folders; and writing images to drives
and discs.
