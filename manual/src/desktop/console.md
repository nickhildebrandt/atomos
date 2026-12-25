---
type: reference
area: desktop
offscreen: [Keys a program reads, The command line]
---

# Console

Console is the terminal of the atomos Desktop: it runs your shell, and the
programs you start from it, in tabs. It is a Rust port of GNOME Console
51.0 on GTK 4, libadwaita and VTE, the terminal widget GNOME Console and
GNOME Terminal draw with.

{{#picture console-shell}}

Like every app of the desktop, Console takes its light or dark style
from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture console-dark}}

## Your shell, outside the app

Console is built to run confined, as every app of the desktop is: reaching
the files and devices it is given, and nothing else. A shell started inside
that confinement would be confined with it, and so would every command you
type. So Console does not start your shell itself. It asks a small service
of your session, `atomos-console-host`, which starts your login shell as a
user service of your own, outside the app, and hands Console only the
terminal the shell runs on:

{{#diagram console-host}}

The service answers only Console, and Console talks only to the service.
Each asks the session bus for a descriptor of the other's process, has your
service manager name the unit that process runs in, and holds it to the one
the image installed. For Console that is its own app unit; for the service,
`atomos-console-host.service`. The unit must not be made at run time, its
unit file and every drop-in must lie under `/usr`, where only root writes,
and the process must still be there after the check. A name on the bus is no identity: whatever program
took the service's name would otherwise be handed every key you type,
passwords among them. A Console whose app unit is read from a file of
your own, such as one in `~/.config/systemd/user`, is refused: the tab
says the service's reason and opens no shell.

{{#picture console-refused}}

Each shell is a unit of its own, so it shows in `systemctl --user`. The
tab ends when the shell ends, even where a job the shell left behind still
holds the terminal open. A tab of your shell then closes; a tab of a
command stays, read only, and its banner says the exit status where it is
not 0 -- as your shell would say it, 128 and the signal's number for a
command a signal ended. Closing a tab hangs up its terminal, which ends the
shell and what runs in it; a job started to outlive its terminal (`nohup`,
or a job that ignores the hang-up) runs on in the shell's unit, and
`systemctl --user stop` on that unit ends it.

Two parts are not built yet. The confinement of apps is the desktop's
next step, so Console runs as your other programs do until then. And the
image does not carry the service yet, which comes with that confinement:
until it does, Console says in the tab that the host's service did not
answer, and opens no shell.

## Work in tabs

| Keys | Action |
| --- | --- |
| Shift+Ctrl+T | Opens a tab |
| Shift+Ctrl+N | Opens a window |
| Shift+Ctrl+W | Closes the tab; the window closes with its last tab |
| Shift+Ctrl+O | Shows all tabs |
| Ctrl+Page Down, Ctrl+Tab | Goes to the next tab |
| Ctrl+Page Up, Shift+Ctrl+Tab | Goes to the previous tab |
| Shift+Ctrl+Page Up, Shift+Ctrl+Page Down | Moves the tab left or right |
| Alt+1 to Alt+9, Alt+0 | Goes to tab 1 to 9, or 10 |
| Shift+Ctrl+F11 | Fullscreen |
| Shift+Ctrl+Q | Quits |
| Shift+Ctrl+P | Finds a command by its name |

**Open in Console**, in the context menu of Files, opens a window with a
tab in the folder you selected, or in the folder Files shows (see
[Actions of other apps](files.md#actions-of-other-apps)).

A new tab or window starts in the directory of the tab you are in. A tab
closes when its shell ends. A tab that ran a command given on the command
line stays when the command ends, showing **Read Only**, so that you can
read what it wrote.

{{#picture console-ended}}

Closing a tab or a window while a command still runs in it, such as an
editor or a build, asks first and lists the commands. In a narrow window
the tab bar gives way to the tab button, which shows all tabs.

{{#picture console-close-tab}}

## What the window shows

The title is the one the program in the terminal sets, such as your
shell's prompt or an editor's filename; the line under it is the
directory the shell is in, `~` for your home. A shell reports its
directory through VTE's shell integration, `/etc/profile.d/vte-2.91.sh`,
which Bash and Zsh read as they start; Console tells the shell it runs in
VTE so that the script reports it.

The header bar takes a colour while the tab you are in runs something
that deserves care:

| Colour | Shown while |
| --- | --- |
| Red | a command runs with root's rights, such as `sudo` |
| Purple | you are connected to another machine, with `ssh`, `mosh`, `telnet` or `et` |
| Blue | you are in a container, with `toolbox enter` or `distrobox enter` |

When more than one holds, the header shows one: another machine before a
container before root's rights. The tab shows the same as its icon. A
program writes text that the window then shows, so Console reads every
title, directory and link before it shows it: control characters and
characters that turn text around are removed, and over-long text is cut.

{{#picture console-privileged}}

## Copy, paste and links

| Keys | Action |
| --- | --- |
| Shift+Ctrl+C | Copies the selected text |
| Shift+Ctrl+V | Pastes |
| Shift+Ctrl+F | Searches the scrollback |
| Ctrl+plus, Ctrl+minus, Ctrl+0 | Makes the text larger, smaller, or its size again |

Selecting text also copies it to the primary selection, which the middle
mouse button pastes. Text pasted with Shift+Ctrl+V that holds both `sudo`
and a line break is shown to you first, because a line break runs the
command at once: read it, then press **Paste** or **Cancel**. Files
dropped on the terminal are pasted as their paths, each quoted for the
shell.

{{#picture console-paste}}

Ctrl and a click open a link: an address the program marks as a link, or
text that looks like one -- a web or mail address, or a path given as
a `file:` address. A link to a file on another machine is not opened. The
right mouse button offers **Open Link**, **Copy Link Address**, **Copy**,
**Paste**, **Select All**, and **Show in Files** for the shell's directory.

The search finds the text you type literally, ignoring case until you
type a capital letter. Enter and Shift+Enter, or the arrows beside the
field, go to the next and the previous match.

The text size is the same in every window and tab, and is kept. Ctrl and
the mouse wheel change it too.

## Preferences

- **Font**: your desktop's monospace font, or a monospaced font you choose.
- **Unlimited Scrollback**, **Scrollback Lines**: how many lines that
  scrolled off the screen are kept to scroll back to; 10000 at first.
- **Terminal Bell**: whether the bell plays the alert sound, and whether it
  flashes the header bar.

{{#picture console-preferences}}

Console has no colour scheme of its own: it follows the desktop's light or
dark style, with GNOME Console's palette.

## Keys a program reads

Every key a program in the terminal can read is left to it. Ctrl with a
letter is a control character, so Console's own keys take Shift as well,
and F1 is the program's own help key. **Help** in the main menu opens this
page.

## The command line

| Option | What it does |
| --- | --- |
| `-e COMMAND [ARGUMENT...]` | Runs the command in place of your shell; a single word with spaces runs through `/bin/sh -c` |
| `-- COMMAND [ARGUMENT...]` | Runs the command as given |
| `--command=LINE` | Runs the line through `/bin/sh -c` |
| `--working-directory=DIRNAME` | Starts in the directory |
| `-T TITLE`, `--title=TITLE` | Titles the tab until its program sets a title |
| `--tab` | Opens a tab in the window last used rather than a window |
| `--version` | Prints the version |
