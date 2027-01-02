# Attribution

This crate, the terminal's daemon of the Console of the atomos Desktop,
carries the part of the port of GNOME's terminal library **VTE 0.80.1**
(<https://gitlab.gnome.org/GNOME/vte>) that holds a terminal's
pseudo-terminal while a program runs in it: VTE reads the controlling side
whenever it has something (`src/vte.cc`, `Terminal::pty_io_read`), feeds
what it read to its parser in bounded chunks (`Terminal::process_incoming`)
and writes the terminal's answers back to the program. GNOME Console
51.0 (<https://gitlab.gnome.org/GNOME/console>) does this inside its
window's process, through VTE's widget. GNOME is named here as the origin
only.

Here it is a process of its own for each terminal, which reads the
terminal while no window shows it and keeps a finished program's last
screen (the owner's decisions D-20261224-1333 and D-20261224-1340, the
study rustterminal). What it takes from upstream is the behaviour -- the
controlling side read always, in slices, and the emulator's own answers
written back -- rather than any code: the emulator it feeds is
`atomos-terminal-emulator`, the port of VTE's parser and handlers, and
the daemon's loop, its bounds, its hold and its tests are the port's own.

VTE is licensed LGPL-3.0-or-later and GNOME Console GPL-3.0-or-later; this
crate is GPL-3.0-or-later, as every port of the atomos Desktop is
(decision 0103).
