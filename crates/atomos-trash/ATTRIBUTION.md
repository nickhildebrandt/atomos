# Attribution

This crate implements the freedesktop.org **Trash Specification 1.0**
(<https://specifications.freedesktop.org/trash/1.0/>) for atomos, under
Apache-2.0. It ports no other implementation.

## Written from the specification

On **2026-12-27** the parts of this crate that descended from a former port
of GIO's `g_local_file_trash` and `get_unique_filename` (that port stays in
`atomos-files-model`, GPL-3.0-or-later, with its line in that crate's
`ATTRIBUTION.md`) were written anew, from the specification alone:

- `src/names.rs` -- the names a file takes in a trash;
- `src/mounts.rs` -- which mounted file systems are a person's disks, that
  may keep a trash at their top directory, decided by the kernel's file
  system type and the mount's options;
- the free helper functions of `src/directory.rs`, below `impl Directory`,
  and their tests.

They were written by a fresh Claude agent, started for that task alone,
which read only the specification's text, the Linux man page
proc_pid_mountinfo(5), and this crate's interface as signatures with a table
of the behaviour wanted as inputs and outputs. It read no other trash
implementation: not GLib's or GIO's source, nor KDE's, nor any other. Its
tests take their cases from the specification's sentences, which they cite.

The rest of the crate was written for atomos from the specification and the
kernel's interfaces.

## atomos's own code brought in

On **2026-12-27** `src/info.rs` came to read and write the information file
through `atomos_desktop_entry::keyfile` (decision 0342), as atomos's own
reader in `atomos-files-model` and the portal's writer had done since
2026-12-24. Brought in from that code, which atomos wrote itself and which
ports nothing of GIO: the reading through `keyfile::read`, the first group
asked by `start_group`, a key taken only without a locale and refused when
given twice, `Path` and `DeletionDate` unescaped by `Value::string`, and the
writing by `Value::from_string` and `KeyFile::of_group`; and their test
cases. What is atomos's own is licensed as this crate is.

The same day the information file came to be written through
`atomos_syscall_process::replacement`, atomos's own one way a name gets
content (coretech-r22): the clean room's `write_durably` went, and the
staging prefix and its sweep were written for atomos.

## Data

`tests/fixtures/info/gio.trashinfo` is an information file as another
implementation writes one, kept to prove that what it writes reads here.
