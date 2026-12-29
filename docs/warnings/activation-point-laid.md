# activation-point-laid

**A program action laid an activation point or a trust anchor.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the path as its subject; the acknowledgement holds for the bytes it
was given for, and lapses when they change.

## What it says

A program the build ran for an action laid a file in one of the places of
atomos's closed list of activation points and trust anchors, kept in one
place (decision 0326 point 13): a systemd generator, a drop-in for every
unit of a type (`service.d/`), systemd-tmpfiles' configuration beyond a
directory made, a udev rule that runs a program or starts a unit (`RUN`,
`PROGRAM`, `IMPORT{program}`, `IMPORT{file}`, `SYSTEMD_WANTS`), modprobe's `install` or
`remove`, a bus's activation file, a binary format of binfmt.d(5), the dynamic loader's preload list or
search path, PAM, the name service switch, sudo's configuration, polkit's
actions and rules, a store of trusted certificate authorities, dpkg's or
apt's configuration -- in `/etc`, `/usr/local` or `/usr` alike. It is laid
as any other file is, within what the action claims and by an owner the
accounts know, and held besides:

```text
warning[activation-point-laid]: /etc/sudoers.d/example is sudo's configuration: it runs or is trusted outside every review (decision 0326 point 13); a project that means it acknowledges this path for the facts its finding names
```

The facts it is acknowledged for are the file's digest; for a link, its
target and the digest of the file it leads to -- the layer's, or the
tree's below it -- so that bytes changed behind the link lapse the
acknowledgement too. A link there that leads to no file -- to a link, a
directory or nothing, or through a link -- is refused
([landed-out-of-place](landed-out-of-place.md)): no bytes there can be
acknowledged.

## Why it is held

A file there runs a program, or is trusted, outside every review: at every
boot, at every event, for every login, in every process. atomos renders
such things itself through their typed forms, as it renders a person's
declaration, and an action's bytes reach them only where no typed form can
exist and a person said so, path by path (the study `foreignsoftware`'s
D-11, inverted from a deny list to an allow list by its security review's
S-4). Where a typed form exists, the file is refused instead
([landed-out-of-place](landed-out-of-place.md)), the refusal saying how a
project declares what it meant: a kernel parameter naming a program the
kernel runs as root (`core_pattern`, `modprobe`, `poweroff_cmd`, `hotplug`)
is a `Sysctl` resource of the project's own, and the service manager's own
configuration (`system.conf`, `user.conf` and their drop-ins, whose
`DefaultEnvironment=` reaches every service) a `DropIn` resource on the
manager (decision 0326 point 13, amended 2026-12-29).

What remains: an acknowledged file that itself names another -- PAM's
`@include`, sudo's `@includedir`, the loader's `include` -- is
acknowledged for its own bytes, not for what it names one level deeper;
a file it names that lies on the closed list is held on its own, one that
does not is not.

## What to do

Prefer the typed form: a unit, a drop-in for the one unit, a kernel
parameter, a module's options. Where none exists and the file is what the
action is for, acknowledge it for its path with the reason; the
acknowledgement names these bytes, and a changed file is asked again.
