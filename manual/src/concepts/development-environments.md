---
type: explanation
---

# Development environments

An atomos machine runs a system that nobody changes in place, and its
image carries no compiler and no language. [Add a
module](../guides/building/add-a-module.md#before-you-begin) says what
atomos supports of programs from elsewhere; the place it recommends for
them on any machine is a development environment. This page explains what
a development environment is, what it shares with the machine and where
its limits are.

Development environments are being built. The command and its parts are
decided, and this page describes them as decided; the commands the guide
[Run a program in a development environment](../guides/environments/run-a-program-in-an-environment.md)
shows become tested transcripts once the command is there.

## A plain Debian stable tree

A development environment is a Debian stable userland of your own, beside
the machine's system. You make it with one command, `atomos-environment
create`, and you install in it what you need, with apt, as on any Debian
machine.

atomos lays its tree from Debian's packages: the packages Debian's own
container image holds, at the state of Debian's archive that the atomos
release pins, each package checked against Debian's signature. atomos
writes nothing into that tree afterwards: no account, no setting, no
program of its own. What you install and change there is yours to tend,
and atomos's automatic updates do not reach it.

What the environment gets from the machine while it runs is given from
outside, never written into the tree:

- Your home, at the same path as on the machine.
- A directory of its own for each program's settings, data, state and
  cache, in your home under `~/.local/share/atomos/environments/<name>/`.
  Debian's programs inside keep their state there, so that a browser or an
  editor inside never writes over the settings of the machine's own apps.
  Your trash, your fonts and your list of recent files are shared.
- The machine's name resolution, so that inside, `localhost` and the names
  of your networks resolve as they do outside.
- The project's own certificates, where the project has any, ready to read
  in `/run/atomos/trust-anchors/`.
- On a machine with the atomos Desktop, its windows, sound, printing, the
  graphics processor and the desktop's services: a program inside shows
  its windows beside the apps of the desktop.

## Root inside, without root on the machine

Inside your environment you are root, automatically, without a password.
The kernel's user namespaces make that possible: your own user is root
inside, and the other users inside are ids set aside for you alone. So apt
installs packages and sets their files' owners as on any Debian machine,
and a file root makes in your home is yours.

Root inside is you outside. A program in your environment can do what you
can do at your desk, and nothing more: it reaches what you reach, it
cannot change the machine's system, and it becomes root nowhere on the
machine.

Some programs refuse to start as root, among them Chromium and every
program built on Electron, such as VS Code. Such a program runs with
`--unprivileged`: inside a further user namespace, under your own user
number, with no privilege. The desktop starts the programs it shows from an environment
this way.

Your home is root's home too: `~` inside is your home, for root as for
you, so `apt install ~/Downloads/example.deb` as root installs the file you
downloaded. Root's shell reads your `~/.profile` and `~/.bashrc` and writes
your `~/.bash_history`, the files a Bash on the machine uses. To keep
root's shell apart, set `HOME=/root` for it inside; Debian's `/root` is
there as Debian lays it.

## Where an environment is kept

On a machine with a data pool, an environment is kept there, and survives
a restart. On a machine without one, its tree lives in memory and ends
when you stop it, when your last session ends and when the machine shuts
down; `atomos-environment` says so before anything else. Your files in
your home are never part of the tree and stay where they are.

## The network

An environment uses the machine's network. A program inside that listens
beyond loopback is reachable from other devices in every network the
machine is on, so that a server you develop is reachable from a phone or
another computer without any setting. A program that listens on loopback
alone stays reachable from the machine alone.

A package that brings a service starts it when you install it: `apt
install postgresql` leaves PostgreSQL running inside the environment until
you stop it with `service postgresql stop` or stop the environment, and a
service that listens beyond loopback is then reachable from your networks
too. Debian's container image holds a file that prevents this; an
environment's tree, laid from Debian's packages alone, does not.

## What you set up yourself

An environment is Debian as Debian ships it. What you want beyond that,
you set up as on Debian, and the guide shows how:

- A language: the POSIX locale until you generate one with Debian's
  `locales` and set `LANG` for your shells. A program the desktop starts from
  an environment runs in the POSIX locale.
- A time zone: the environment keeps UTC until you set one with Debian's
  `tzdata`.
- Opening links and files in the machine's apps: install `xdg-utils` and
  `libglib2.0-bin`, and a link a program inside opens goes to the
  machine's browser.
- The project's certificates: take them from `/run/atomos/trust-anchors/`
  into Debian's `ca-certificates`.
- A new Debian release: upgrade with apt, as Debian's release notes
  describe. atomos lays new environments from the new release once it
  supports it.

## Limits

A development environment separates what you install from the machine's
system. It does not separate it from you:

- **It is no boundary against you.** Your programs on the machine can
  change the environment's tree, and the environment's programs can change
  your files: a program inside could leave something in your home that a
  program outside later runs.
- **A file made in your home under another user inside**, a package's own
  user or a container's, belongs to one of your set-aside ids on the
  machine.
- **An `--unprivileged` program** can still change the whole tree, and its
  user has no account in Debian's tree until you add one as root inside
  with `useradd`. Until then a program that looks the account up fails,
  as OpenSSH's client does.
- **A program that runs as root inside and uses libdbus or GDBus** is
  refused by the session bus, which sees you and not root. Desktop programs
  therefore run `--unprivileged`.
- **A program of yours outside an app's confinement can join an
  environment**, and is then taken for the environment, its permissions
  included: for your own programs the environment is a hurdle, not a wall.
- **Root inside has no privilege on the machine's network.** A program
  inside cannot listen on a port below 1024, open a raw socket or change
  the machine's interfaces, addresses or routes. A server that listens on
  port 80 by default, as nginx does, fails with `EACCES` until you move
  it to port 1024 or higher.
- **The kernel is shared.** An attack on the kernel from inside is an
  attack on the machine.
- **A repository you add** is trusted by you alone, and atomos's scan for
  vulnerabilities does not cover what an environment holds.

32-bit programs do not run: every atomos kernel runs without 32-bit
emulation. X11 is not supported either: atomos ships and tests nothing of
X11, and a program that needs it is yours to run with Debian's `xwayland`
inside.

## Related

- [Image-based and stateless](image-based-and-stateless.md)
- [Run a program in a development environment](../guides/environments/run-a-program-in-an-environment.md)
- [Add a module](../guides/building/add-a-module.md)
