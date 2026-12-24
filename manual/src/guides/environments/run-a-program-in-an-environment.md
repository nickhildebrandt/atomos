---
type: how-to
---

# Run a program in a development environment

Make a development environment, set it up as you want it, install a
program in it with apt and run it. [Development
environments](../../concepts/development-environments.md) explains what an
environment shares with the machine, why you are root inside and where its
limits are.

Development environments are being built: the commands below are the ones
decided, shown as text until the command is there and each becomes a
tested transcript.

## Before you begin

- An atomos machine whose project includes development environments. A
  project includes them or does not; there is no setting that forbids them
  on a machine whose image carries them.
- For a desktop program, a machine with the atomos Desktop. On a machine
  without a display, such as a router or a server, an environment is
  entered over SSH or on the console.
- Lines that begin with `$` are typed on the machine, as yourself. Lines
  that begin with `#` are typed inside the environment, where you are
  root: no `sudo` is needed there, and there is none.

## Make an environment and enter it

Make an environment called `dev` and open a shell in it:

```text
$ atomos-environment create dev
$ atomos-environment enter dev
```

On a machine without a data pool, both commands first say that the
environment ends when you stop it, when your last session ends and when
the machine shuts down. `atomos-environment list` shows your environments,
and `atomos-environment run dev -- <command>` runs one command in one
without a shell.

## Name Debian's archive

apt installs from the archive the files under `/etc/apt/sources.list.d/`
name. Look there first: if the environment names no archive yet, name
Debian's own, as Debian's container image does, for the release the
environment holds (`trixie` for Debian 13):

```text
# ls /etc/apt/sources.list.d/
# cat > /etc/apt/sources.list.d/debian.sources <<END
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://deb.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
END
# apt update
```

## Set up the language, the time zone and links

An environment is Debian as Debian ships it. Generate the locales you use
and choose your time zone with Debian's own tools:

```text
# apt install locales
# dpkg-reconfigure locales
# dpkg-reconfigure tzdata
```

Then set the language of the shells you open inside. A shell inside reads
the files of your home, which are the machine's too, so set it in the
environment's own tree instead:

```text
# echo 'export LANG=en_GB.UTF-8' > /etc/profile.d/language.sh
```

A program the desktop starts from the environment keeps the POSIX locale.

So that a link or a file a program inside opens goes to the machine's
browser or app, install two of Debian's packages:

```text
# apt install xdg-utils libglib2.0-bin
```

A link then goes to the machine through the desktop's portal, unless a
program inside handles it itself.

## Trust the project's certificates

Where the project brings certificates of its own, they are ready in
`/run/atomos/trust-anchors/`. Take each into Debian's store under a name
that ends in `.crt`, the names `update-ca-certificates` reads:

```text
# apt install ca-certificates
# ls /run/atomos/trust-anchors/
# cp /run/atomos/trust-anchors/<certificate> /usr/local/share/ca-certificates/<name>.crt
# update-ca-certificates
```

## Give your user an account inside

A program you start with `--unprivileged` runs under your own user number,
which Debian's tree has no account for. Most programs need none, but a
program that looks its user up, such as OpenSSH's client and with it Git
over SSH, fails until you add one, as root inside, with your number, your
name and your home:

```text
$ id -u
1000
# useradd --uid 1000 --no-create-home --home-dir /home/<you> <you>
```

## Install an editor from its vendor's repository

VS Code is installed as Microsoft describes it for Debian, without `sudo`:

```text
# apt install wget gpg
# wget -qO- https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor > /usr/share/keyrings/microsoft.gpg
# cat > /etc/apt/sources.list.d/vscode.sources <<EOF
Types: deb
URIs: https://packages.microsoft.com/repos/code
Suites: stable
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/microsoft.gpg
EOF
# apt update
# apt install code
```

VS Code is built on Electron and does not start as root, so start it under
your own user number:

```text
$ atomos-environment run --unprivileged dev -- code
```

Its windows open on the desktop, the files it opens are yours in your home
and a sign-in opens in the machine's browser. Its Dev Containers need a
container engine inside the environment: install one of Debian's as root,
and start its API service as root too, so that VS Code reaches it.

## Install a desktop app from its vendor

Claude Desktop is installed the same way: add Anthropic's apt repository as
its documentation for Debian describes, then install the package and start
it under your own user number:

```text
# apt install claude-desktop
$ atomos-environment run --unprivileged dev -- claude-desktop
```

Its sign-in comes back to it through its own kind of link, and what it
keeps of the sign-in is kept in the desktop's Secret Service. A second
start brings its window forward.

## Install a program from a package file

A program built with Tauri is often handed out as a Debian package file.
Install it with apt from where you saved it, and apt brings the libraries
it needs, WebKitGTK among them:

```text
# apt install ~/Downloads/example.deb
$ atomos-environment run --unprivileged dev -- example
```

If its window stays blank, start it with `WEBKIT_DISABLE_DMABUF_RENDERER=1`
set, as Tauri's own guide advises:

```text
$ atomos-environment run --unprivileged dev -- env WEBKIT_DISABLE_DMABUF_RENDERER=1 example
```

## Run a program packaged as one file

An AppImage is one file that holds a program. Save it in your home, make
it executable, and install with apt the libraries it says it misses:

```text
$ chmod +x ~/Applications/Example.AppImage
# apt install libfuse2t64
# ~/Applications/Example.AppImage
```

As root inside, an AppImage mounts itself through FUSE. A program that
does not start as root runs `--unprivileged`, where it cannot mount, so
let it unpack itself instead:

```text
$ atomos-environment run --unprivileged dev -- ~/Applications/Example.AppImage --appimage-extract-and-run
```

## Upgrade to the next Debian release

A new Debian release is an upgrade you make with apt, as Debian's release
notes describe it: name the new release's code name in place of the old
one in the files under `/etc/apt/sources.list.d/`, then

```text
# apt update
# apt upgrade --without-new-pkgs
# apt full-upgrade
```

## Stop and remove an environment

```text
$ atomos-environment stop dev
$ atomos-environment remove dev
```

`remove` deletes the environment's tree and keeps the directories of its
programs' settings and data in your home, under
`~/.local/share/atomos/environments/dev/`, unless you add `--with-data`. It
says what it kept. Your own files in your home stay where they are.

## Verify

You are root inside, and your own user number with `--unprivileged`:

```text
$ atomos-environment run dev -- id -u
0
$ atomos-environment run --unprivileged dev -- id -u
1000
```

The second number is your own user number on the machine, `1000` in this
example.

## Related

- [Development environments](../../concepts/development-environments.md)
- [Add a module](../building/add-a-module.md)
