---
type: tutorial
area: services
listing: get-started/network-and-service
---

# Add a network and a service

In this tutorial, you put a machine on a network, let yourself in to it by
SSH from that network alone, and have it serve a page there. Then you build
it and test it: atomos starts it beside a second machine on the network and
asks, from there, everything the configuration says.

## What you build

You build a project called `lab` with one machine of the same name, a
virtual machine like the one of [Your first image](first-image.md), with
three things more:

- A network, `lan`, that somebody else runs and that hands the machine its
  address.
- An account for you, `ada`, which SSH lets in from `lan` alone, with a key
  the build makes for you.
- A page that the machine serves on `lan`, with Debian's web server, and a
  test of what the page says.

At the end, you have the machine's disk and a test report in which every
claim held: among them, that SSH and the page answer from `lan`, and that
`ada` signs in with the key the build made.

## Before you begin

You need what [Your first image](first-image.md) needs: atomos installed on
a computer with Debian 13, QEMU, its UEFI firmware and a software TPM, and
network access to Debian's archive. You know its steps: this tutorial makes
a project of its own and goes through them faster.

The tutorial takes about half an hour, most of it the build.

## 1. Make the project

Make the project's directory, go into it, and let `atomos init` write the
first files, as in Your first image:

<!-- stage 3: atomos init asks whether the project takes what is proprietary and for a passphrase at the terminal, and shows a recovery key of its own whose words are typed back; stage 3 follows the page and types them -->
```console,ignore
$ mkdir lab
$ cd lab
$ atomos init --mail you@example.org --people 1 --organisation "Example Workshop" --title "My first network and service"
...
```

## 2. Declare the network

A network is declared once, in the project file, and each machine on it
says so in its own file. Open `atomos.project.yaml` and add the network
`lan` to it, as its `networks` block, and the line `plane: lab` at its
end:

```yaml
{{#include ../../listings/get-started/network-and-service/atomos.project.yaml}}
```

`internet: none` says that the internet is not behind this network: the
machine reaches nothing beyond it, and nothing beyond it reaches the
machine. Somebody else runs the network, and the machine takes the address
it is handed.

`plane` names the machine that runs the project's management services. A
project whose machine offers a service to others writes it, and `atomos
validate` refuses the project until it does; here the project has one
machine, `lab`.

## 3. Put the machine on it, and let yourself in

Open `lab.atomos.yaml` and replace its content with these lines:

```yaml
{{#include ../../listings/get-started/network-and-service/lab.atomos.yaml}}
```

Then put the page and the web server's configuration beside it. Make a
directory `hello` with the page, `hello/index.html`:

```text
{{#include ../../listings/get-started/network-and-service/hello/index.html}}
```

and the web server's configuration, `hello.conf`:

```text
{{#include ../../listings/get-started/network-and-service/hello.conf}}
```

The machine file says five new things:

- `networks` puts the machine on `lan`. A virtual machine is never
  installed, so its file says which of its sockets the network arrives on
  itself: the slot of the virtual machine's first network card,
  `pci-0000:00:10.0`, with the network untagged on it.
- `users` gives you an account, `ada`, with no password: you sign in with
  a key.
- `ssh` turns SSH on, on `lan` alone, and lets `ada` in with a key that
  the build makes: its public half goes into the image, and its private
  half stays beside the project's keys.
- `updates` says where a version you publish to the machine arrives
  from, a choice `atomos validate` asks every machine on a network for.
  A machine without a vault cannot take a published version yet, which
  `atomos validate` says as a warning; the `acknowledge` entry accepts
  it, as [Acknowledge a warning](../guides/projects/acknowledge-a-warning.md)
  explains, and the machine takes a new version as its disk written anew.
- `services` runs Debian's web server as a service of the project's. It
  speaks HTTP, and `reachable_from` names the network it answers on. The
  page and the configuration come from beside the file, through `files`,
  and the test asks the page from `lan`.

[Add users and SSH keys](../guides/users/add-users-and-ssh-keys.md) and
[Expose a service](../guides/services/expose-a-service.md) explain each
field.

## 4. Check the configuration

Check it with `atomos validate`:

```console
$ atomos validate
Validate ./lab.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
 ✓ [4/6] Check secret references against the vault [..] s
 ✓ [5/6] Gather the files and values the build reads [..] s
 ✓ [6/6] Derive build plan [..] s
┌─ Configuration valid ─[..]
│ File          ./lab.atomos.yaml [..]
│ Name          lab [..]
...
│ Users         1 [..]
...
```

The summary counts one user now: `ada`.

## 5. Build, write the disk and test

Build the image with `atomos build`, write the machine's disk with `atomos
installer write` and test it with `atomos test`, as in Your first image:

<!-- stage 3: a build fetches Debian's packages and takes minutes; stage 3 follows the page and builds it -->
```console,ignore
$ atomos build
...
```

<!-- stage 3: writing the disk reads the build before it, which stage 3 makes; stage 3 follows the page and writes it -->
```console,ignore
$ atomos installer write lab.img lab.atomos.yaml
...
```

<!-- stage 3: a test starts the image in QEMU beside a second machine on its network, which only stage 3 does; stage 3 follows the page and starts it -->
```console,ignore
$ atomos test lab.img --keys atomos.project.keys/lab
...
```

`atomos test` starts the machine beside a second one on `lan`, the prober,
which stands where a person on the network stands. From there it asks that
SSH and the page answer, and that nothing else does; it signs in as `ada`
with the private half of the key the build made, from
`atomos.project.keys/lab/`; and it asks your test of the page. Then it
breaks each claim on purpose and checks that the test notices.

## What you learned

- A network is declared once in the project file, and each machine says
  in its own file that it is on it.
- An account has no password, and SSH lets in the accounts it names, with
  their keys, on the networks it names alone.
- A service says what it speaks and from where it is reached, and nothing
  else reaches it.
- `atomos test` asks all of it from a second machine on the network, and a
  test of your own asks what the service answers.

## Next

- [Keep a secret](keep-a-secret.md) puts a secret in the project's vault
  and uses it on the machine.
- [Define networks and
  VLANs](../guides/networking/define-networks-and-vlans.md) runs a network
  of the project's own, with its addresses and its VLAN.
- [Closed by default](../concepts/closed-by-default.md) explains why the
  machine answers on nothing else.
