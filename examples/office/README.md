# office: a small office's gateway and file store

Two machines of the Berlin office: `gw01`, its gateway, which runs the
office's network and the administrators' own, dials the provider's line and
answers the names of the machines on the networks it runs; and `files`, a file store on the
network the gateway runs, with a pool of two disks that mirror each other.
It shows a firewall's routes, storage pools, SSH from the administrators'
network alone, and a gateway whose secrets -- the line's password among
them -- are in a vault of its own, made from the project's.

`files` keeps the office's files on its mirrored pool and serves them to
no other machine yet: nothing on it listens for the people of the office.
It is written as the machine the project's Management Plane runs on
(`plane: files`), and the plane does not run yet: its place is checked and
its machine held to its floor, as the manual's
[What is built and what is not](../../manual/src/concepts/the-management-plane.md#what-is-built-and-what-is-not)
says. The office's desks are desktop machines as in
[`laptop-desktop`](../laptop-desktop/README.md), one person each, and this
example carries none.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`gw01.atomos.yaml`](gw01.atomos.yaml) and
[`files.atomos.yaml`](files.atomos.yaml).

## From a checkout to its images

You work in a copy of your own, out of the checkout, in a folder that is
not there yet:

```console
$ cp -r examples/office ~/office
$ cd ~/office
```

The gateway's vault is made from the project's, which a checkout does not
hold: the project's first administrator makes it. In your copy, you admit
yourself -- with your own name and mail address in place of ada's:

```console
$ atomos admin init ada --mail ada@example.org
```

Then you make the project's recovery key, the way back in when no
administrator is left ([The recovery
key](../../manual/src/concepts/administrators-and-rights.md#the-recovery-key)).
It asks the passphrase of your administrator key, shows its 27 words once,
to be written on paper by hand and kept where you keep the documents that
must not be lost, and asks them back from the paper:

```console
$ atomos key create recovery
```

The example has no recovery key, so its project file acknowledges
`unlock-key-without-escrow`: the unlock key of `gw01`, whose TPM opens its
vault, is escrowed nowhere. Your project has a recovery key now, and
`atomos validate` refuses an acknowledgement of a finding it no longer
raises. Take that acknowledgement out of your `atomos.project.yaml`, with
the comment above it. It is the only entry of the `acknowledge` block, so
the whole block goes: a block left with nothing in it is refused too.

A project an administrator pushes versions to says, for each of its
machines on a network, where those versions may arrive from: `atomos
validate` now asks for it. The office's choices, each at the end of the
machine's file -- the gateway from the administrators' network, the file
store from the office's network, as it is on no other:

At the end of `gw01.atomos.yaml`:

```yaml
updates: { reachable_from: [admin] }
```

At the end of `files.atomos.yaml`:

```yaml
updates: { reachable_from: [private] }
```

The same round of `atomos validate` asks for the line's password, which
goes into the vault. For the example, a drawn secret stands in; with a real
line, `atomos vault set pppoe-isp` asks for the provider's.

```console
$ atomos vault set pppoe-isp --generate
```

With the file store's choice written, `atomos validate` says what it does
not run yet: no version is pushed to the file store, as the receiver of
pushed versions needs a vault of its own on the machine, which `files` has
not; its finding is acknowledged as the first of its `acknowledge:` list.

In place of the `acknowledge:` line of `files.atomos.yaml`:

```yaml
acknowledge:
  - warning: unbuilt-receiver
    digest: 0f889928ee61906d388d8e4dd7b074e5b256199a89329e9352409d8bba06c179
    because: the operator pushes the machine no version
```

Then the project is given its keys, which a checkout does not hold: its
one Secure Boot db key, in its keys, which every machine's build signs
with, and each machine's two PCR policy keys. Then the project is checked
and built; the build asks the passphrase of your administrator key.

```console
$ atomos key create secure-boot-db
$ atomos key create pcr-policy --machine gw01
$ atomos key create pcr-policy --machine files
$ atomos validate
$ atomos build
```

The keys directory, `atomos.project.keys/`, stays on the computer that
builds ([The keys of a
build](../../manual/src/concepts/the-keys-of-a-build.md#the-keys-directory)),
and the files `atomos build` writes for each machine -- its `.efi`,
`.loader.efi`, `.root.raw`, `.root-verity.raw`, `.cdx.json` and
`.manifest.json` ([The
files](../../manual/src/concepts/what-a-build-delivers.md#the-files)) --
are a build's outputs. Neither is part of the project, whatever is laid
over its folder to share it.

## Testing it

Each machine is bound to its cards by a settings file of its own, beside
the project: [`gw01.settings.yaml`](gw01.settings.yaml) puts each of the
gateway's networks on a card of its own, and
[`files.settings.yaml`](files.settings.yaml) the file store's. With both,
`atomos test gw01.atomos.yaml --settings gw01.settings.yaml --settings
files.settings.yaml` builds the two machines and tests the gateway with the
file store booted beside it.
