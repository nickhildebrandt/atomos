# office: a small office's gateway and file store

Two machines of the Berlin office: `gw01`, its gateway, which runs the
office's network and the administrators' own, dials the provider's line and
answers the names of the machines on the networks it runs; and `files`, a file store on the
network the gateway runs, with a pool of two disks that mirror each other.
It shows a firewall's routes, storage pools, SSH from the administrators'
network alone, and a gateway whose secrets -- the line's password among
them -- are in a vault of its own, made from the project's.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`gw01.atomos.yaml`](gw01.atomos.yaml) and
[`files.atomos.yaml`](files.atomos.yaml).

## From a checkout to its images

The gateway's vault is made from the project's, which a checkout does not
hold: the project's first administrator makes it. In this directory, you
admit yourself -- with your own name and mail address in place of ada's:

```console
$ atomos admin init ada --mail ada@example.org
```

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

Then each machine is given its keys, which a checkout does not hold: its
PCR policy key, and the project's Secure Boot key set, made for the
first machine -- its PK and KEK into the vault -- and copied for the other. Then the project is checked and
built; the build asks the passphrase of your administrator key.

```console
$ atomos key create pcr-policy --machine gw01
$ atomos key create secure-boot --machine gw01
$ atomos key create pcr-policy --machine files
$ cp atomos.project.keys/gw01/secure-boot-db.key atomos.project.keys/gw01/secure-boot-pk.crt atomos.project.keys/gw01/secure-boot-kek.crt atomos.project.keys/gw01/secure-boot-db.crt atomos.project.keys/files/
$ atomos validate
$ atomos build
```
