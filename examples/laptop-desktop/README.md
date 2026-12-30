# laptop-desktop: a person's laptop with the atomos Desktop

One laptop, `kq7zvx`, an HP EliteBook 650 G10 that starts from a USB disk
straight into its person's session on the atomos Desktop. It shows the
firmware of its graphics, its sound and its Wi-Fi taken under the project's
consent to what is proprietary, and one pool on its disk, encrypted, whose
datasets keep its person's home and its work across every start. The home
is the person's only once roadmap M6.39 gives a home on an encrypted pool
to its person after the key: until then it is root's, the session cannot
write it, and the file acknowledges it (`unbuilt-encrypted-home`). How it
is installed is [the laptop's own page](../../docs/planning/the-laptop-desktop.md).

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`kq7zvx.atomos.yaml`](kq7zvx.atomos.yaml).

## From a checkout to its image

The laptop's vault, which gives its pool its key at boot, is made from the
project's, which a checkout does not hold: the project's first
administrator makes it. In this directory, you admit yourself -- with your
own name and mail address in place of ada's:

```console
$ atomos admin init ada --mail ada@example.org
```

A project an administrator pushes versions to says, for each of its
machines on a network, where those versions may arrive from: `atomos
validate` now asks for it. The laptop's choice, at the end of its file --
from the home network, the one it is on:

At the end of `kq7zvx.atomos.yaml`:

```yaml
updates: { reachable_from: [home] }
```

Then the project is given its keys, which a checkout does not hold: its
Secure Boot db key, in its keys, and the machine's PCR policy key. Then the
project is checked and built; the build asks the passphrase of your
administrator key.

```console
$ atomos key create secure-boot-db
$ atomos key create pcr-policy --machine kq7zvx
$ atomos validate
$ atomos build
```
