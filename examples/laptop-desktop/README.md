# laptop-desktop: a person's laptop with the atomos Desktop

One laptop, `kq7zvx`, an HP EliteBook 650 G10 that starts from a USB disk
straight into its person's session on the atomos Desktop. It shows the
firmware of its graphics, its sound and its Wi-Fi taken under the project's
consent to what is proprietary, and a work disk on the disk's second
partition that outlives every start; its person's home does not, as a home
lies on a pool and never on a mount, which nothing encrypts. How it is
installed beside another system is
[the laptop's own page](../../docs/planning/the-laptop-desktop.md).

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`kq7zvx.atomos.yaml`](kq7zvx.atomos.yaml).

## From a checkout to its image

In this directory, the project is given its keys, which a checkout does not
hold: its Secure Boot db key, in its keys, and the machine's two PCR policy
keys. Then the project is checked and built.

```console
$ atomos key create secure-boot-db
$ atomos key create pcr-policy --machine kq7zvx
$ atomos validate
$ atomos build
```
