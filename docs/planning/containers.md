# Containers — how they are built

What is decided: **a container's image is fetched at build time and baked
into the image**, into a read-only store Podman reads beside its own
(`additionalimagestores`) — finished when the build is, nothing fetched at
the first boot, and the summary says what it costs in memory and in the UKI
([Q-142](decided.md#q-142--container-images-are-in-the-uki)). From the master
prompt (§16): a single container, or several in a pod with a network of their
own, and no case beyond those two; images from a registry, never built here;
the units Podman's Quadlet generates rather than written by hand; a
container reaches the host's PostgreSQL socket only when it is passed in. The
planned block is `containers: name, image, pod, reachable_from`. Round 14
decided whose Podman runs them (Q-175), how their network meets the one
ruleset atomos writes (Q-176), and how a layer that takes files away is kept
(Q-177) -- [decided](decided.md#containers). Measuring the store settled two
more: each container's ids are a fixed range, the image's files written into
the store already in it (Q-259), and a container's image is asked what it
names on every build, as the base image is (Q-260).

## The store, as Podman writes one

Measured with Podman 5.4.2 on Debian 13, pulling into a root of its own
(`podman --root … --storage-driver overlay pull`):

- `overlay-layers/layers.json`: one object per layer — `id`, `parent`,
  `diff-digest` and `diff-size` (the uncompressed layer's), the compressed
  digest and size, the ids it holds files under (`uidset`, `gidset`) — and a
  `<id>.tar-split.gz` beside each, which rebuilds the layer's tar from its
  files. A layer's `id` is its diff digest's hex for the first layer, and
  `sha256(<parent id> + "+" + <diff digest hex>)` for each one after: checked
  on every layer of an image of seven.
- `overlay/<id>/diff`: the layer's files; `overlay/<id>/link` a short name,
  and `overlay/l/<short name>` a link to the `diff` — what goes into an
  overlay mount's option string, which has a length limit.
- `overlay-images/images.json`: the image's `id` — its configuration's
  digest — its names, its top layer, and its "big data": the configuration
  and each manifest, by name, as files under `overlay-images/<id>/` named
  `=` and the name in base64.

The same store, read by **another** root as an additional store
(`--storage-opt additionalimagestore=…`): `podman images` lists both images as
read-only, and `podman run` starts one. That is what the store atomos writes
is held to (§7), with an image whose layers take files away (whiteouts) among
the cases. An image folded into one layer — what Q-177 asks about — runs from
such a store as well: measured with `redis:7-alpine`, seven layers folded into
one, the configuration still listing the seven.

What Podman demands of a store it reads, measured by writing one by hand and
taking parts away:

- **A layer's record needs `diff-size` and a `diff-digest`.** Without both,
  Podman calls the image's size unknown, the image "corrupted" -- and `podman
  run` then tries to pull it, which is why every container atomos writes is
  `Pull=never`. The digest is not checked against anything.
- **`layers.lock` and `images.lock`**: Podman makes them where it may write,
  so the store carries them, for the one it may not.
- **`created`** on the image's record, or `podman images` shows the image as
  made 292 years ago.
- **Nothing else** of what a pull writes: the layer's tar-split, its
  compressed digest and size, an image's `metadata`, a layer's `empty`,
  `work` and `merged` directories. A store without them lists and runs.

**Ids** (Q-259). An overlayfs mount cannot itself be id-mapped on Debian 13's
kernel, 6.12 -- `mount_setattr` refuses it where a tmpfs takes it -- and the
store is read through the machine's root, which is an overlay. With
`UserNS=auto` Podman would therefore copy an image's files, chowned, for each
container. A layer whose files are already in a range of ids, recorded so
(`uidmap` and `gidmap` in its record), Podman takes as it is for a container
whose map is the same: measured, the container's layer of its own is laid on
it directly and nothing is copied. An image's layer may have several such
copies; the image's record lists the others as `mapped-layers`.

atomos already fetches a registry's image and checks every blob against its
digest (`atomos-oci`, the base image); the store is that image's layers
unpacked into `diff` directories and the JSON beside them, written into the
root file system the build packs, and the image's digest pinned in the lock
file as the base image's is (§13).

## The order it is built in

1. **The store. Built**: the containers module's writer
   (`crates/atomos-modules/src/containers.rs`) puts an image's folded files
   into the store once per range of ids, each copy below a layer of its own
   with its short name, and writes the records and the big data Podman reads.
   Its oracle makes an image of two layers, the second taking a file away and
   emptying a directory, folds it as a build does, writes it into a store in
   two ranges, and has Podman -- rootless, with a root, a configuration and a
   user namespace of the test's own -- list it read-only under both its names
   and run a container in each range: the files as the image owns them, the
   file taken away gone, a hard link still one, set-user-id kept, and no layer
   copied into Podman's own store. It found that the two copies of one image
   had one short name, which ran the second container from the first's files.
2. **The images, fetched by the build. Built**: a step names the images it
   writes (`Step::pulls`); the build asks what each reference names before
   any step runs, in a stage of its own, as it asks for the base image (Q-260)
   -- the base image now fetched by the same code; keeps the step, and every
   step after it, under the digests; and fetches and folds an image only when
   the step runs, handing it to the module (`Build::images`). A reference by
   digest is served from the cache with nothing asked. The record and the SBOM
   name each image by the digest of its manifest, the SBOM with OCI's package
   URL; SPDX's own tools read it.
3. **The block and its check**: `containers` and `pod`, the image by a
   reference, a tag or a digest.
4. **The module**: Podman from Debian, the store in the image and named in
   `storage.conf`, a Quadlet file per container through the unit module (the
   contract stage refuses a `[Container]` section written anywhere else), the
   network as Q-176 answers, and the summary's line of what the images cost.
5. **The claims**: the container runs from the baked image and fetched
   nothing; its published port answers from the networks named and from no
   other (L4); the unit is confined under its ceiling.
6. **Cut to atomos, measured**: what a container costs in memory beside the
   root file system held in memory (§17), and what its network costs.

## Not here

A registry that asks for a password, a container's state on a pool, and
passing PostgreSQL's socket in come after a container without them runs; the
last waits on PostgreSQL (Q-171).
