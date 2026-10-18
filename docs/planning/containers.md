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
planned block is `containers: name, image, pod, reachable_from`. Three things
are open: whose Podman runs them (Q-175), how their network meets the one
ruleset atomos writes (Q-176), and how a layer that takes files away is kept
(Q-177).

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

atomos already fetches a registry's image and checks every blob against its
digest (`atomos-oci`, the base image); the store is that image's layers
unpacked into `diff` directories and the JSON beside them, written into the
root file system the build packs, and the image's digest pinned in the lock
file as the base image's is (§13).

## The order it is built in

1. **The store**: a writer for the layout above, held to Podman reading it as
   an additional store and running from it — a layer per image or a layer per
   layer, as Q-177 answers.
2. **The block and its check**: `containers` and `pod`, the image by a
   reference the lock file pins by digest.
3. **The module**: Podman from Debian, the store in the image and named in
   `storage.conf`, a Quadlet file per container through the unit module (the
   contract stage refuses a `[Container]` section written anywhere else), the
   network as Q-176 answers, and the summary's line of what the images cost.
4. **The claims**: the container runs from the baked image and fetched
   nothing; its published port answers from the networks named and from no
   other (L4); the unit is confined under its ceiling.
5. **Cut to atomos, measured**: what a container costs in memory beside the
   root file system held in memory (§17), and what its network costs.

## Not here

A registry that asks for a password, a container's state on a pool, and
passing PostgreSQL's socket in come after a container without them runs; the
last waits on PostgreSQL (Q-171).
