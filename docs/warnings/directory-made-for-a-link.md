# directory-made-for-a-link

**A directory was made where a package's link names nothing.** · Category:
the run · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged: it is what the packages met, not what the configuration
describes.

## What it says

Laying the essential packages' files into the empty tree ([the
root](../build/packages.md)), a member's path went through a symbolic link --
laid by that package or by one before it -- whose target was not there, and
the build made a directory on the way so that the member could be laid. It
names the directory, the package, the member, the link and what the link
names, once for each directory made:

```text
warning[directory-made-for-a-link]: /usr/bin made for dash_0.5.12-12_amd64.deb's /bin/dash: the link /bin names usr/bin, which was not there
```

## Why it is said

A path is laid where the machine's kernel would find it, through the links
laid before it (`Rootfs::resolve`). A link that names nothing has no place to
lay below it; making the directory it names is what a write through the link
on a machine would need first. But it is a repair of what the packages
shipped, and a repair is never kept in silence: the directory has the mode of
a directory nobody described (`0755`), and a package laid later that names
the same directory decides what it is from then on.

Debian's merged `/usr` meets it: base-files ships `/bin` as a link to
`usr/bin`, and a package laid before base-files that names its programs under
`/bin` finds no `/usr/bin` yet. It is said by `atomos build`, also when the
step that laid the root came from the cache.

## What to do

Nothing, where the directories are merged-`/usr`'s, which base-files names as
it is laid. Laying merged-`/usr`'s directories before any package, and
refusing a member below a link that names nothing from then on, is the
follow-up of roadmap row M3.253, which belongs to the environment's own
bootstrapper (00-debianenvironment). For a directory the finding names below
any other link, the package that ships the link is the one to look at.
