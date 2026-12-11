# files

## Summary

What the operator shipped beside the configuration, copied into the image byte
for byte. It is the escape hatch for everything no module covers yet, and a
deliberately narrow one: a path in, a path out, and the metadata the
destination needs. No templating and no inline content, because a configuration
that carries payload stops being readable at a glance. Each entry is one step.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `files[].from` | path | — | yes | The source on the build machine, relative to the configuration file. No `..` component: a configuration and the files it ships travel together |
| `files[].to` | absolute path | — | yes | Where it goes in the image. Absolute and normalised: no `.` or `..`, no doubled or trailing slash |
| `files[].mode` | string | the source's | no | Octal and quoted, `"0644"`: YAML reads an unquoted `0644` as octal or as decimal by its version, so a number is refused as the file is read (Q-337). The absolute symbolic form `ls` prints, `rw-r--r--`, is the former spelling, read as the octal it means. Relative forms such as `u+x` are refused |
| `files[].owner` | name or numeric id | `root` | no | A name has to be an account the image will have: one declared under `users`, one every Debian image has, or one a package creates ([below](#pitfalls)). A number is taken as it is |
| `files[].group` | name or numeric id | `root` | no | A name has to be `root`, a declared account's own group, or a group a declared account joins. A number is taken as it is |
| `files[].recursive` | boolean | `false` | no | Copy a whole directory tree rather than one file |
| `files[].dot_files` | boolean | none | with `recursive` | Whether names beginning with a dot come along. Required with `recursive: true`, refused without it |
| `files[].replaces_atomos` | boolean | `false` | no | That this copy replaces a file atomos writes of its own accord — the one way past "one file, one writer", and only for one named file (Q-099). Refused where the hardening lives, over a file another block describes, with `recursive`, and where atomos writes nothing |

What a copy carries:

| | |
| --- | --- |
| Contents | Byte for byte, including a file nothing can read as text |
| Mode | The declared one, or the source's — a filesystem keeps a mode, and so does this |
| Owner and group | The declared ones, resolved against the **image's** accounts rather than the build machine's, or `root` |
| Links | As links. Following one would let a tree pull in whatever it points at |

In a tree, a declared `mode` applies to every **file**. Directories keep the
mode their source has, because a directory that is not executable is one
nothing can enter. Owner and group apply to files and directories alike.

**This does not go through [system-file](system-file.md)**, and that is the
point of the distinction. A system file is one atomos decided the contents of,
so it carries a header and a mode nobody chooses. These are the operator's
bytes: a header would corrupt a certificate, and a mode of our choosing would be
us deciding something the operator already decided.

## Prerequisites

None declared; the copies come late in every build, and the plan works out
where from what each step reads and writes (Q-106). Accounts first, because a
copy reads the account files — it may belong to one the configuration declared,
and an owner that does not exist yet is a copy owned by nobody. Every step that
runs a program first too — every package install — because a copy may sit
inside a path a package owns: a package's files are no module's to guard, and one installed afterwards
would replace the copy without a word — dpkg keeps a changed configuration
file, and nothing else. And a copy is what an operator edits most: every step
after a changed one runs again, and among the steps left to choose the plan
puts what a line of the configuration asked for after what every image gets. Before this
order, a changed `motd` rebuilt the example gateway from its firewall onwards,
kernel included, in 65 to 70 seconds
([0023](../measurements/0023-the-copies-last.md)).

The source is read twice. The check step's third level, which `atomos
validate` and `atomos build` both run, looks at it before anything is built —
it is there, it is a file or a directory as `recursive` says, and it
carries no setuid or setgid bit nobody wrote down — and the step reads it into
its cache key, so editing the file runs the step again rather than serving what
the last build produced ([the cache key](../build/plan.md#the-cache-key)).

## Declared ports

None.

## Hardening

Nothing here loosens anything on its own, and three things are refused:

- **An inherited privilege bit.** A source with setuid or setgid and no `mode`
  is refused before anything is built — anywhere in a tree as well, where it is
  worse, because nobody reading the configuration can see how many files the
  copy covers. A mode that writes the bit, `"4755"`, is allowed: it is
  visible in the file and reviewable.
- **Anything anybody may write to.** When every step has run, the build looks
  through the finished tree and refuses a file or directory with the
  world-write bit and no sticky bit
  ([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).
- **Private key material.** The same look refuses a file that begins like a
  private key, because a key in the image is the same key on every machine built
  from the configuration. A secret the machine needs belongs in the vault.

## Tests

For a single file:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `files:present<to>` | L1 | Is `<to>` there? — asked of the filesystem | The file is there |
| `files:content<to>` | L1 | The file matches its source | `from` reached the image: without it, a copy that took the wrong source would leave no trace |
| `files:mode<to>` | L1 | The declared bits — or, with no `mode`, the source's | The filesystem holds the permissions asked for |
| `files:owner<to>` | L2 | The owner's name, looked up in the image's `/etc/passwd` | The copy belongs to who it should, by the image's own numbering |
| `files:group<to>` | L2 | The group's name, in the image's `/etc/group` | The same, for the group |

For a recursive copy, instead:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `files:present<to>` | L1 | As above | As above |
| `files:directory<to>` | L1 | Is `<to>` a directory? — asked of the filesystem | The destination is a directory, because `recursive` says so |
| `files:tree<to>` | L1 | The tree matches its source, with the `dot_files` answer that was given | Which files arrived. One claim for the tree rather than one per file: naming the files would mean reading the tree while deriving, and the expectation set would then depend on the machine that derived it ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)) |

A tree's mode, owner and group are not claimed. The destination is part of
each claim's name: a copy to `/etc/motd` brings `files:present/etc/motd`,
`files:content/etc/motd` and so on.

Two limits are worth knowing. The comparisons with the source need the build
tree, which a running machine does not have, so the daemon in the image reports
them as answered **elsewhere** — never as passed
([what it can answer](../boot/testd.md#what-it-can-answer-and-what-it-cannot)).
`files:present` and `files:directory` are asked of the filesystem itself rather
than through `test`, whose silence would have read the same either way.

The module's own tests (`crates/atomos-modules/tests/files.rs`) are L1: the
bytes are the bytes, a file that is not text survives, the source's mode is kept
and a declared one wins, a copy belongs to `root` unless given to somebody, an
owner is resolved in the image rather than on the build machine, a numeric id
is taken as it is, a tree arrives with its shape and only the dot files it was
told to bring, and an owner the image does not have is refused rather than
guessed at.

## Pitfalls

Most of these succeed at build time and then do nothing, which is why the check
step refuses them, naming every line involved:

| Written | Why it is refused |
| --- | --- |
| Two copies to one `to` | The second wins, and the file does not say which is second |
| A `to` at or under a subvolume's mount point | The copy succeeds and the mount covers it |
| `/etc/hostname`, `/etc/localtime`, `/etc/default/keyboard`, `/etc/locale.conf` | A module writes it from the `system` block, and which one survives would depend on the order of the steps |
| `/etc/hosts`, `/etc/vconsole.conf`, `/usr/lib/os-release` and its link `/etc/os-release`, `/etc/machine-id`, `/etc/nftables.conf` | Every image has them, written by a module |
| Anything in `/etc/ssh/sshd_config.d/`, `sysctl.d/`, `modprobe.d/` (`/usr/local/lib`'s included), systemd's unit directories — `system.control` and `system.attached`, which outrank `/etc/systemd/system`, and `/usr/local/lib/systemd` among them — its generator directories or its `*.conf.d` directories, and `/etc/ssh/sshd_config` or `/etc/sysctl.conf` themselves, and the account database — `/etc/passwd`, `group`, `shadow`, `gshadow`, which `users` puts together with root locked and no password anywhere — in a tree as well | Where the hardening lives: these are read in name order, so a file there undoes the baseline, and the hardening has no switch (§12, Q-099). The refusal names the field that says what is wanted there instead — `ssh`, `drivers`, `apps`, `users` — and there is no exception for these |
| Anything under `/proc`, `/sys`, `/dev`, `/run`, `/tmp` | The kernel mounts those fresh on every boot |
| An owner or group name the configuration does not create | The file would belong to whatever the name resolved to, which is nobody |

A copy onto any other file a module writes is stopped by the build: one file has
one writer (§11c), and the build names both. **Unless the copy says so**, where
it names the file: `replaces_atomos: true` lets one copy replace one file atomos
writes of its own accord — `/etc/apt/sources.list`, say — and the build prints
it with its decisions, every time. It is the configuration's to say and never a
command line's; it is refused for a file another block of the configuration
describes (two answers in one file), for a tree, where the hardening lives, and
where atomos writes nothing (a field claiming what is not so).

```yaml
# gw01.atomos.yaml
files:
  - from: ./sources.list
    to: /etc/apt/sources.list
    replaces_atomos: true
```

**An owner is an account the image will have.** One the configuration declares
under `users`; one every Debian image has — `www-data`, `backup`, base-passwd's
whole list, with the ids it always has; or one a package creates when it is
installed — `postgres`, `redis`, `_chrony` (Q-090). The check step knows both of
Debian's lists, copied into atomos rather than read off the build machine
([accounts](../build/accounts.md)), and refuses any other name with the ones it
was probably meant to be. Whether the package that creates an account is
installed is the build's to find out, in the image: it resolves the name there,
and refuses with the package that would have created it.

```yaml refused files.owner
# web.atomos.yaml
files:
  - from: ./site/index.html
    to: /srv/site/index.html
    owner: www-dat
```

**An account is named, never numbered** (C-4, Q-337). A name is checked
against the accounts the image has; an id is nothing to check, so `owner:
"33"` is refused. `0`, the one id every system names alike, is the former
spelling of `root` and read as it.

**A tree is asked for, and so is the answer about dot files.** `recursive` is
never inferred from the source being a directory — a `from` that has quietly
become one would turn one file into a thousand. And `dot_files` has no default,
because both answers are wrong often enough: leaving them out drops an
`.htaccess`, taking them along ships a `.git`. One without the other is refused:

```yaml refused files.dot_files
# web.atomos.yaml
files:
  - from: ./site
    to: /srv/site
    recursive: true
```

**A relative mode needs a starting value**, and here that would be whatever the
source file happens to have:

```yaml refused files.mode
# gw01.atomos.yaml
files:
  - from: ./bin/report
    to: /usr/local/bin/report
    mode: u+x
```

**World-writable passes the check and fails the build.** `mode: "0666"` has the
right shape; the look through the finished tree is what refuses it.

**An absolute `from` is accepted**, and makes the build depend on that path
existing on whichever machine builds it.

## Example

The minimum: one file, root's, with the mode its source has.

```yaml
# gw01.atomos.yaml
files:
  - from: ./motd
    to: /etc/motd
```

A small web host: a banner, a configuration file the web server's group may
read and nobody else, and a site copied whole, without its dot files, owned by
the account that deploys it:

```yaml
# web.atomos.yaml
users:
  - name: deploy
    groups: [www-data]
files:
  - from: ./motd
    to: /etc/motd
    mode: "0644"
  - from: ./site.conf
    to: /etc/site/site.conf
    mode: "0640"
    owner: root
    group: www-data
  - from: ./site
    to: /srv/site
    recursive: true
    dot_files: false
    owner: deploy
    group: www-data
```

`group: www-data` is accepted because a declared account joins that group. The
directory `/etc/site` is not in the image, so it is made on the way, owned by
`root` at `0755` — as is any directory above a `to` that is not there yet.

## See also

- [system-file](system-file.md) — the other way a file reaches the image, for files atomos decides
- [users](users.md) — the accounts a copy may belong to
- [packages](packages.md) — what runs before, and why
- [The schema on copied files](../schema/README.md#copied-files-are-the-narrow-escape-hatch)
