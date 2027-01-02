# Indexes Git wrote

What `tests/index.rs` reads: checkouts' indexes as Git 2.47.3 wrote them on
a build VM (2027-01-01), each `<name>.index` with `<name>.stage` beside it,
what `git ls-files --stage` printed of it there -- the reader's reference
oracle -- and two `.git` files Git wrote at a checkout's top.

Every checkout was made under `umask 077` in a temporary directory: a file
`motd`, a script `hook` at `0700`, a tree `site` with `site/index.html` and
`site/keys/host`, and a link `greeting` to `motd`; the commits' author and
committer `atomos`, at `2027-01-01T00:00:00Z`.

| File | What Git was asked |
| --- | --- |
| `v2` | `git add -A`, then `git update-index --index-version 2` |
| `tree` | then `git commit`: the extension `TREE` |
| `v3` | then `git add -N planned`: an entry of intent-to-add, version 3 |
| `v4` | `planned` taken out, then `git update-index --index-version 4` |
| `longname`, `longname-v4` | `git update-index --add --cacheinfo` of a path of 4,221 bytes, then version 4 |
| `unmerged` | a branch and `main` each changing `motd`, merged: its three stages |
| `resolved` | `motd` written and added: the extension `REUC` |
| `skiphash` | `git config index.skipHash true`, then `git add`: a trailer of zero bytes |
| `split` | `git update-index --split-index`: the extension `link` |
| `sparse` | a directory `other` beside `site`, `git sparse-checkout init --cone --sparse-index` and `set site`: an entry of a sparse directory and the extension `sdir` (`sparse.stage` is `git ls-files --stage --sparse`) |
| `worktree`, `worktree.gitfile` | `git worktree add`: the worktree's own index and its `.git` file |
| `submodule`, `submodule.gitfile` | `git submodule add` of a checkout of one file: the submodule's index and its `.git` file |
| `with-submodule` | the index of the checkout that holds the submodule |
| `sha256` | `git init --object-format=sha256`, then `git add`: a trailer of SHA-256 |
