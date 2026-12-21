# write-foreign

**A file under a name atomos writes was not written by atomos for this
user.** · Category: security · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged: it is about a file beside the
configuration, which no configuration decides.

## What it says

Beside a file it read -- the project's file, a machine's, an
administrator's key -- the command found a file under a name only atomos's
writer gives, `.atomos-edit.<id>.journal`, `.atomos-edit.<id>.staged.<name>`
and the like, that atomos did not write there for the user who runs it. It
left the file as it was, read nothing of it, and went on reading:

```text
warning[write-foreign]: /srv/office/.atomos-edit.1-1-9f2c...journal: not written by atomos for this user; ignored, remove it if it is not yours
```

## Why it warns

A write of several files leaves a journal beside its first file, so that the
next command can finish it after a crash ([decision
0101](../decisions/0101-the-configuration-editor.md), "Written whole"). A
project's directory comes from a repository, so a journal there could be
anyone's: one committed with digests that fit the files would rewrite the
vault or the project's file on the next read, past every review of the
commit. So everything atomos's writer puts beside a file is sealed under a
key of the user's own, `$XDG_STATE_HOME/atomos/journal.key` (or
`~/.local/state/atomos/journal.key`): every name it writes carries a seal of
its write, and every journal ends with a seal of its directory, its write
and its text. What does not open under the user's key -- or is another
user's file, a link, a directory -- is never honoured, never taken away and
never in the way of a write.

It is a security finding because a file under such a name that nobody wrote
on this machine is either left over from another user or another machine,
or put there on purpose. Either way it changes nothing; it is said so that a
person looks at it.

## What to do

Look at the file. Where it is yours -- left by a command run as another user
(`sudo` with another home), on another machine, or by an atomos whose key was
removed since -- and you know the write it records finished or is not
wanted, remove it. Where it is not yours, remove it, and find out how it came
into the directory: a commit that adds such a file is not one atomos made,
since atomos's writer never leaves one behind but after a crash. Where it is
a journal of yours from before the key changed and its write was cut short,
put every file it names back as the repository has it, then remove it.
