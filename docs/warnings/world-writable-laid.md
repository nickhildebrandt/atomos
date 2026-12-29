# world-writable-laid

**A program action laid a path every account may write.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the path as its subject.

## What it says

A program the build ran for an action left a file every account of the
machine may write, or a directory every account may write without the
sticky bit that keeps one account from taking away another's files
(chmod(1), "Restricted deletion flag") -- laid, or made at every boot by
a `d` line of systemd-tmpfiles' it laid, which names the line's path as the
subject. It is kept as laid until acknowledged:

```text
warning[world-writable-laid]: /opt/example/cache is a directory every account may write, without the sticky bit: any account may change or take away what it holds
```

## Why it is held

A path every account may write lets any program running on the machine,
under any account, change what the software reads or runs from it -- an
installer's `chmod 777` or a `umask` left at `000` is enough (decision 0326
point 14, the study `foreignsoftware`'s D-11a: one finding per root
cause). The image's own audit sees the finished tree; this finding names
the action that laid it, when the build ran it.

## What to do

Change the program's switches or the action so that it lays the path with
the mode it needs -- `0755` for a directory only its owner writes, a
directory of the service's own under `/var/lib` declared in its module for
what the service writes at run time -- or, where every account must write
there, give the directory its sticky bit (`1777`, as `/tmp` has) and
acknowledge the path with the reason.
