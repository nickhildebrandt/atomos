.. Modified for atomos (the atomos Shell, aosh) on 2026-12-31: another
   program's documentation is its ``--help``, as there are no manual pages
   (GPLv2 2(a) notice).

exec - execute command in current process
=========================================

Synopsis
--------

.. synopsis::

    exec COMMAND

Description
-----------

.. only:: builder_man

          NOTE: This page documents the fish builtin ``exec``.
          To see the documentation of a program of the same name, run ``command exec --help``.

``exec`` replaces the currently running shell with a new command. On successful completion, ``exec`` never returns. ``exec`` cannot be used inside a pipeline.

The **--help** or **-h** option displays help about using this command.

Example
-------

``exec emacs`` starts up the emacs text editor, and exits ``fish``. When emacs exits, the session will terminate.
