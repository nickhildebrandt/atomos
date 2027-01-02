.. Modified for atomos (the atomos Shell, aosh) on 2026-12-31: another
   program's documentation is its ``--help``, as there are no manual pages
   (GPLv2 2(a) notice).

pwd - output the current working directory
==========================================

Synopsis
--------

.. synopsis::

    pwd [-P | --physical]
    pwd [-L | --logical]


Description
-----------

.. only:: builder_man

          NOTE: This page documents the fish builtin ``pwd``.
          To see the documentation of a program of the same name, run ``command pwd --help``.

``pwd`` outputs (prints) the current working directory.

The following options are available:

**-L** or **--logical**
    Output the logical working directory, without resolving symlinks (default behavior).

**-P** or **--physical**
    Output the physical working directory, with symlinks resolved.

**-h** or **--help**
    Displays help about using this command.

See Also
--------

Navigate directories using the :ref:`directory history <directory-history>` or the :ref:`directory stack <directory-stack>`
