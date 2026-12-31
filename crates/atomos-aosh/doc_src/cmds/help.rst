.. atomos's own: the page of the Shell's builtin that prints a command's
   page in the terminal, written for the atomos Shell, whose help is
   compiled in.

help - print the page of a command
==================================

Synopsis
--------

.. synopsis::

    help [COMMAND]

Description
-----------

``help`` prints the page of *COMMAND* in the terminal: the Shell's help, compiled into the program, the same text ``COMMAND --help`` prints.
Given no *COMMAND*, it prints the page of the Shell itself, ``aosh``.

It is the way to the page of a builtin that takes ``--help`` as data, as POSIX has it: ``echo``, ``printf``, ``test`` and ``[``, ``true``, ``false``, ``:``, ``count`` and ``eval`` treat ``--help`` as one of their arguments, so ``help echo`` prints the page of ``echo``.
A builtin's other name prints the page of the command it is: ``help !`` prints the page of ``not``.

The following option is available:

**-h** or **--help**
    Displays help about using this command.

The exit status is 0 where *COMMAND* has a page, and 2 where it has none or more than one *COMMAND* is given.

Example
-------

::

    > help count
    count - count the number of elements of a list
    ...
