.. Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the Shell's
   own handler answers from the familiar file; no handlers of other systems
   (GPLv2 2(a) notice).

fish_command_not_found - what to do when a command wasn't found
===============================================================

Synopsis
--------

.. synopsis::

    function fish_command_not_found
       ...
    end


Description
-----------

When fish tries to execute a command and can't find it, it invokes this function.

The Shell's own handler answers a command it cannot find from the familiar file, ``/usr/share/aosh/familiar``, which the table of familiar commands writes: where you type the name of a command another system has, it names the atomos command that does that work.
Where that file has no answer, it calls ``__fish_default_command_not_found_handler``, which prints a simple error.

Your own ``fish_command_not_found`` still takes the place of the Shell's.

It receives the full commandline as one argument per token, so $argv[1] contains the missing command.

When you leave ``fish_command_not_found`` undefined (e.g. by adding an empty function file) or explicitly call ``__fish_default_command_not_found_handler``, fish will just print a simple error.

Example
-------

A simple handler:

::

    function fish_command_not_found
        echo Did not find command $argv[1]
    end

    > flounder
    Did not find command flounder

Or the simple default handler::

    function fish_command_not_found
        __fish_default_command_not_found_handler $argv
    end
