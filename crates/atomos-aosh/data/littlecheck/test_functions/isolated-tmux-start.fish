function isolated-tmux-start --wraps fish
    set -l tmpdir (mktemp -d)
    cd $tmpdir

    echo 'set -g mode-keys emacs' >.tmux.conf

    function isolated-tmux --inherit-variable tmpdir --wraps tmux
        # tmux can't handle session sockets in paths that are too long, and macOS has a very long
        # $TMPDIR, so use a relative path - except macOS doesn't have `realpath --relative-to`...
        # Luckily, we don't need to call tmux from other directories, so just make sure no one
        # does by accident.
        if test $PWD != $tmpdir
            echo "error: isolated-tmux must always be run from the same directory." >&2
            return 1
        end
        tmux -S .tmux-socket -f .tmux.conf $argv
    end

    function isolated-tmux-cleanup --on-event fish_exit --inherit-variable tmpdir
        isolated-tmux kill-server
        rm -r $tmpdir
    end

    function tmux-sleep
        sleep 1
    end

    function tmux-wait-for
        # Wait until the screen's lines, its blank ones left out and each
        # trimmed, are the lines given: what the check reads of it next.
        set -l wanted (string trim -- $argv)
        for i in (seq 150)
            set -l shown (isolated-tmux capture-pane -p | string trim | string match -v '')
            if test "$(string join \n -- $shown)" = "$(string join \n -- $wanted)"
                return 0
            end
            sleep 0.2
        end
        printf '%s\n' "timeout waiting for the screen to show: $argv" >&2
        return 1
    end

    function sleep-until
        set -l cmd $argv[1]
        set -l i 0
        while [ $i -lt 100 ] && not eval "$cmd" >/dev/null
            tmux-sleep
            set i (math $i + 1)
        end
        if [ $i -eq 100 ]
            printf '%s\n' "timeout waiting for $cmd" >&2
            exit 1
        end
    end

    set -l fish (status fish-path)
    set -l size -x 80 -y 10
    set -l greeting_file
    if not test -f $greeting_file
        printf >$__fish_config_dir/functions/fish_greeting.fish %s \
            'function fish_greeting; end' 2>/dev/null
    end
    isolated-tmux new-session $size -d $fish -C '
        # This is similar to "tests/interactive.config".
        function fish_prompt; printf "prompt $status_generation> "; end
        # No autosuggestion from older history.
        set fish_history ""
        # No transient prompt.
        set fish_transient_prompt 0
        set -g CDPATH
    ' $argv
    # Set the correct permissions for the newly created socket to allow future connections.
    # This is required at least under WSL or else each invocation will return a permissions error.
    chmod 777 .tmux-socket

    # Resize window so we can attach to tmux session without changing panel size.
    isolated-tmux resize-window $size

    if test "$tmux_wait" = false
        return
    end

    # Loop a bit, until we get an initial prompt.
    for i in (seq 50)
        if test -n "$(isolated-tmux capture-pane -p)"
            return
        end
        sleep .2
    end
    echo "error: isolated-tmux-start timed out waiting for non-empty first prompt" >&2
end

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: tmux-wait-for
# is added, which waits until the screen shows the lines a check reads next
# and no others, so that a check reads the screen once the Shell has drawn
# it rather than after a time. And a wait is the second fish's own CI
# waits, always: the Shell's checks run under a gate's load, where its
# prompt took longer than fish's 0.3 s outside a CI (three checks failed
# so, measured on a build VM), and they run without `CI`, so that those
# fish's CI passes over run too (GPLv2 2(a) notice).
