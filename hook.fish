# sway-layout: records what each interactive shell is doing, for `sway-layout dump`,
# and restores it. To enable, in ~/.config/fish/conf.d/:
#
#   set -g sway_layout_commands my-ssh-wrapper    # optional, see below
#   sway-layout hook fish | source
#
# State: $XDG_RUNTIME_DIR/sway-layout/shells/<pid>, NUL-terminated fields:
# directory, $VIRTUAL_ENV, running command, "end".

# Put a shell back in a directory and venv, and run a command. Startup commands
# (fish -C) do not trigger fish_preexec, so it has to record the state itself.
function session-restore --argument-names dir venv cmd
    test -n "$dir"; and cd $dir
    test -f "$venv/bin/activate.fish"; and source $venv/bin/activate.fish
    if test -n "$cmd"
        functions -q __sway_layout_save; and __sway_layout_save $cmd
        eval $cmd
    end
end

status is-interactive; and set -q SWAYSOCK XDG_RUNTIME_DIR; and test -z "$fish_private_mode"
or return 0

set -g __sway_layout_state $XDG_RUNTIME_DIR/sway-layout/shells
test -d $__sway_layout_state; or mkdir -p -m 700 $__sway_layout_state

# Only commands that are safe to run again are recorded, by name: these, and
# those in $sway_layout_commands. Nothing else typed in a shell gets on disk.
function __sway_layout_save --argument-names cmd
    set -l name (string match -r '^\S+' -- "$cmd")
    if not contains -- "$name" btop htop ssh mosh $sway_layout_commands
        or string match -qr '[;|&<>()$\n]' -- "$cmd"
        set cmd ''
    end
    printf '%s\0' "$PWD" "$VIRTUAL_ENV" "$cmd" end 2>/dev/null >$__sway_layout_state/$fish_pid
end

function __sway_layout_preexec --on-event fish_preexec
    __sway_layout_save $argv[1]
end

function __sway_layout_prompt --on-event fish_prompt
    __sway_layout_save ''
end

function __sway_layout_exit --on-event fish_exit
    rm -f $__sway_layout_state/$fish_pid
end

# Replaces what a former process with the same pid may have left
__sway_layout_save ''
