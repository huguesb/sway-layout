sway-layout
===========

Reliably arrange auto-started applications in complex layouts, via sway IPC


What
----

`sway-layout` consumes a json config file that specifies the layout of each
workspace, with possibly nested containers, and the applications to be be
spawned, and whose windows should be positioned in the target containers.


For instance, the following `~/.config/sway/layouts/startup.json`

```json
{
  "workspaces": {
    "1": {"tabbed": ["alacritty -e btop", "alacritty"]},
    "2": {"tabbed": ["firefox"]},
    "3": {"splitv": ["alacritty", "alacritty"]}
  }
}
```

with:

```
exec sway-layout
```
somewhere in your sway config (provided `sway-layout` is in your `PATH`),

would result in workspace 1 having a tabbed layout, with two `alacritty` terminal
instances, the first of which will be running `btop`, while workspace 2 would have
`firefox` windows, in a tabbed layout (if firefox autostarts a previous session
with more than one window), and workspace 3 would have two alacritty windows in a
vertical split.


How
---

This is a pure-Go binary, with no dependencies out of the stdlib. It communicates
with sway via IPC, directly through the Unix Domain Socket instead of spawning
`swaymsg`.

To reliavbly track which command spawns which windows, command invocation goes
through a wrapper process (separate invocation mode of the same binary). The
command line of that wrapper process contains the relevant arrangmeent metadata.

The top-level process processes the configuration, spawns all required applications
through the wrapper, and listens to sway window creation events. It then walks the
process tree to find the wrapper invocation, allowing robust mapping of all windows
to the appropriate destination workspace/container, even in the presence of slow
applications, or applications spwaning multiple windows.

After spawning applications, `sway-layout` waits for a quiet period with no new
windows, and at least one window per spawned application, before it starts
actually re-arranging windows. It does not wait for applications that exit, and
gives up after 30 seconds on those that run without opening a window.

For the smoothest UX, new windows are immediately moved to the scratchpad until
all windows are ready to be re-arranged.


Adopting the current layout
---------------------------

`sway-layout dump` prints the layout of the running session as a config:

```
sway-layout dump > ~/.config/sway/layouts/startup.json
```

Windows that `sway-layout` started keep their command from the config. For others it
is the command line of the process that owns the window. What happens in a shell inside
a terminal takes the hook below.

The config has no way to express some things, which are left out: container sizes,
and, with a warning, floating and scratchpad windows. An application with several
windows is listed once, where its first window is.


Restoring shells
----------------

With this in `~/.config/fish/conf.d/`, `dump` also captures the directory, the Python
venv and the running command of each `fish` that runs in `alacritty`:

```
set -g sway_layout_commands my-ssh-wrapper
sway-layout hook fish | source
```

Such a terminal is dumped as `alacritty -e fish -C 'session-restore DIR VENV COMMAND'`,
where `session-restore` is a function of the hook. It ends at a normal prompt once the
command exits. If the command fails, for instance without a network, it is put back on
the command line, ready to run again, and `dump` keeps it, until it succeeds or something else runs.

Only commands that are still running count, and only if safe to run again: `btop`,
`htop`, `ssh`, `mosh`, and those named in `sway_layout_commands`. They are run again
with the same arguments. Any other is not recorded at all, nor is one combined with
others (`;`, `|`, `&`...) or using variables. Only the terminal's own shell is followed,
not shells or multiplexers started from it.


Builds
------

`sway-layout version` prints the version and commit of a build. For builds older than
that command, `go version -m sway-layout` shows the commit as `vcs.revision`.

Releases are built by `./build.sh`, which is reproducible. To check one, in a clone
that has its tag:

```
./build.sh v0.2.0
```

should print the hash in the `SHA256SUMS` of that release. The version comes from git
tags, so a commit that is not tagged can differ between clones with different tags.
Releases up to v0.1.0 predate this and cannot be reproduced that way.
