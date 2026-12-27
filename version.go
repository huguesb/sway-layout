// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"io"
	"runtime/debug"
)

// printVersion reports what the go command recorded at build time: the version
// comes from the git tag, so nothing has to be injected through ldflags.
func printVersion(w io.Writer) {
	version, commit, date, dirty, goVersion := "unknown", "unknown", "unknown", "", "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		goVersion = info.GoVersion
		if info.Main.Version != "" {
			version = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				commit = s.Value
			case "vcs.time":
				date = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					dirty = " (with uncommitted changes)"
				}
			}
		}
	}
	fmt.Fprintf(w, "sway-layout %s\ncommit %s%s\ndate %s\nbuilt with %s\n", version, commit, dirty, date, goVersion)
}
