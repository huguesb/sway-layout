// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"reflect"
	"testing"
	"time"
)

func TestConfigOrder(t *testing.T) {
	// marshals back to the same thing, order included
	for _, in := range []string{
		`{"workspaces":{"3":{"tabbed":["a && b"]},"10":{},"1":{"splitv":[{"splith":["c"]}]},"2":{}}}`,
		`{"workspaces":{}}`,
	} {
		var c Config
		if err := json.Unmarshal([]byte(in), &c); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		var out bytes.Buffer
		if err := writeConfig(&out, c); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		got := jsontext.Value(out.Bytes())
		if err := got.Compact(); err != nil {
			t.Errorf("%s: %v", in, err)
		} else if string(got) != in {
			t.Errorf("got %s, want %s", got, in)
		}
	}
	for _, in := range []string{`{}`, `{"workspaces":null}`} {
		var c Config
		if err := json.Unmarshal([]byte(in), &c); err != nil || len(c.Workspaces) != 0 {
			t.Errorf("%s: got %v, %v", in, c.Workspaces, err)
		}
	}
	for _, in := range []string{`{"workspaces":["1"]}`, `{"workspaces":"1"}`, `{"workspaces":{"1":{},"1":{}}}`, `{"workspaces":{"1":{}`} {
		if err := json.Unmarshal([]byte(in), &Config{}); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestInvalidTitle(t *testing.T) {
	var node SwayNode
	if err := unmarshalIPC([]byte("{\"id\":7,\"name\":\"caf\xe9\",\"percent\":null,\"nodes\":[]}"), &node); err != nil || node.ID != 7 {
		t.Errorf("got %+v, %v", node, err)
	}
}

func TestWindowTracker(t *testing.T) {
	start := time.Now()
	at := func(s float64) time.Time { return start.Add(time.Duration(s * float64(time.Second))) }
	multi, slow := AppInfo{"firefox", "2", "0"}, AppInfo{"slow", "3", "0"}
	w := newWindowTracker([]AppInfo{multi, slow}, start)

	for id := 1; id <= 3; id++ {
		w.place("2", "0", id)
	}
	w.quietSince = at(1)
	if w.done(at(20)) {
		t.Error("done without a window of the slow app")
	}
	if !w.done(at(30)) {
		t.Error("still waiting for the slow app after 30s")
	}

	w.place("3", "0", 4)
	w.quietSince = at(20)
	if w.done(at(22)) {
		t.Error("done without a quiet period")
	}
	if !w.done(at(23)) {
		t.Error("not done with all windows there, after a quiet period")
	}
	if want := map[string]map[string][]int{"2": {"0": {1, 2, 3}}, "3": {"0": {4}}}; !reflect.DeepEqual(w.placed, want) {
		t.Errorf("placed %v, want %v", w.placed, want)
	}
}
