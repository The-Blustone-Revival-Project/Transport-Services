// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"strings"
	"testing"
)

func TestExecutionMode(t *testing.T) {
	for cmd, want := range map[string]executionMode{"": {true, true}, "serve --with-workers": {true, true}, "serve": {true, false}, "worker": {false, true}, "worker --with-workers": {}, "serve garbage": {}, "other": {}} {
		got, ok := parseMode(strings.Fields(cmd))
		if got != want || ok != (want.api || want.workers) {
			t.Errorf("%q got %+v valid=%v", cmd, got, ok)
		}
	}
}
