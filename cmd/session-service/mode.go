// SPDX-License-Identifier: GPL-3.0-only
package main

// An empty command preserves existing Docker entrypoints. Explicit serve
// intentionally leaves scheduled work to another invocation of this image.
type executionMode struct{ api, workers bool }

func parseMode(args []string) (executionMode, bool) {
	switch {
	case len(args) == 0 || len(args) == 2 && args[0] == "serve" && args[1] == "--with-workers":
		return executionMode{true, true}, true
	case len(args) == 1 && args[0] == "serve":
		return executionMode{api: true}, true
	case len(args) == 1 && args[0] == "worker":
		return executionMode{workers: true}, true
	}
	return executionMode{}, false
}
