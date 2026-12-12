// SPDX-License-Identifier: GPL-3.0-only

// Package routecatalog is a path allowlist derived from the API documentation.
// Groups are routing conveniences; they do not imply original physical hosts.
package routecatalog

import (
	_ "embed"
	"encoding/json"
	"sort"
)

//go:embed catalog.json
var encoded []byte

var catalog = func() map[string][]string {
	var data struct {
		Groups map[string][]string `json:"groups"`
	}
	if err := json.Unmarshal(encoded, &data); err != nil {
		panic("invalid embedded route catalog")
	}
	return data.Groups
}()

func Groups() []string {
	var result []string
	for name := range catalog {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func Paths(group string) ([]string, bool) {
	paths, ok := catalog[group]
	return append([]string{}, paths...), ok
}
