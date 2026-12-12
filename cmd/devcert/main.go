// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"blustone-transport/internal/devpki"
	"flag"
	"fmt"
	"os"
)

func main() {
	out := flag.String("out", ".secrets", "empty development certificate directory")
	flag.Parse()
	if err := devpki.Generate(*out); err != nil {
		fmt.Fprintln(os.Stderr, "Development certificate generation failed:", err)
		os.Exit(1)
	}
	fmt.Println("Development certificates and storage key generated. Do not use in production.")
}
