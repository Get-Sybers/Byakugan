package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/verify"
)

// cmdVerify is `python -m byakugan.verify`: the run-through over a written
// tree. It prints the report and exits 0 when every check passed, 1 when one
// failed, and 2 when the directory holds no tree.
func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	carDir := fs.String("car-dir", ".", "the written CAR tree")
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return 2
	}
	if len(positional) == 1 {
		*carDir = positional[0]
	} else if len(positional) > 1 {
		fmt.Fprintln(os.Stderr, "byakugan-parse verify: one tree at a time")
		return 2
	}
	if !verify.Present(*carDir) {
		fmt.Fprintf(os.Stderr, "no materialised CAR under %s — build the CAR first.\n", *carDir)
		return 2
	}
	c, err := verify.Run(*carDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse verify: %v\n", err)
		return 1
	}
	fmt.Print(verify.Report(c))
	if c.Failed > 0 {
		return 1
	}
	return 0
}
