package main

import (
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/commands"
)

// cmdTimeline is `python -m byakugan.timeline`: commands.Timeline, which the
// container command runs too.
func cmdTimeline(args []string) int {
	return commands.Timeline(args, os.Stdout, os.Stderr).Exit(os.Stderr)
}
