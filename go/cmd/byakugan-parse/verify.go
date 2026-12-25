package main

import (
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/commands"
)

// cmdVerify is `python -m byakugan.verify`: commands.Verify, which the
// container command runs too.
func cmdVerify(args []string) int {
	return commands.Verify(args, os.Stdout, os.Stderr).Exit(os.Stderr)
}
