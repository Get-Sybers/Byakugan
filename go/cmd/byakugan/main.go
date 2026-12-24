// byakugan is the engine's command in its container: the first argument
// names a sub-tool, and its variables (BYAKUGAN_<SUBTOOL>_*) say the rest.
// See internal/contract.
package main

import (
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/contract"
)

func main() {
	os.Exit(contract.Main(os.Args[1:], contract.IO{Env: os.Getenv, Stdout: os.Stdout, Stderr: os.Stderr}))
}
