package main

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// version is set at build time, e.g.
//
//	go build -ldflags "-X main.version=v1.2.3"
//
// and stays "dev" for plain go build / go run.
var version = "dev"

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version and build information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "thalesSimulator %s\n", version)
			fmt.Fprintf(out, "go:       %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
			// The Go toolchain stamps VCS details into binaries built inside a
			// git checkout, so the commit is known without any ldflags.
			if info, ok := debug.ReadBuildInfo(); ok {
				for _, s := range info.Settings {
					switch s.Key {
					case "vcs.revision", "vcs.modified":
						fmt.Fprintf(out, "%-9s %s\n", s.Key+":", s.Value)
					}
				}
			}
			return nil
		},
	}
}
