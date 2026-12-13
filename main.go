// Command thalesSimulator simulates a payment hardware security module (HSM)
// on the host command TCP port.
//
// The binary is a cobra CLI with these tasks:
//
//	serve            run the simulator (the main task)
//	send             send one host command to a running HSM and print the reply
//	commands         list the host commands the simulator implements
//	config show      print the effective configuration (LMK values redacted)
//	config validate  load the configuration and LMK, report the check value
//	version          print build information
//
// The CLI lives in package main, next to main.go, rather than in api/. AGENT.md
// requires the entry point at the root and lets api/ call only service/, while
// these commands are the composition root: they wire config, telemetry, the
// service layer and the TCP adapter together.
package main

import (
	"io"
	"os"

	"github.com/spf13/cobra"
)

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

// execute runs the CLI with explicit arguments and output streams and returns
// the process exit code. main stays a one-liner so everything is testable.
func execute(args []string, stdout, stderr io.Writer) int {
	root := newRootCmd()
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.Execute(); err != nil {
		// cobra already printed "Error: ..." (and usage for flag errors).
		return 1
	}
	return 0
}

// rootOptions holds flags shared by every subcommand.
type rootOptions struct {
	configPath string
}

// newRootCmd builds the command tree. A fresh tree per call keeps flag state
// from leaking between tests.
func newRootCmd() *cobra.Command {
	opts := &rootOptions{}
	root := &cobra.Command{
		Use:   "thalesSimulator",
		Short: "HSM host command simulator over TCP",
		Long: `thalesSimulator answers HSM host commands (key management, PIN, MAC,
CVV, DUKPT and EMV) over the host command TCP protocol:
each frame is a 2-byte big-endian length followed by
header + command code + fields.

For development and testing only: keys exist in clear in process memory and
the default LMK is the published test LMK.`,
		// Errors from RunE are user facing (bad config, port in use); printing
		// the full usage text after them would only bury the message.
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVarP(&opts.configPath, "config", "c", "",
		"path to config.yaml (default: ./config/config.yaml if present)")

	root.AddCommand(
		newServeCmd(opts),
		newSendCmd(),
		newCommandsCmd(),
		newConfigCmd(opts),
		newVersionCmd(),
	)
	return root
}
