package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/3dev/thalesSimulator/api/tcp"
	"github.com/3dev/thalesSimulator/model"
)

// sendOptions configure the one-shot host client.
type sendOptions struct {
	addr    string
	header  string
	trailer string
	hex     bool
	timeout time.Duration
}

func newSendCmd() *cobra.Command {
	opts := &sendOptions{}
	cmd := &cobra.Command{
		Use:   "send COMMAND",
		Short: "Send one host command to an HSM and print the response",
		Long: `Send one host command to a running simulator (or a real HSM) and
print the response split into its fields.

COMMAND is the command code followed by its fields, without the header and
without the 2-byte length prefix; both are added here. Use --hex for commands
that carry binary fields (MK, MU, KQ): COMMAND is then the hex encoding of the
code and fields.

The exit code is 0 whenever a response was received, whatever its error code,
so scripts should check the printed error field.`,
		Example: `  thalesSimulator send NC
  thalesSimulator send --header 1234 A00000U
  thalesSimulator send --hex 4e43        # "NC" given as hex`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return sendCommand(cmd.OutOrStdout(), opts, args[0])
		},
	}
	f := cmd.Flags()
	f.StringVarP(&opts.addr, "addr", "a", "localhost:1500", "HSM host:port")
	f.StringVar(&opts.header, "header", "0000", "message header; its length must match the HSM's server.header_length")
	f.StringVar(&opts.trailer, "trailer", "", "optional message trailer (appended after X'19)")
	f.BoolVar(&opts.hex, "hex", false, "COMMAND is hex encoded (for binary fields)")
	f.DurationVar(&opts.timeout, "timeout", 5*time.Second, "connect and response timeout")
	return cmd
}

// sendCommand performs one request/response exchange and prints it.
func sendCommand(out io.Writer, opts *sendOptions, command string) error {
	body := []byte(command)
	if opts.hex {
		b, err := hex.DecodeString(command)
		if err != nil {
			return fmt.Errorf("decode hex command: %w", err)
		}
		body = b
	}
	if len(body) < 2 {
		return fmt.Errorf("command must start with a 2-character command code")
	}
	payload := append([]byte(opts.header), body...)
	if opts.trailer != "" {
		payload = append(append(payload, model.TrailerDelimiter), opts.trailer...)
	}

	conn, err := net.DialTimeout("tcp", opts.addr, opts.timeout)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", opts.addr, err)
	}
	defer conn.Close()
	// One deadline covers both the write and the read, so a silent HSM (for
	// example one that drops a malformed frame without replying) cannot hang
	// the command.
	if err := conn.SetDeadline(time.Now().Add(opts.timeout)); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	if err := tcp.WriteFrame(conn, payload); err != nil {
		return fmt.Errorf("send command: %w", err)
	}
	resp, err := tcp.ReadFrame(conn)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if err := printResponse(out, payload, resp, len(opts.header)); err != nil {
		return err
	}
	// The print commands answer once before printing and, if that succeeded,
	// once after.
	hl := len(opts.header)
	if !twoResponses[string(body[:2])] || len(resp) < hl+4 || string(resp[hl+2:hl+4]) != model.ErrNone {
		return nil
	}
	after, err := tcp.ReadFrame(conn)
	if err != nil {
		return fmt.Errorf("read response after printing: %w", err)
	}
	return printResponse(out, nil, after, len(opts.header))
}

// twoResponses lists the commands that send a second response after printing.
var twoResponses = map[string]bool{"PE": true, "OA": true}

// printResponse splits a response into header, response code, error code,
// data and trailer. A response has the same shape as a request
// (header + 2-char code + rest [+ X'19 + trailer]), so the TCP adapter's
// request parser is reused rather than duplicating the trailer rules.
func printResponse(out io.Writer, request, resp []byte, headerLen int) error {
	if request != nil {
		fmt.Fprintf(out, "request:  %s\n", printable(request))
	}
	fmt.Fprintf(out, "response: %s\n", printable(resp))
	parsed, err := tcp.ParseRequest(resp, headerLen)
	if err != nil || len(parsed.Body) < 2 {
		return fmt.Errorf("response too short to contain a response and error code")
	}
	ec := string(parsed.Body[:2])
	fmt.Fprintf(out, "code:     %s\n", parsed.Code)
	fmt.Fprintf(out, "error:    %s (%s)\n", ec, describeError(ec))
	if data := parsed.Body[2:]; len(data) > 0 {
		fmt.Fprintf(out, "data:     %s\n", printable(data))
	}
	if parsed.HasTrailer {
		fmt.Fprintf(out, "trailer:  %s\n", printable(parsed.Trailer))
	}
	return nil
}

// printable shows text as is, but switches to hex when any byte is outside
// printable ASCII (binary MACs, ARPCs, the trailer delimiter), so the terminal
// never receives control characters.
func printable(b []byte) string {
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return "hex " + strings.ToUpper(hex.EncodeToString(b))
		}
	}
	return string(b)
}

// errorDescriptions gives short meanings for the error codes the simulator
// returns (see model/errors.go). Codes 01-09 are reused by some commands
// (M6/M8, KQ, MS) for their own field errors, so describeError marks those as
// command dependent. Command-specific codes not listed here are shown as
// "see the command's documentation".
var errorDescriptions = map[string]string{
	model.ErrNone:               "no error",
	model.ErrVerification:       "verification failure or warning",
	model.ErrKeyLength:          "key length / double-length key advisory",
	model.ErrKeyTypeCode:        "invalid key type code",
	model.ErrKeyLengthFlag:      "invalid key length flag",
	model.ErrOffsetLength:       "invalid PIN offset",
	model.ErrSourceParity:       "source key parity error",
	model.ErrDestParity:         "destination key parity error",
	model.ErrUserStorage:        "no keys in user storage",
	model.ErrLMKIdentifier:      "invalid LMK identifier",
	model.ErrInvalidInput:       "invalid input data",
	model.ErrPrinterNotReady:    "printer not ready",
	model.ErrNotAuthorized:      "HSM not authorized",
	model.ErrPinBlock:           "PIN block does not contain valid values",
	model.ErrInvalidIndex:       "invalid index value",
	model.ErrAccount:            "invalid account number",
	model.ErrPinBlockFormat:     "invalid PIN block format code",
	model.ErrPinLength:          "PIN is fewer than 4 or more than 12 digits",
	model.ErrDecTable:           "decimalisation table error",
	model.ErrKeyScheme:          "invalid key scheme",
	model.ErrIncompatibleLength: "incompatible key length",
	model.ErrKeyType:            "invalid key type",
	model.ErrKeyFunction:        "key function not permitted",
	model.ErrKeyChangeStorage:   "no LMK in key change storage",
	model.ErrInternal:           "internal hardware/software error",
	model.ErrCommandDisabled:    "command disabled or not supported",
	model.ErrPinFormatDisabled:  "PIN block format disabled",
	model.ErrDataLength:         "data length error",
	model.ErrZeroLengthData:     "zero-length data",
	model.ErrAESUnderDESLMK:     "key cannot be encrypted by a 3DES LMK",
	model.ErrKeyBlockFormat:     "key block format error",
	model.ErrLMKScheme:          "incompatible LMK schemes",
	model.ErrKeyBlockAuth:       "key block authentication failure",
	model.ErrKeyUsage:           "invalid key usage",
	model.ErrAlgorithm:          "invalid algorithm",
	model.ErrModeOfUse:          "invalid mode of use",
	model.ErrKeyVersionNumber:   "invalid key version number",
	model.ErrExportability:      "invalid export field",
	model.ErrOptionalBlockCount: "invalid number of optional blocks",
	model.ErrOptionalBlock:      "optional header block error",
	model.ErrKeyStatus:          "key status optional block error",
	model.ErrChangeField:        "invalid change field",
	model.ErrOldValue:           "invalid old value",
	model.ErrNewValue:           "invalid new value",
	model.ErrNoKeyStatusBlock:   "no key status block in the key block",
	model.ErrWrappingKey:        "invalid wrapping key",
	model.ErrRepeatedOptional:   "repeated optional block",
	model.ErrKeyBlockHeaderID:   "invalid key block header ID",
	model.ErrMasqueradedKey:     "single-length key masquerading as a longer key",
	model.ErrModeNeedsAES:       "cipher mode requires an AES key, or unsupported curve",
}

func describeError(code string) string {
	d, ok := errorDescriptions[code]
	if !ok {
		return "see the command's documentation"
	}
	if code >= "02" && code <= "09" {
		return d + ", or a command-specific error"
	}
	return d
}
