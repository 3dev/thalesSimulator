package main

import (
	"fmt"
	"sort"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/3dev/thalesSimulator/config"
	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service"
)

// commandDescriptions documents every host command the simulator implements.
// TestCommandDescriptionsMatchService fails if this list and the service's
// handler table drift apart, so adding a handler forces a description here.
var commandDescriptions = map[string]string{
	"NC": "diagnostics: LMK check value and firmware",
	// Key generation.
	"A0": "generate a key, variant or key block (optionally also under ZMK/TMK)",
	"HC": "generate a TMK/TPK/PVK under TMK and LMK",
	"HA": "generate a TAK under TMK and LMK",
	"IA": "generate a ZPK under ZMK and LMK",
	"FI": "generate a ZEK/ZAK under ZMK and LMK",
	"FO": "generate a watchword key (WWK)",
	"AS": "generate a CVK pair",
	"FG": "generate a PVK pair",
	"BI": "generate a DUKPT BDK",
	"GG": "form a ZMK from three components",
	"GY": "form a ZMK from 2-9 components",
	"KA": "generate a key check value",
	"BU": "generate a key check value (any key type or key block)",
	// Import / export / translation.
	"A6": "import a key from ZMK to LMK (variant, TR-31 or key block)",
	"A8": "export a key from LMK to ZMK/TMK (variant, TR-31 or key block)",
	"CS": "modify a key block header",
	"BW": "translate a key from old LMK to new LMK (or into a key block)",
	"AE": "translate TMK/TPK/PVK from LMK to TMK",
	"AG": "translate TAK from LMK to TMK",
	"FE": "export TMK/TPK/PVK from LMK to ZMK",
	"GC": "export ZPK from LMK to ZMK",
	"MG": "export TAK from LMK to ZMK",
	"FQ": "export WWK from LMK to ZMK",
	"FM": "export ZEK/ZAK from LMK to ZMK",
	"AU": "export CVK pair from LMK to ZMK",
	"DY": "export BDK from LMK to ZMK",
	"FC": "import TMK/TPK/PVK from ZMK to LMK",
	"FA": "import ZPK from ZMK to LMK",
	"MI": "import TAK from ZMK to LMK",
	"FS": "import WWK from ZMK to LMK",
	"FK": "import ZEK/ZAK from ZMK to LMK",
	"AW": "import CVK pair from ZMK to LMK",
	"DW": "import BDK from ZMK to LMK",
	"AA": "translate TMK/TPK/PVK from old LMK to new LMK",
	"AC": "translate TAK from old LMK to new LMK",
	"KC": "translate ZPK from old LMK to new LMK",
	"GE": "translate ZMK from old LMK to new LMK",
	"AY": "translate CVK pair from old LMK to new LMK",
	// PIN.
	"CA": "translate PIN block from TPK to ZPK (DES or AES, incl. format 48)",
	"CC": "translate PIN block from ZPK to ZPK (DES or AES, incl. format 48)",
	"DA": "verify terminal PIN (IBM 3624 offset)",
	"EA": "verify interchange PIN (IBM 3624 offset)",
	"DC": "verify terminal PIN (Visa PVV)",
	"EC": "verify interchange PIN (Visa PVV)",
	"CI": "translate PIN from single-DES DUKPT to ZPK",
	"G0": "translate PIN from 3DES or AES DUKPT to ZPK",
	// Card verification.
	"CW": "generate a Visa CVV/CVC",
	"CY": "verify a Visa CVV/CVC",
	// MAC.
	"MA": "generate MAC (X9.9) on text",
	"MC": "verify MAC on text",
	"ME": "verify and translate MAC on text",
	"MK": "generate MAC on binary data",
	"MM": "verify MAC on binary data",
	"MO": "verify and translate MAC on binary data",
	"MQ": "generate MAC on a large message (X9.9)",
	"MS": "generate MAC on a large message (X9.9/X9.19)",
	"MU": "generate MAC on binary message (TAK with IV)",
	"MW": "verify MAC on binary message (TAK with IV)",
	"M6": "generate MAC (ISO 9797-1 alg 1/3, AES CBC-MAC or CMAC)",
	"M8": "verify MAC (ISO 9797-1 alg 1/3, AES CBC-MAC or CMAC)",
	// Data and EMV.
	"HE": "encrypt a data block under a TAK",
	"M0": "encrypt data (ECB, CBC, CFB, OFB, CTR; DES, AES or DUKPT)",
	"M2": "decrypt data (ECB, CBC, CFB, OFB, CTR; DES, AES or DUKPT)",
	"M4": "translate data from one data key to another",
	"HG": "decrypt a data block under a TAK",
	"KQ": "verify EMV ARQC and/or generate ARPC",
	// RSA and ECC.
	"EI": "generate an RSA key pair",
	"FY": "generate an ECC key pair (AES key block LMK)",
	"EO": "import a public key (MAC or key block)",
	"EW": "generate an RSA or ECDSA signature",
	"EY": "verify an RSA or ECDSA signature",
	"GI": "import a key or data encrypted under an RSA public key",
	"GK": "export a key encrypted under an RSA public key",
	// TR-34.
	"B6": "import a key from a TR-34 key token (key block LMK)",
	"B8": "export a key as a TR-34 key token",
	"KW": "verify an ARQC and/or generate an ARPC with EMV session keys",
	"K4": "generate an ARQC",
	"KU": "generate a secure message (EMV 3.1.1)",
	"KY": "generate a secure message (EMV 4.x)",
	"PM": "verify a dynamic CVV/CVC3",
	"QY": "generate a dynamic CVV",
	"JA": "generate a random PIN encrypted under the LMK",
	"PA": "load a print format",
	"PC": "load more of a print format",
	"LI": "load the words used to print PIN digits",
	"PE": "print a PIN mailer (to hsm.printer_dir)",
	"OA": "print a PIN solicitation mailer (to hsm.printer_dir)",
	"BA": "encrypt a clear PIN under the LMK (hsm.clear_pins)",
	"NG": "decrypt an LMK-encrypted PIN (hsm.clear_pins)",
	"JE": "translate a PIN from ZPK to LMK encryption",
	"JG": "translate a PIN from LMK to ZPK encryption",
	"NO": "HSM status (I/O buffer, sockets, firmware; PCI compliance)",
	"B2": "echo the data sent",
	"N0": "generate a random value (1-256 bytes)",
	"NI": "network information: host connections and traffic",
	"GM": "hash a block of data (SHA-1, MD5, MDC-2, SHA-2)",
	"J2": "HSM loading: seconds per 10% loading range",
	"J4": "host command volumes since the last reset",
	"J6": "reset the utilization statistics",
	"J8": "health check accumulated counts",
	"JI": "reset the health check accumulated counts",
	"JK": "instantaneous health check status",
	"LA": "load data into user storage",
	"LE": "read data from user storage",
	"LC": "verify the Diebold table in user storage",
	"JC": "translate a PIN from TPK to LMK encryption",
	"BC": "verify a terminal PIN by comparison with an LMK-encrypted PIN",
	"BE": "verify an interchange PIN by comparison with an LMK-encrypted PIN",
	"CG": "verify a terminal PIN with the Diebold method",
	"EG": "verify an interchange PIN with the Diebold method",
	"CE": "generate a Diebold PIN offset (LMK-encrypted PIN)",
	"GA": "derive a PIN with the Diebold method",
	"BK": "generate an IBM offset for a customer-selected PIN",
	"DU": "verify a PIN and generate an IBM offset for a new PIN",
	"FW": "generate a Visa PVV for a customer-selected PIN",
	"CU": "verify a PIN and generate a Visa PVV for a new PIN",
	"EE": "derive a PIN from an IBM offset (optionally migrate to a new PVK)",
	"DE": "generate an IBM offset for an LMK-encrypted PIN",
	"DG": "generate a Visa PVV for an LMK-encrypted PIN",
	"BG": "translate an LMK-encrypted PIN from the old LMK",
	"QK": "translate the account of an LMK-encrypted PIN",
	"BM": "load a global excluded (weak) PIN table",
	"B0": "translate a key to the U or T key scheme",
	"BY": "translate a ZMK from ZMK to LMK",
	"A4": "form a key from encrypted components (variant or key block)",
	"LO": "translate a decimalisation table from the old LMK",
	"L0": "generate an HMAC key",
	"LQ": "generate an HMAC on a block of data",
	"LS": "verify an HMAC on a block of data",
	"LU": "import an HMAC key from ZMK to LMK",
	"LW": "export an HMAC key from LMK to ZMK",
	"LY": "translate an HMAC key from the old LMK",
	// Accepted but always answered with error 16.
	"OC": "print (no printer: error 16)",
	"OE": "print PIN mailer (no printer: error 16)",
	"TA": "print (no printer: error 16)",
}

func newCommandsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "commands",
		Short: "List the host commands the simulator implements",
		Long: `List the host commands the simulator implements. Any other command code
is answered with error 68 (command disabled).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "CODE\tRESPONSE\tDESCRIPTION")
			for _, c := range supportedCommands() {
				fmt.Fprintf(w, "%s\t%s\t%s\n", c, model.ResponseCode(c), commandDescriptions[c])
			}
			return w.Flush()
		},
	}
}

// supportedCommands asks the service which codes it handles. The service only
// exposes Supported(code), so every possible 2-character code (digits and
// upper-case letters) is probed; 1296 map lookups is trivial, and it avoids
// adding a listing method to the service just for the CLI. The test LMK is
// enough because handlers are only looked up here, never executed.
func supportedCommands() []string {
	lmk, err := service.NewLMKStore(config.TestLMK, "")
	if err != nil {
		panic(fmt.Sprintf("built-in test LMK rejected: %v", err))
	}
	hsm := service.NewHSM(lmk, nil, service.Settings{})
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var codes []string
	for i := 0; i < len(alphabet); i++ {
		for j := 0; j < len(alphabet); j++ {
			if c := string([]byte{alphabet[i], alphabet[j]}); hsm.Supported(c) {
				codes = append(codes, c)
			}
		}
	}
	sort.Strings(codes)
	return codes
}
