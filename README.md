# HSM Host Command Simulator

A TCP simulator of a payment hardware security module (HSM), written in Go. It implements the host command interface used by payShield 10K HSMs, so a host application can point at it in place of a real HSM for development and testing.

This project is independent and is not affiliated with or endorsed by Thales. Compatibility with real HSMs or host applications is not guaranteed: the simulator is provided as is, without warranty of any kind, and you use it at your own risk.

**For test use only.** Keys exist in clear in process memory, and the default LMK is the published test LMK.

## Installation

You need Go 1.27 or later. A newer Go toolchain is downloaded automatically if the installed one is older.

### Install with `go install`

```sh
go install github.com/3dev/thalesSimulator@latest
```

This builds the `thalesSimulator` binary into `$(go env GOBIN)`, or `$(go env GOPATH)/bin` (usually `~/go/bin`) when `GOBIN` is not set. Make sure that folder is on your `PATH`:

```sh
export PATH="$(go env GOPATH)/bin:$PATH"
thalesSimulator version
```

### Install from a local clone

```sh
git clone https://github.com/3dev/thalesSimulator.git
cd thalesSimulator
go install .                                          # installs into the same folder as above
go install -ldflags "-X main.version=v1.0.0" .        # same, with a version shown by "thalesSimulator version"
go build -o thalesSimulator .                         # or build into the current folder only
```

### Run it locally

```sh
thalesSimulator serve                      # listens on :1500 with the test LMK
thalesSimulator send NC                    # in another shell: NC should answer with error 00
```

The binary needs no files to start. It looks for `config/config.yaml`, then `config.yaml`, in the folder you start it from. If it finds neither, it uses the built-in defaults. To use your own settings, copy `config/config.yaml` from the repository and pass it with `-c`, or set `HSM_*` environment variables (see [Configuration](#configuration)):

```sh
thalesSimulator serve -c ./my-config.yaml
HSM_SERVER_ADDR=:9998 thalesSimulator serve
thalesSimulator config validate -c ./my-config.yaml   # check a config before starting
```

## Running

The binary is a CLI ([cobra](https://github.com/spf13/cobra)) with these tasks:

| Command | What it does |
|---|---|
| `serve` | Run the simulator until SIGINT/SIGTERM. `--addr` and `--log-level` override the config. |
| `send COMMAND` | Send one host command to a running HSM and print the response, split into fields. `--addr`, `--header`, `--trailer`, `--hex` (for binary fields), `--timeout`. |
| `commands` | List the implemented host commands and their response codes. |
| `config show` | Print the effective configuration as JSON. LMK pairs are redacted. |
| `config validate` | Load the config and LMK as `serve` would and print the LMK check value. Exits non-zero on any problem. |
| `version` | Print the version (`-ldflags "-X main.version=..."`), Go version and git revision. |

`-c/--config PATH` works on every command. `thalesSimulator help <command>` gives full help.

```sh
go run . serve                            # listens on :1500 with the Test LMK
go run . serve -c /path/to/config.yaml --addr :9998
HSM_LOG_LEVEL=debug go run . serve

go run . send NC                          # in another shell
# request:  0000NC
# response: 0000ND00<LMK check value, 16H>0001-SIM0
# code:     ND
# error:    00 (no error)
# data:     <LMK check value, 16H>0001-SIM0
```

`send` exits 0 whenever a response arrives, whatever its error code, so scripts should check the `error:` line.

Raw check with `nc`, sending NC with the 4-character header `1234`:

```sh
printf '\x00\x061234NC' | nc -q1 localhost 1500 | xxd
# 0021 3132 3334 4e44 3030 ...   -> "1234ND00" + LMK check value (16H) + "0001-SIM0"
```

`go run . config validate` prints the first six digits of the check value the simulator reports.

## Configuration

Configuration comes from `config/config.yaml`, which can be overridden by `HSM_*` environment variables (`.` becomes `_`).

| Key | Default | Meaning |
|---|---|---|
| `server.addr` | `:1500` | TCP listen address (the HSM's well-known host port) |
| `server.max_connections` | `64` | Concurrent host sockets. Connections beyond this are closed. |
| `server.header_length` | `4` | Message header length *m* |
| `server.idle_timeout` | `5m` | Close idle connections (`0` = never) |
| `hsm.double_length_zmk` | `true` | Untagged ZMK fields are 32H (otherwise 16H) |
| `hsm.encrypted_decimalisation_tables` | `true` | DA/EA decimalisation tables are 16H encrypted under LMK 18-19 v1 (`true`) or 16N plaintext (`false`), like the real HSM's security setting |
| `hsm.firmware` | `0001-SIM0` | Firmware string returned by NC and NO (NO uses the first 9 characters) |
| `hsm.pin_length` | `4` | Longest PIN the LMK-encrypted PIN format holds (4–12). An LMK-encrypted PIN is this plus 1 digits. |
| `hsm.clear_pins` | `false` | Enables BA and NG, which take or return clear PINs. Off, they return `68`, as on a real HSM. |
| `hsm.user_storage_block` | `S` | User storage block size: `S`, `D` or `T` (fixed blocks of 16, 32 or 48 hex characters) or `V` (variable length) |
| `hsm.printer_dir` | (empty) | Directory PIN mailers are written to. Empty means no printer: PE and OA answer `16` after printing. |
| `lmk.pairs` | Test LMK | 20 × 32H LMK pairs. **Set real values only through `HSM_LMK_PAIRS` (comma separated).** |
| `lmk.check_value` | set for the Test LMK | 16H value returned by NC |
| `lmk.old_pairs` | empty | LMK in key change storage, used by AA/AC/AY/GE/KC/BW (`HSM_LMK_OLD_PAIRS`) |
| `lmk.keyblock_des` | test 3DES key block LMK | 48H 3DES key block LMK, LMK ID `01`. **Set real values only through `HSM_LMK_KEYBLOCK_DES`**; `none` unloads it. |
| `lmk.keyblock_aes` | test AES key block LMK | 64H AES-256 key block LMK, LMK ID `02`. **Set real values only through `HSM_LMK_KEYBLOCK_AES`**; `none` unloads it. |
| `log.level` / `log.format` | `info` / `json` | slog level and format (`json` or `text`) |
| `telemetry.enabled` / `telemetry.endpoint` | `false` / `localhost:4317` | Push traces and metrics over OTLP gRPC (Collector or Jaeger) |

Each command produces a span named `hsm.<CODE>`, plus the metrics `hsm.commands` and `hsm.command.duration`.

## Protocol

- **Frame:** 2-byte big-endian length, then the payload (no STX/ETX). Several frames may arrive in one TCP send. Each frame gets its own response, in order. The maximum frame size is 32 KB.
- **Command:** `header(m) + code(2) + fields [+ X'19 + trailer(≤32)]`.
- **Response:** `header + code+1 + error(2) + data [+ X'19 + trailer]`. Data is returned only for error `00`, except for the advisory `01` (parity corrected) from FA, MI, FS, FK, A6 and BY. The advisory `02` (PVK not single length) of BK, DU, DE and EE also carries data. The trailer is returned only for `00` or a warning code: that advisory `01`, `02` from DA/EA/BK/DU/DE/EE, and `01` from KQ, KW and PM.
- **Common optional suffixes:**
  - `;` followed by the key-scheme and KCV-type fields.
  - `%` + LMK identifier: `00` (Variant LMK), `01` (3DES key block LMK) or `02` (AES key block LMK). An identifier that is not loaded returns `13`. A key block LMK on a command that only produces variant keys returns `A1`.
  - `~` delimiter.
- **User storage references:** a key field may be `K` + 3H (single length), `UK`/`TK` + 3H, or `SK` + 3H (a key block, with variable user storage blocks); a PIN block or decimalisation table field may be `K` + 3H.

## Supported commands

Commands marked *public layout* follow formats published by jPOS, open-source simulators and EFTlab BP-Tools. Check them against your host application.

The **Real HSM** column flags commands that rest on the simulator's own constructions or approximations, because the real method is not public. Their outputs (or the LMK-encrypted values they take and return) differ from a real HSM's, so they only work with this simulator until tested against a real HSM. A blank cell means the command follows public standards, published formats or reproduced examples; that is still not a guarantee of compatibility.

| Group | Commands | Notes | Real HSM |
|---|---|---|---|
| Diagnostics | NC | Optional LMK type `0` (current) or `1` (key change storage) |  |
| Status and utility | NO, B2, N0, GM |  |  |
| Network information | NI |  | **Not to work as the real HSM – further testing needed.** Placeholder ports and zero counters |
| Statistics | J4, J6, JI |  |  |
| Statistics (loading, health) | J2, J8, JK |  | **Not to work as the real HSM – further testing needed.** Own loading measure; fixed health values |
| Generate | HC, HA, AS, FG, FO, FI, IA, BI |  |  |
| Form ZMK | GG, GY |  |  |
| Translate to TMK | AE, AG |  |  |
| Old LMK → new LMK | AA, AC, KC, GE, AY |  |  |
| LMK → ZMK export | AU, FE, MG, FQ, FM, GC, DY |  |  |
| ZMK → LMK import | AW, FC, MI, FS, FK, FA, DW |  |  |
| Check value | KA, BU | BU takes any key type or a key block |  |
| MAC | MA, MC, ME, MQ, MS, MK, MM, MO, MU, MW |  |  |
| Data | HE, HG |  |  |
| Data encryption | M0, M2, M4 | ECB, CBC, CFB8, CFB64, OFB, CTR under DES, AES or DUKPT keys |  |
| DUKPT | CI (single-DES DUKPT) |  |  |
| Key generation/import/export | A0 (modes 0/1), A6, A8 | public layout; variant keys, key blocks and TR-31 |  |
| Key blocks | BW, CS | BW: old LMK → new LMK, or into a key block; CS: modify a key block header |  |
| Key forming and translation | A4, B0, BY, LO |  |  |
| HMAC | L0, LQ, LS, LU, LW, LY |  | **Not to work as the real HSM – further testing needed.** Own HMAC key format under the Variant LMK and in transport format `00`; formats `01`–`03` may pad differently |
| PIN translate | CA, CC | public layout; AES PIN keys with format 48 |  |
| PIN verify (IBM 3624) | DA, EA | public layout |  |
| PIN verify (Visa PVV) | DC, EC | public layout |  |
| PIN verify (comparison) | BC, BE |  | **Not to work as the real HSM – further testing needed.** Own LMK-encrypted PIN format |
| PIN verify (Diebold) | CG, EG |  | **Not to work as the real HSM – further testing needed.** Own Diebold algorithm |
| PIN offsets and PVVs (selected PIN) | BK, DU, FW, CU |  |  |
| PIN offsets and PVVs (LMK-encrypted PIN) | EE, DE, DG |  | **Not to work as the real HSM – further testing needed.** Own LMK-encrypted PIN format |
| Diebold offsets | CE, GA |  | **Not to work as the real HSM – further testing needed.** Own Diebold algorithm and LMK-encrypted PIN format |
| LMK-encrypted PIN maintenance | JC, BG, QK |  | **Not to work as the real HSM – further testing needed.** Own LMK-encrypted PIN format |
| Weak PIN table | BM |  |  |
| User storage | LA, LE, LC |  |  |
| CVV | CW, CY | public layout |  |
| MAC (ISO 9797-1 alg 1/3, AES CBC-MAC, CMAC) | M6, M8 | public layout |  |
| EMV ARQC/ARPC | KQ | public layout |  |
| DUKPT (3DES and AES) | G0 | public layout |  |
| RSA and ECC (public keys) | FY, EO, EY, GK |  |  |
| RSA and ECC (private keys) | EI, EW, GI |  | **Not to work as the real HSM – further testing needed.** Own private key format under the Variant LMK |
| TR-34 | B6, B8 |  |  |
| Scheme EMV | KW, K4, KU, KY, PM, QY |  | **Not to work as the real HSM – further testing needed.** Option C, AES session keys and ARPC, Mastercard KU session key and Visa dCVV are approximations |
| PIN mailers (formats) | PA, PC, LI |  |  |
| PIN mailers (PINs) | JA, PE, OA |  | **Not to work as the real HSM – further testing needed.** Own LMK-encrypted PIN and reference number formats |
| LMK-encrypted PINs | BA, NG, JE, JG | BA/NG need `hsm.clear_pins`. | **Not to work as the real HSM – further testing needed.** Own LMK-encrypted PIN format |
| Print (key documents) | OC, OE, TA | Error `16` (no printer). TA checks the TMK first (`10` on a parity error). |  |

Any other command code returns error `68` (Command disabled).

### AES

AES keys exist only in key blocks (algorithm `A`), so they need an AES key block LMK. These commands take them:

- **PIN block format 48** (ISO 9564-1 format 4) in CA, CC, DA, EA, DC, EC and G0. The block is 16 bytes: the PIN field (`4`, PIN length, PIN, `A` fill, 8 random bytes) is enciphered, XORed with the PAN field (PAN length − 12, then the full PAN, zero padded), and enciphered again. An AES PIN key works only with format 48, and a DES PIN key cannot use it (`23`). The PVKs of DA, EA, DC and EC stay DES.
- **AES DUKPT** (X9.24-3) in G0, M0, M2 and M4, for a key block BDK with algorithm `A` (usage `B0` or `41`; M0, M2 and M4 also take `42` and `43`). The KSN is 24H: the 8-byte initial key ID and a 4-byte transaction counter with at most 16 bits set (`15` otherwise). The PIN key (G0) and data key (M0, M2, M4) have the BDK's own length. M0 and M2 both use the "encrypt" data key, so M2 decrypts both terminal data and M0 output.
- **M0, M2, M4.** Modes `00` ECB, `01` CBC, `02` CFB8, `03` CFB64, `05` OFB (8- or 64-bit) and `06` CTR (AES only, `D2` otherwise). Visa encryption (`04`, `13`), GCM (`07`), CCM (`08`) and FF1 (`11`) are not supported and return `02`. M4 takes modes `00`–`03`. Except in CTR mode the message must be a whole number of cipher blocks (`06`). Key block keys may have usage `D0`, `21`–`26` or a BDK usage; the key type field is ignored (`FFF`). Variant keys are ZEK `00A`, DEK `00B`, TEK `30B`, or BDK `009`, `609`, `809`, `909`.
- **M6, M8.** Algorithm `5` (AES CBC-MAC, ISO 9797 padding over 16-byte blocks) and `6` (CMAC, padding `4`), with a key block of usage `M5` or `M6`. A key block's usage must match the algorithm: `M1` for `1`, `M3` for `3`, `M5` for `5`, `M6` for `6`. CMAC over several parts chains the CBC value of the leading parts.

The AES DUKPT derivation reproduces the published X9.24-3 test data for AES-128 and AES-256 BDKs, and format 48 reproduces published format 4 blocks. M0 reproduces the published example of an AES key block encrypting data in ECB mode.

## Layout

```
main.go            entry point: builds the cobra command tree
cmd_*.go           CLI tasks; cmd_serve.go wires config → logger → telemetry → LMK → service → TCP server
api/tcp/           framing, envelope parsing, router (spans/metrics/logs), TCP server
config/            Viper config, slog JSON logger with trace IDs, OTLP setup
model/             request/response, error codes, key types
service/           HSM command handlers (only layer touching keys)
service/crypto/    DES/TDES, AES, CMAC, cipher modes, variant scheme, key blocks (TR-31), KCV, MAC, PIN blocks (incl. ISO 4), DUKPT (TDES, AES), PVV/IBM/CVV, EMV (Options A/B/C, EMV2000, session keys, CVC3), RSA/ECC, MDC-2, TR-34
```

This follows AGENT.md with two agreed exceptions. HTTP and NATS are replaced by raw TCP. There is no `db/` or `migrations/` because the simulator keeps no persistent state.

## License

MIT. See [LICENSE](LICENSE).
