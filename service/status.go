package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Status, utility and statistics commands: NO (HSM status), B2 (echo), N0
// (random value), NI (network information), GM (hash), and the utilization
// and health statistics J2, J4, J6, J8, JI and JK.

// SerialNumber is the 12-character serial number the statistics commands
// report.
const SerialNumber = "SIMHSM000001"

const (
	maxRandomLength = 256
	maxHashData     = 32000
	// loadRanges is the number of 10-percent loading ranges J2 reports.
	loadRanges = 10
)

// NetworkMonitor reports the host port's connections and traffic for NI. The
// TCP server implements it; it is defined here, next to its consumer.
type NetworkMonitor interface {
	Connections() []model.Connection
	Traffic() model.Traffic
}

// SetNetwork attaches the monitor NI reads. Call it before serving; without
// one NI reports no connections and zero traffic.
func (h *HSM) SetNetwork(n NetworkMonitor) { h.network = n }

// registerStatus installs the status and utility handlers.
func (h *HSM) registerStatus() {
	h.handlers["NO"] = h.hsmStatus
	h.handlers["B2"] = echo
	h.handlers["N0"] = randomValue
	h.handlers["NI"] = h.networkInfo
	h.handlers["GM"] = hashData
	h.handlers["J2"] = h.loading
	h.handlers["J4"] = h.commandVolumes
	h.handlers["J6"] = h.resetUtilization
	h.handlers["J8"] = h.healthCounts
	h.handlers["JI"] = h.resetHealth
	h.handlers["JK"] = h.healthStatus
}

// stats holds the utilization and health data. Handle records every command
// it runs; the J commands read and reset it.
type stats struct {
	mu  sync.Mutex
	now func() time.Time
	// Utilization: since utilStart, the count of each command and the
	// seconds spent in each 10-percent loading range. busy is the handling
	// time within second cur, which is folded into ranges once it ends.
	utilStart time.Time
	counts    map[string]uint64
	ranges    [loadRanges]uint64
	cur       int64
	busy      time.Duration
	// Health: the reset time of the accumulated health counts, which stay
	// zero because the simulator never reboots, tampers or detects attacks.
	healthStart time.Time
}

func newStats(now func() time.Time) *stats {
	t := now()
	return &stats{now: now, utilStart: t, healthStart: t, counts: map[string]uint64{}, cur: t.Unix()}
}

// record adds a handled command and the time it took.
func (s *stats) record(code string, start time.Time, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[code]++
	s.roll(start.Unix())
	s.busy += d
}

// roll folds the busy time of every second before sec into the loading
// ranges. Seconds with no commands count as 0 percent.
func (s *stats) roll(sec int64) {
	if sec <= s.cur {
		return
	}
	s.ranges[loadRange(s.busy)]++
	if idle := sec - s.cur - 1; idle > 0 {
		s.ranges[0] += uint64(idle)
	}
	s.cur, s.busy = sec, 0
}

// loadRange is the index of the 10-percent range a second with busy time d
// falls in: 0 for 0-9%, ..., 9 for 90-100%.
func loadRange(d time.Duration) int {
	pct := int(d * 100 / time.Second)
	return min(pct/10, loadRanges-1)
}

// resetUtilization clears the counts and loading ranges.
func (s *stats) resetUtilization() {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	s.utilStart, s.counts, s.ranges, s.cur, s.busy = t, map[string]uint64{}, [loadRanges]uint64{}, t.Unix(), 0
}

// period returns the common J2/J4/J8 prefix: serial number, start, end and
// current date and time (end equals current, as recording never stops) and,
// with seconds, the seconds accumulated.
func period(start, now time.Time, seconds bool) string {
	ymd := func(t time.Time) string { return t.UTC().Format("060102") + t.UTC().Format("150405") }
	out := SerialNumber + ymd(start) + ymd(now) + ymd(now)
	if seconds {
		out += fmt.Sprintf("%010d", int64(now.Sub(start)/time.Second))
	}
	return out
}

// hsmStatus: NO. Field: mode 2H ('00' status, '01' PCI HSM compliance).
func (h *HSM) hsmStatus(_ context.Context, r *fieldReader) (model.Response, error) {
	mode, err := r.readHex(2)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	switch mode {
	case "00":
		// I/O buffer 32K, TCP, the socket limit, the firmware number (9A),
		// then the reserved 1N and 4A fields.
		sockets := min(max(h.settings.MaxConnections, 0), 9999)
		fw := fmt.Sprintf("%-9.9s", h.settings.FirmwareVersion)
		return ok("3", "1", fmt.Sprintf("%04d", sockets), fw, "0", "0000")
	case "01":
		// Clear PIN commands are not PCI HSM compliant settings.
		compliance := "1"
		if h.settings.ClearPINs {
			compliance = "2"
		}
		return ok(compliance, strings.Repeat("0", 10))
	}
	return model.Response{}, inputErr("NO mode %q is reserved", mode)
}

// echo: B2. Fields: length 4H, data. Response: the data.
func echo(_ context.Context, r *fieldReader) (model.Response, error) {
	n, err := r.readHexInt(4)
	if err != nil {
		return model.Response{}, err
	}
	data, err := r.readN(n)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	return model.Response{ErrorCode: model.ErrNone, Data: data}, nil
}

// randomValue: N0. Field: length 3N (001-256). Response: that many random
// bytes. Errors: 01 length.
func randomValue(_ context.Context, r *fieldReader) (model.Response, error) {
	s, err := r.readDigits(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	n := atoi(s)
	if n < 1 || n > maxRandomLength {
		return model.Response{}, model.Errorf(model.ErrVerification, "random value length %d outside 1..%d", n, maxRandomLength)
	}
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return model.Response{ErrorCode: model.ErrNone, Data: b}, nil
}

// hashData: GM. Fields: hash identifier 2N, data length 5N (at most 32000),
// data. Response: the binary hash. Errors: 05 hash identifier.
func hashData(_ context.Context, r *fieldReader) (model.Response, error) {
	id, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	s, err := r.readDigits(5)
	if err != nil {
		return model.Response{}, err
	}
	n := atoi(s)
	if n > maxHashData {
		return model.Response{}, inputErr("data length %d over %d", n, maxHashData)
	}
	data, err := r.readN(n)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if id == crypto.HashNone {
		return model.Response{}, model.Errorf(errHashID, "hash identifier %s", id)
	}
	sum, err := crypto.Digest(id, data)
	if err != nil {
		return model.Response{}, model.Wrap(errHashID, err)
	}
	return model.Response{ErrorCode: model.ErrNone, Data: sum}, nil
}

// errEthernetStats is NI's error for an Ethernet statistics flag other than
// '0' or '1'.
const errEthernetStats = "82"

// networkInfo: NI. Fields: interface 1A ('1', '2', 'H', 'M', 'X'), Ethernet
// statistics 1N. Response: record count 4N, one record per host connection
// (protocol, local port 4H, remote IPv4 address 8H, remote port 4H, state,
// reserved 8N), then with statistics the traffic counters. The simulator has
// one host port, reported as port 1; port 2 and the management port have no
// connections.
func (h *HSM) networkInfo(_ context.Context, r *fieldReader) (model.Response, error) {
	port, err := r.readString(1)
	if err != nil {
		return model.Response{}, err
	}
	if !strings.Contains("12HMX", port) {
		return model.Response{}, inputErr("network interface %q", port)
	}
	flag, err := r.readString(1)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if flag != "0" && flag != "1" {
		return model.Response{}, model.Errorf(errEthernetStats, "Ethernet statistics flag %q", flag)
	}
	var conns []model.Connection
	var t model.Traffic
	if h.network != nil && port != "2" && port != "M" {
		conns, t = h.network.Connections(), h.network.Traffic()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%04d", len(conns))
	for _, c := range conns {
		var ip [4]byte
		if a := c.Remote.Addr().Unmap(); a.Is4() {
			ip = a.As4()
		} else if a.IsLoopback() {
			ip = [4]byte{127, 0, 0, 1}
		}
		// Protocol TCP, state established (open connections only).
		fmt.Fprintf(&b, "0%04X%02X%02X%02X%02X%04X000000000", c.LocalPort, ip[0], ip[1], ip[2], ip[3], c.Remote.Port())
	}
	if flag == "1" {
		// Frames stand in for unicast packets; the simulator sees no
		// broadcasts, discards, errors or unknown protocols.
		fmt.Fprintf(&b, "%016X%016X%08X%08X%s", t.BytesSent, t.BytesReceived,
			uint32(t.FramesSent), uint32(t.FramesReceived), strings.Repeat("0", 8*7))
	}
	return ok(b.String())
}

// loading: J2. Response: the period, then for each 10-percent loading range
// its start and end percentage (3N each), the number of seconds the HSM
// spent in it (10N) and ','.
func (h *HSM) loading(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	s := h.stats
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	ranges := s.ranges
	// The seconds before now that no command has rolled in yet are counted
	// here without changing the stored state: the current partial second
	// by its busy time so far, the rest as idle.
	if sec := now.Unix(); sec > s.cur {
		ranges[loadRange(s.busy)]++
		ranges[0] += uint64(sec - s.cur - 1)
	}
	var b strings.Builder
	b.WriteString(period(s.utilStart, now, true))
	for i, n := range ranges {
		end := i*10 + 9
		if i == loadRanges-1 {
			end = 100
		}
		fmt.Fprintf(&b, "%03d%03d%010d,", i*10, end, n)
	}
	return ok(b.String())
}

// commandVolumes: J4. Response: the period, then each command handled since
// the last reset (in code order) with its count (12N).
func (h *HSM) commandVolumes(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	s := h.stats
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	b.WriteString(period(s.utilStart, s.now(), true))
	codes := make([]string, 0, len(s.counts))
	for c := range s.counts {
		codes = append(codes, c)
	}
	slices.Sort(codes)
	for _, c := range codes {
		fmt.Fprintf(&b, "%s%012d", c, s.counts[c])
	}
	return ok(b.String())
}

// resetUtilization: J6. Clears the J2 and J4 data.
func (h *HSM) resetUtilization(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	h.stats.resetUtilization()
	return ok()
}

// healthCounts: J8. Response: the period (no seconds), then reboots 10N,
// tampers 10N, PIN verification limits exceeded per minute 7N and per hour
// 5N, and PIN attacks 8N, all zero in the simulator.
func (h *HSM) healthCounts(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	h.stats.mu.Lock()
	defer h.stats.mu.Unlock()
	return ok(period(h.stats.healthStart, h.stats.now(), false), strings.Repeat("0", 10+10+7+5+8))
}

// resetHealth: JI. Restarts the J8 period.
func (h *HSM) resetHealth(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	h.stats.mu.Lock()
	defer h.stats.mu.Unlock()
	h.stats.healthStart = h.stats.now()
	return ok()
}

// healthStatus: JK. Response: serial number, date and time, the states of
// the console (not running), payShield Manager (not running), host port 1
// (running), host port 2 (not configured), a reserved digit, FICON (not
// configured) and tamper (no tamper); the counts of loaded, test and old
// LMKs; one entry per LMK (ID, authorized, activities, scheme, algorithm,
// status, no comment, X'14'); X'15'; then the fraud and PIN attack flags.
func (h *HSM) healthStatus(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	now := h.stats.now().UTC()
	type entry struct{ id, scheme, alg string }
	lmks := []entry{{VariantLMKID, "V", "0"}}
	for _, l := range h.kbLMKs {
		alg := "1" // a 3DES key block LMK is triple length
		if l.id == KeyBlockAESID {
			alg = "2"
		}
		lmks = append(lmks, entry{l.id, "K", alg})
	}
	tests := 0
	var list strings.Builder
	for _, l := range lmks {
		status := "L"
		if slices.Contains(h.settings.TestLMKIDs, l.id) {
			status = "T"
			tests++
		}
		// The simulator needs no authorization, so every LMK is reported
		// as authorized with no activities listed.
		fmt.Fprintf(&list, "%s100%s%s%s\x14", l.id, l.scheme, l.alg, status)
	}
	old := 0
	if h.old != nil {
		old = 1
	}
	return ok(SerialNumber, now.Format("060102"), now.Format("150405"), "2213031",
		fmt.Sprintf("%02d%02d%02d", len(lmks), tests, old), list.String(), "\x15", "00")
}
