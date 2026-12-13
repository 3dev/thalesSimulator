package service

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

func TestNOStatus(t *testing.T) {
	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	h := NewHSM(lmk, nil, Settings{MaxConnections: 64})
	assert.Equal(t, "3100640001-SIM000000", string(run(h, "NO", "00").Data))
	assert.Equal(t, "1"+strings.Repeat("0", 10), string(run(h, "NO", "01").Data))

	clear := NewHSM(lmk, nil, Settings{ClearPINs: true, FirmwareVersion: "1234-56789-0", MaxConnections: 100000})
	assert.Equal(t, "2", string(run(clear, "NO", "01").Data[:1]))
	assert.Equal(t, "3199991234-567800000", string(run(clear, "NO", "00").Data))

	for name, body := range map[string]string{
		"reserved": "02", "short": "0", "not hex": "0G", "trailing": "00x",
	} {
		assert.Equal(t, model.ErrInvalidInput, run(h, "NO", body).ErrorCode, name)
	}
}

func TestB2Echo(t *testing.T) {
	h := newTestHSM(t)
	res := run(h, "B2", "0005a\x00b\x19c")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "a\x00b\x19c", string(res.Data))
	assert.Equal(t, model.ErrNone, run(h, "B2", "0000").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "B2", "0005abc").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "B2", "0001ab").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "B2", "zz").ErrorCode)
}

func TestN0Random(t *testing.T) {
	h := newTestHSM(t)
	for _, n := range []int{1, 8, 256} {
		res := run(h, "N0", fmt.Sprintf("%03d", n))
		require.Equal(t, model.ErrNone, res.ErrorCode)
		assert.Len(t, res.Data, n)
	}
	assert.NotEqual(t, run(h, "N0", "016").Data, run(h, "N0", "016").Data)
	for body, code := range map[string]string{
		"000": model.ErrVerification, "257": model.ErrVerification,
		"1a0": model.ErrInvalidInput, "0010": model.ErrInvalidInput,
	} {
		assert.Equal(t, code, run(h, "N0", body).ErrorCode, body)
	}
}

// Published example: SHA-1 over 32 zero bytes.
func TestVectorGMHash(t *testing.T) {
	h := newTestHSM(t)
	res := run(h, "GM", "0100032"+strings.Repeat("\x00", 32))
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "DE8A847BFF8C343D69B853A215E6EE775EF2EF96", strings.ToUpper(hex.EncodeToString(res.Data)))
}

func TestGMHashes(t *testing.T) {
	h := newTestHSM(t)
	data := "the quick brown fox"
	s1, s224, s256, s384, s512, m5 := sha1.Sum([]byte(data)), sha256.Sum224([]byte(data)), sha256.Sum256([]byte(data)),
		sha512.Sum384([]byte(data)), sha512.Sum512([]byte(data)), md5.Sum([]byte(data))
	for id, want := range map[string][]byte{
		"01": s1[:], "02": m5[:], "05": s224[:], "06": s256[:], "07": s384[:], "08": s512[:],
	} {
		res := run(h, "GM", id+"00019"+data)
		require.Equal(t, model.ErrNone, res.ErrorCode, id)
		assert.Equal(t, want, res.Data, id)
	}
	assert.Len(t, run(h, "GM", "0300019"+data).Data, 16, "MDC-2")
	assert.Equal(t, model.ErrNone, run(h, "GM", "0100000").ErrorCode)
	for body, code := range map[string]string{
		"0400003abc":                       errHashID,
		"9900003abc":                       errHashID,
		"0132001":                          model.ErrInvalidInput,
		"0100005abc":                       model.ErrInvalidInput,
		"0100003abcd":                      model.ErrInvalidInput,
		"0":                                model.ErrInvalidInput,
		"01000":                            model.ErrInvalidInput,
		"01" + "32000" + "x":               model.ErrInvalidInput,
		"01" + "00002" + "ab" + "\x19junk": model.ErrInvalidInput,
	} {
		assert.Equal(t, code, run(h, "GM", body).ErrorCode, body)
	}
}

type fakeNetwork struct {
	conns []model.Connection
	t     model.Traffic
}

func (f fakeNetwork) Connections() []model.Connection { return f.conns }
func (f fakeNetwork) Traffic() model.Traffic          { return f.t }

func TestNINetworkInfo(t *testing.T) {
	h := newTestHSM(t)
	assert.Equal(t, "0000", string(run(h, "NI", "X0").Data), "no monitor")

	h.SetNetwork(fakeNetwork{
		conns: []model.Connection{
			{LocalPort: 1500, Remote: netip.MustParseAddrPort("193.240.101.65:4660")},
			{LocalPort: 1500, Remote: netip.MustParseAddrPort("[::1]:80")},
			{LocalPort: 1500, Remote: netip.MustParseAddrPort("[2001:db8::1]:81")},
		},
		t: model.Traffic{BytesSent: 300, BytesReceived: 200, FramesSent: 3, FramesReceived: 2},
	})
	recs := "0003" +
		"005DC" + "C1F06541" + "1234" + "0" + "00000000" +
		"005DC" + "7F000001" + "0050" + "0" + "00000000" +
		"005DC" + "00000000" + "0051" + "0" + "00000000"
	assert.Equal(t, recs, string(run(h, "NI", "10").Data))
	assert.Equal(t, recs, string(run(h, "NI", "H0").Data))
	stats := "000000000000012C" + "00000000000000C8" + "00000003" + "00000002" + strings.Repeat("0", 56)
	assert.Equal(t, recs+stats, string(run(h, "NI", "X1").Data))
	assert.Equal(t, "0000"+strings.Repeat("0", 32+16+56), string(run(h, "NI", "21").Data))
	assert.Equal(t, "0000", string(run(h, "NI", "M0").Data))

	for body, code := range map[string]string{
		"30": model.ErrInvalidInput, "1": model.ErrInvalidInput, "": model.ErrInvalidInput,
		"12": errEthernetStats, "10x": model.ErrInvalidInput,
	} {
		assert.Equal(t, code, run(h, "NI", body).ErrorCode, body)
	}
}

// fakeClock is a settable time source for the statistics tests.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func TestUtilizationStatistics(t *testing.T) {
	h := newTestHSM(t)
	start := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: start}
	h.stats = newStats(clk.now)
	s := h.stats

	// Second 0: 250ms busy (20-29%); second 1: none; second 2: 950ms (90-100%).
	s.record("CA", start, 250*time.Millisecond)
	s.record("CA", start.Add(2*time.Second), 950*time.Millisecond)
	s.record("NC", start.Add(3*time.Second), 0)
	clk.t = start.Add(5 * time.Second)

	j2 := string(run(h, "J2", "").Data)
	prefix := SerialNumber + "261213100000" + "261213100005" + "261213100005" + "0000000005"
	require.True(t, strings.HasPrefix(j2, prefix), j2)
	ranges := strings.Split(strings.TrimSuffix(j2[len(prefix):], ","), ",")
	require.Len(t, ranges, 10)
	// Idle seconds 1, 3 (NC took no time) and 4 fall in 0-9%.
	assert.Equal(t, "0000090000000003", ranges[0])
	assert.Equal(t, "0200290000000001", ranges[2])
	assert.Equal(t, "0901000000000001", ranges[9])

	j4 := string(run(h, "J4", "").Data)
	// J2 itself was counted, J4 not yet (it is recorded after it runs).
	assert.Equal(t, prefix+"CA000000000002"+"J2000000000001"+"NC000000000001", j4)

	require.Equal(t, model.ErrNone, run(h, "J6", "").ErrorCode)
	assert.Equal(t, SerialNumber+"261213100005"+"261213100005"+"261213100005"+"0000000000"+"J6000000000001",
		string(run(h, "J4", "").Data))

	for _, c := range []string{"J2", "J4", "J6", "J8", "JI", "JK"} {
		assert.Equal(t, model.ErrInvalidInput, run(h, c, "x").ErrorCode, c)
	}
}

func TestLoadRange(t *testing.T) {
	for d, want := range map[time.Duration]int{
		0: 0, 99 * time.Millisecond: 0, 100 * time.Millisecond: 1, 999 * time.Millisecond: 9,
		time.Second: 9, 3 * time.Second: 9,
	} {
		assert.Equal(t, want, loadRange(d), d.String())
	}
}

func TestHealthStatistics(t *testing.T) {
	h := newTestHSM(t)
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clk := &fakeClock{t: start}
	h.stats = newStats(clk.now)
	clk.t = start.Add(time.Hour)

	zeros := strings.Repeat("0", 40)
	assert.Equal(t, SerialNumber+"260102030405"+"260102040405"+"260102040405"+zeros, string(run(h, "J8", "").Data))
	require.Equal(t, model.ErrNone, run(h, "JI", "").ErrorCode)
	assert.Equal(t, SerialNumber+"260102040405"+"260102040405"+"260102040405"+zeros, string(run(h, "J8", "").Data))

	h.settings.TestLMKIDs = []string{VariantLMKID, KeyBlockAESID}
	want := SerialNumber + "260102" + "040405" + "2213031" + "030201" +
		"00100V0T\x14" + "01100K1L\x14" + "02100K2T\x14" + "\x15" + "00"
	assert.Equal(t, want, string(run(h, "JK", "").Data))

	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	bare := NewHSM(lmk, nil, Settings{})
	assert.Contains(t, string(run(bare, "JK", "").Data), "2213031"+"010000"+"00100V0L\x14\x1500")
}
