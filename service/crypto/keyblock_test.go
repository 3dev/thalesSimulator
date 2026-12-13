package crypto

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Published test key block LMKs.
const (
	testKBLMKDES = "0123456789ABCDEF8080808080808080FEDCBA9876543210"
	testKBLMKAES = "9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A"
)

// Key blocks from published examples, protected by the test key block LMKs.
func TestUnwrapThalesPublishedExamples(t *testing.T) {
	tests := []struct {
		name, lmk, block, key, usage string
	}{
		{"3DES TPK", testKBLMKDES, "0005671DN00N00026C2A641FEA15E950310D601D7E274B4C74032139", "0123456789ABCDEF", "71"},
		{"3DES ZPK", testKBLMKDES, "0005672DN00N00022BA44D32EE85E5BCEF74AA3C376D8C18EF702A70", "FEDCBA9876543210", "72"},
		{"AES DEK", testKBLMKAES, "1009621AB00N00021E96DD97D8B0F388B525E93F522952F7A394F29D6E8C20D8F2775DF5654BDCAFCA96DD6F427AA863",
			"183DDF9C1D3A3258A9A39C5E91E600B0", "21"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr, key, err := UnwrapKeyBlock(KeyBlockThales, h(t, tc.lmk), tc.block)
			require.NoError(t, err)
			assert.Equal(t, tc.key, X(key))
			assert.Equal(t, tc.usage, hdr.Usage)
			assert.Equal(t, "02", hdr.Reserved)
			assert.Equal(t, byte('N'), hdr.Exportability)
		})
	}
}

// TR-31 vectors from an open-source implementation's test suite (unwrap only).
func TestUnwrapTR31Vectors(t *testing.T) {
	tests := []struct {
		name, kbpk, block, key string
	}{
		{"A", "89E88CF7931444F334BD7547FC3F380C", "A0072P0TE00E0000F5161ED902807AF26F1D62263644BD24192FDB3193C730301CEE8701", "F039121BEC83D26B169BDCD5B22AAF8F"},
		{"A 2", "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "A0088M3TC00E000062C2C14D8785A01A9E8283525CA96F490D0CC6346FC7C2AC1E6FF354468910379AA5BBA6", "EEEEEEEEEEEEEEEE"},
		{"B", "DD7515F2BFC17F85CE48F3CA25CB21F6", "B0080P0TE00E000094B420079CC80BA3461F86FE26EFC4A3B8E4FA4C5F5341176EED7B727B8A248E", "3F419E1CB7079442AA37474C2EFBF8B8"},
		{"B 2", "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "B0096M3TC00E0000B6CD513680EF255FC0DC590726FD0129A7CF6602E7F271631AB4EE7350642F11181AF4CC12F12FD9", "EEEEEEEEEEEEEEEE"},
		{"B with KS", "1D22BF32387C600AD97F9B97A51311AC", "B0104B0TX12S0100KS1800604B120F9292800000BB68BE8680A400D9191AD4ECE45B6E6C0D21C4738A52190E248719E24B433627", "E8BC63E5479455E26577F715D587FE68"},
		{"C with KS", "B8ED59E0A279A295E9F5ED7944FD06B9", "C0096B0TX12S0100KS1800604B120F9292800000BFB9B689CB567E66FC3FEE5AD5F52161FC6545B9D60989015D02155C", "EDB380DD340BC2620247D445F5B8D678"},
		{"C double key", "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "C0088M3TC00E00009BC6306FC31891BF87B3148463627B1D68C603D9FAB9074E4A0D2E78D40B29905A826F5C", "CCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"},
		{"D", "88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6", "D0112P0AE00E0000B82679114F470F540165EDFBF7E250FCEA43F810D215F8D207E2E417C07156A27E8E31DA05F7425509593D03A457DC34", "3F419E1CB7079442AA37474C2EFBF8B8"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr, key, err := UnwrapKeyBlock(KeyBlockTR31, h(t, tc.kbpk), tc.block)
			require.NoError(t, err)
			assert.Equal(t, tc.key, X(key))
			if strings.Contains(tc.name, "KS") {
				ks, ok := hdr.Block("KS")
				assert.True(t, ok)
				assert.Equal(t, "00604B120F9292800000", ks)
			}
		})
	}
}

// Wrapping with the padding fixed reproduces the published 3DES example,
// whose padding bytes are all FF.
func TestWrapThalesDeterministic(t *testing.T) {
	ff := func(n int) ([]byte, error) { return []byte(strings.Repeat("\xFF", n)), nil }
	hdr := KeyBlockHeader{Version: KeyBlockVersionDES, Usage: "71", Algorithm: 'D', ModeOfUse: 'N',
		KeyVersion: "00", Exportability: 'N', Reserved: "02"}
	got, err := wrapKeyBlock(KeyBlockThales, h(t, testKBLMKDES), hdr, h(t, "0123456789ABCDEF"), ff, randomPrintable)
	require.NoError(t, err)
	assert.Equal(t, "0005671DN00N00026C2A641FEA15E950310D601D7E274B4C74032139", got)
}

func TestKeyBlockRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		format  byte
		version byte
		kbpk    string
		key     string
		opts    []OptionalBlock
	}{
		{"S 3DES", KeyBlockThales, '0', testKBLMKDES, "0123456789ABCDEFFEDCBA9876543210", nil},
		{"S AES", KeyBlockThales, '1', testKBLMKAES, "00112233445566778899AABBCCDDEEFF0011223344556677", []OptionalBlock{{"00", "L"}}},
		{"S AES opt pad", KeyBlockThales, '1', testKBLMKAES, "0123456789ABCDEF", []OptionalBlock{{"05", "hello"}, {"KV", "0001"}}},
		{"R A", KeyBlockTR31, 'A', "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "0123456789ABCDEF", nil},
		{"R B triple", KeyBlockTR31, 'B', testKBLMKDES, "0123456789ABCDEFFEDCBA98765432100123456789ABCDEF", []OptionalBlock{{"KS", "00604B120F9292800000"}}},
		{"R C", KeyBlockTR31, 'C', testKBLMKDES, "0123456789ABCDEF", nil},
		{"R D 128", KeyBlockTR31, 'D', "00112233445566778899AABBCCDDEEFF", "0123456789ABCDEF0123456789ABCDEF", []OptionalBlock{{"KV", "0001"}}},
		{"R D 192", KeyBlockTR31, 'D', "00112233445566778899AABBCCDDEEFF0011223344556677", "0123456789ABCDEF", nil},
		{"S long opt", KeyBlockThales, '0', testKBLMKDES, "0123456789ABCDEF", []OptionalBlock{{"05", strings.Repeat("x", 300)}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := KeyBlockHeader{Version: tc.version, Usage: "P0", Algorithm: 'T', ModeOfUse: 'B',
				KeyVersion: "00", Exportability: 'E', Reserved: "00", Optional: tc.opts}
			blk, err := WrapKeyBlock(tc.format, h(t, tc.kbpk), in, h(t, tc.key))
			require.NoError(t, err)
			hdr, key, err := UnwrapKeyBlock(tc.format, h(t, tc.kbpk), blk)
			require.NoError(t, err)
			assert.Equal(t, tc.key, X(key))
			assert.Equal(t, tc.version, hdr.Version)
			for _, o := range tc.opts {
				d, ok := hdr.Block(o.ID)
				assert.True(t, ok)
				assert.Equal(t, o.Data, d)
			}
			// Any change to the authenticated text is detected.
			tampered := blk[:9] + "D" + blk[10:]
			_, _, err = UnwrapKeyBlock(tc.format, h(t, tc.kbpk), tampered)
			assert.ErrorIs(t, err, ErrKeyBlockMAC)
		})
	}
}

func TestKeyBlockErrors(t *testing.T) {
	lmk := h(t, testKBLMKDES)
	good := "0005671DN00N00026C2A641FEA15E950310D601D7E274B4C74032139"
	hdr := KeyBlockHeader{Version: '0', Usage: "71", Algorithm: 'D', ModeOfUse: 'N', KeyVersion: "00", Exportability: 'N', Reserved: "00"}
	unwrap := []struct {
		name, block string
		kbpk        []byte
		want        error
	}{
		{"short", "00056", lmk, ErrKeyBlockFormat},
		{"length mismatch", good + "00", lmk, ErrKeyBlockFormat},
		{"bad length digits", "0X05671DN00N0002" + good[16:], lmk, ErrKeyBlockFormat},
		{"unknown version", "9" + good[1:], lmk, ErrKeyBlockVersion},
		{"AES kbpk for 3DES block", good, h(t, testKBLMKAES), ErrKeyBlockKBPK},
		{"DES kbpk for AES block", "1" + good[1:], lmk[:8], ErrKeyBlockKBPK},
		{"wrong key", good, h(t, "1123456789ABCDEF"+testKBLMKDES[16:]), ErrKeyBlockMAC},
		{"not hex", good[:40] + "ZZ" + good[42:], lmk, ErrKeyBlockFormat},
		{"no key data", "0002471DN00N000274032139", lmk, ErrKeyBlockFormat},
		{"opt truncated", "0005671DN00N01026C2A641FEA15E950310D601D7E274B4C74032139", lmk, ErrOptionalBlock},
		{"opt misaligned", "0006471DN00N010200050000" + good[16:], lmk, ErrOptionalBlock},
		{"opt bad length", "0006471DN00N01020002XXXX" + good[16:], lmk, ErrOptionalBlock},
		{"opt repeated", "0007271DN00N02020004000400000000" + good[16:], lmk, ErrRepeatedOptionalBlock},
		{"opt bad extended", "0007271DN00N01020000ZZ0000000000" + good[16:], lmk, ErrOptionalBlock},
	}
	for _, tc := range unwrap {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := UnwrapKeyBlock(KeyBlockThales, tc.kbpk, tc.block)
			assert.ErrorIs(t, err, tc.want)
		})
	}
	wrap := []struct {
		name string
		hdr  KeyBlockHeader
		key  []byte
		want error
	}{
		{"bad usage", KeyBlockHeader{Version: '0', Usage: "7", KeyVersion: "00", Reserved: "00"}, lmk[:8], ErrKeyBlockFormat},
		{"empty key", hdr, nil, ErrKeyBlockFormat},
		{"repeated", func() KeyBlockHeader { x := hdr; x.Optional = []OptionalBlock{{"05", "a"}, {"05", "b"}}; return x }(), lmk[:8], ErrRepeatedOptionalBlock},
		{"too many", func() KeyBlockHeader {
			x := hdr
			for i := 0; i < 99; i++ {
				x.Optional = append(x.Optional, OptionalBlock{ID: fmt.Sprintf("%02d", i), Data: "a"})
			}
			return x
		}(), lmk[:8], ErrOptionalBlock},
		{"too long", func() KeyBlockHeader {
			x := hdr
			x.Optional = []OptionalBlock{{"05", strings.Repeat("a", 0xFFFF)}}
			return x
		}(), lmk[:8], ErrOptionalBlock},
		{"bad id", func() KeyBlockHeader { x := hdr; x.Optional = []OptionalBlock{{"5", "a"}}; return x }(), lmk[:8], ErrOptionalBlock},
		{"version", func() KeyBlockHeader { x := hdr; x.Version = 'B'; return x }(), lmk[:8], ErrKeyBlockVersion},
	}
	for _, tc := range wrap {
		t.Run(tc.name, func(t *testing.T) {
			_, err := WrapKeyBlock(KeyBlockThales, lmk, tc.hdr, tc.key)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

// A padding block in the input header is replaced by one that fits the
// new protection key's block size.
func TestWrapReplacesPadding(t *testing.T) {
	in := KeyBlockHeader{Version: '1', Usage: "P0", Algorithm: 'T', ModeOfUse: 'B', KeyVersion: "00",
		Exportability: 'E', Reserved: "00", Optional: []OptionalBlock{{"00", "L"}, {"PB", "abc"}}}
	blk, err := WrapKeyBlock(KeyBlockThales, h(t, testKBLMKAES), in, h(t, "0123456789ABCDEF"))
	require.NoError(t, err)
	hdr, _, err := UnwrapKeyBlock(KeyBlockThales, h(t, testKBLMKAES), blk)
	require.NoError(t, err)
	pb, ok := hdr.Block("PB")
	require.True(t, ok)
	assert.Len(t, pb, 16-5-4)
}

func TestWithBlock(t *testing.T) {
	hdr := KeyBlockHeader{Optional: []OptionalBlock{{"00", "P"}, {"PB", "xx"}}}
	got := hdr.WithBlock("00", "L")
	assert.Equal(t, []OptionalBlock{{"00", "L"}}, got.Optional)
	got = hdr.WithBlock("05", "t")
	assert.Equal(t, []OptionalBlock{{"00", "P"}, {"05", "t"}}, got.Optional)
	assert.Len(t, hdr.Optional, 2, "original unchanged")
	_, ok := got.Block("PB")
	assert.False(t, ok)
}
