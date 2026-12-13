package crypto

import (
	"crypto/sha1" //nolint:gosec // reference for Option B
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var emvTestMK = FixParity(mustHex("0123456789ABCDEFFEDCBA9876543210"))

func TestEMVOptionA(t *testing.T) {
	for _, tc := range []struct{ panPSN, block string }{
		{"1234567890123400", "1234567890123400"},
		{"12345678901234567801", "5678901234567801"},
		{"123456", "0000000000123456"},
	} {
		got, err := EMVOptionA(emvTestMK, mustHex(tc.panPSN))
		require.NoError(t, err)
		want, err := EMVDeriveUDK(emvTestMK, mustHex(tc.block))
		require.NoError(t, err)
		assert.Equal(t, want, got, tc.panPSN)
	}
	for _, bad := range [][]byte{nil, make([]byte, 100), {0xAB}} {
		_, err := EMVOptionA(emvTestMK, bad)
		assert.ErrorIs(t, err, ErrPANPSN)
	}
}

// optionBReference decimalises the SHA-1 hash in a second, independent way.
func optionBReference(t *testing.T, panPSN []byte) []byte {
	sum := sha1.Sum(panPSN) //nolint:gosec // reference
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	digits := strings.Map(func(r rune) rune {
		if r <= '9' {
			return r
		}
		return -1
	}, h)
	letters := strings.Map(func(r rune) rune {
		if r > '9' {
			return r - 'A' + '0'
		}
		return -1
	}, h)
	z := (digits + letters)[:16]
	k, err := EMVDeriveUDK(emvTestMK, mustHex(z))
	require.NoError(t, err)
	return k
}

func TestEMVOptionB(t *testing.T) {
	short := mustHex("1234567890123401")
	a, err := EMVOptionA(emvTestMK, short)
	require.NoError(t, err)
	b, err := EMVOptionB(emvTestMK, short)
	require.NoError(t, err)
	assert.Equal(t, a, b, "16 digits use Option A")

	for _, long := range []string{"0123456789012345678901", "12345678901234567890"} {
		got, err := EMVOptionB(emvTestMK, mustHex(long))
		require.NoError(t, err)
		assert.Equal(t, optionBReference(t, mustHex(long)), got)
	}
	_, err = EMVOptionB(emvTestMK, []byte{0xFF})
	assert.ErrorIs(t, err, ErrPANPSN)
}

func TestEMVOptionC(t *testing.T) {
	panPSN := mustHex("1234567890123401")
	for _, n := range []int{16, 24, 32} {
		mk := make([]byte, n)
		k, err := EMVOptionC(mk, panPSN)
		require.NoError(t, err)
		assert.Len(t, k, n)
	}
	y := append(make([]byte, 8), panPSN...)
	want, err := AESEncryptECB(make([]byte, 16), y)
	require.NoError(t, err)
	got, err := EMVOptionC(make([]byte, 16), panPSN)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	_, err = EMVOptionC(make([]byte, 16), nil)
	assert.ErrorIs(t, err, ErrPANPSN)
	_, err = EMVOptionC(make([]byte, 15), panPSN)
	assert.Error(t, err)
	_, err = EMVOptionC(make([]byte, 20), panPSN)
	assert.Error(t, err)
}

func TestEMVCSK(t *testing.T) {
	atc := []byte{0x01, 0x2C}
	want, err := EMVCommonSessionKey(emvTestMK, atc)
	require.NoError(t, err)
	got, err := EMVCSK(emvTestMK, false, ATCBlock(atc))
	require.NoError(t, err)
	assert.Equal(t, want, got)

	for _, n := range []int{16, 24, 32} {
		k, err := EMVCSK(make([]byte, n), true, ATCBlock(atc))
		require.NoError(t, err)
		assert.Len(t, k, n)
	}
	_, err = EMVCSK(emvTestMK, false, atc)
	assert.ErrorIs(t, err, ErrEMVKeyLength)
	_, err = EMVCSK(emvTestMK[:8], false, ATCBlock(atc))
	assert.ErrorIs(t, err, ErrEMVKeyLength)
	_, err = EMVCSK(make([]byte, 15), true, ATCBlock(atc))
	assert.Error(t, err)
	_, err = EMVCSK(make([]byte, 20), true, ATCBlock(atc))
	assert.Error(t, err)
}

// treeNode is a recursive reference for the EMV2000 tree: node (h, j).
func treeNode(t *testing.T, udk, iv []byte, b, h, j int) []byte {
	switch h {
	case -1:
		return iv
	case 0:
		return udk
	}
	x := treeNode(t, udk, iv, b, h-1, j/b)
	y := treeNode(t, udk, iv, b, h-2, j/(b*b))
	k, err := treeStep(x, y, j%b)
	require.NoError(t, err)
	return k
}

func TestEMV2000SessionKey(t *testing.T) {
	iv := mustHex("00112233445566778899AABBCCDDEEFF")
	for _, p := range []struct{ b, h int }{{2, 16}, {4, 8}} {
		pow := 1
		for range p.h - 2 {
			pow *= p.b
		}
		for _, atc := range []int{0, 1, 0x1C, 0x1234, 0xFFFF} {
			got, err := EMV2000SessionKey(emvTestMK, iv, uint16(atc), p.b, p.h)
			require.NoError(t, err)
			want := FixParity(XOR(treeNode(t, emvTestMK, iv, p.b, p.h, atc), treeNode(t, emvTestMK, iv, p.b, p.h-2, atc/(p.b*p.b))))
			assert.Equal(t, want, got, "b=%d atc=%d", p.b, atc)
		}
	}
	a, _ := EMV2000SessionKey(emvTestMK, iv, 5, 2, 16)
	b, _ := EMV2000SessionKey(emvTestMK, iv, 5, 4, 8)
	assert.NotEqual(t, a, b)

	_, err := EMV2000SessionKey(emvTestMK, iv[:8], 1, 2, 16)
	assert.ErrorIs(t, err, ErrEMVKeyLength)
	_, err = EMV2000SessionKey(emvTestMK, iv, 1, 2, 8)
	assert.ErrorIs(t, err, ErrTreeParams)
	_, err = treeStep(make([]byte, 5), iv, 0)
	assert.Error(t, err)
}

func TestTreeParams(t *testing.T) {
	b, h, err := TreeParams('0')
	require.NoError(t, err)
	assert.Equal(t, []int{2, 16}, []int{b, h})
	b, h, err = TreeParams('1')
	require.NoError(t, err)
	assert.Equal(t, []int{4, 8}, []int{b, h})
	_, _, err = TreeParams('2')
	assert.ErrorIs(t, err, ErrTreeParams)
}

func TestEMVXORAndRandomSessionKeys(t *testing.T) {
	sk, err := EMVXORSessionKey(emvTestMK, []byte{0x12, 0x34})
	require.NoError(t, err)
	want := append([]byte(nil), emvTestMK...)
	want[6] ^= 0x12
	want[7] ^= 0x34
	want[14] ^= 0xED
	want[15] ^= 0xCB
	assert.Equal(t, FixParity(want), sk)
	_, err = EMVXORSessionKey(emvTestMK, []byte{1})
	assert.ErrorIs(t, err, ErrEMVKeyLength)

	r := mustHex("0102030405060708")
	rk, err := EMVRandomSessionKey(emvTestMK, r)
	require.NoError(t, err)
	l, _ := EncryptECB(emvTestMK, r)
	assert.Equal(t, FixParity(l), rk[:8])
	_, err = EMVRandomSessionKey(emvTestMK, r[:4])
	assert.ErrorIs(t, err, ErrEMVKeyLength)
}

func TestEMVCryptogramsAndARPC(t *testing.T) {
	aesKey := make([]byte, 16)
	data := []byte("transaction data")
	ac, err := EMVCryptogram(aesKey, true, data)
	require.NoError(t, err)
	full, _ := AESCMAC(aesKey, data)
	assert.Equal(t, full[:8], ac)
	desAC, err := EMVCryptogram(emvTestMK, false, data)
	require.NoError(t, err)
	assert.Len(t, desAC, 8)
	_, err = EMVCryptogram(make([]byte, 5), true, data)
	assert.Error(t, err)

	arqc := mustHex("1122334455667788")
	arc := []byte("00")
	a1, err := EMVARPC1(aesKey, true, arqc, arc)
	require.NoError(t, err)
	x := append(append([]byte(nil), arqc...), make([]byte, 8)...)
	x[0] ^= '0'
	x[1] ^= '0'
	c, _ := AESEncryptECB(aesKey, x)
	assert.Equal(t, c[:8], a1)
	d1, err := EMVARPC1(emvTestMK, false, arqc, arc)
	require.NoError(t, err)
	assert.Len(t, d1, 8)
	_, err = EMVARPC1(aesKey, true, arqc[:4], arc)
	assert.Error(t, err)
	_, err = EMVARPC1(make([]byte, 5), true, arqc, arc)
	assert.Error(t, err)

	csu := mustHex("00820000")
	for _, isAES := range []bool{false, true} {
		key := emvTestMK
		if isAES {
			key = aesKey
		}
		a2, err := EMVARPC2(key, isAES, arqc, csu, nil)
		require.NoError(t, err)
		mac, _ := EMVSecureMAC(key, isAES, append(append([]byte(nil), arqc...), csu...))
		assert.Equal(t, mac[:4], a2)
	}
	_, err = EMVARPC2(make([]byte, 5), true, arqc, csu, nil)
	assert.Error(t, err)
	_, err = EMVSecureMAC(make([]byte, 5), false, data)
	assert.Error(t, err)
}

func TestCVC3AndDCVV(t *testing.T) {
	iv, err := CVC3IV(emvTestMK, []byte("static track"))
	require.NoError(t, err)
	assert.Len(t, iv, 2)
	v, err := CVC3(emvTestMK, iv, []byte{0, 0, 0, 1}, []byte{0, 2})
	require.NoError(t, err)
	assert.Len(t, v, 5)
	_, err = CVC3(emvTestMK, iv, []byte{0}, []byte{0, 2})
	assert.Error(t, err)
	_, err = CVC3(make([]byte, 5), iv, []byte{0, 0, 0, 1}, []byte{0, 2})
	assert.Error(t, err)
	_, err = CVC3IV(make([]byte, 5), nil)
	assert.Error(t, err)

	d, err := VisaDCVV(emvTestMK, "4123456789012345", "2512", "998", "000123")
	require.NoError(t, err)
	want, _ := VisaCVV(emvTestMK, "4123456789012345", "2512", "9980123")
	assert.Equal(t, want, d)
	_, err = VisaDCVV(emvTestMK, "4123456789012345", "2512", "998", "12")
	assert.ErrorIs(t, err, ErrAccount)
}
