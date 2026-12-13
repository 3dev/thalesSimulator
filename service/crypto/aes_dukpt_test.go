package crypto

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func h2b(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// Published X9.24-3 test data: BDK FEDCBA9876543210F1F1F1F1F1F1F1F1 (and its
// doubled AES-256 form), Initial Key ID 1234567890123456.
const (
	dukptBDK128 = "FEDCBA9876543210F1F1F1F1F1F1F1F1"
	dukptBDK256 = dukptBDK128 + dukptBDK128
	dukptIKID   = "1234567890123456"
)

func TestAESDukptInitialKey(t *testing.T) {
	cases := []struct{ bdk, want string }{
		{dukptBDK128, "1273671EA26AC29AFA4D1084127652A1"},
		{dukptBDK256, "CE9CE0C101D1138F97FB6CAD4DF045A7083D4EAE2D35A31789D01CCF0949550F"},
	}
	for _, c := range cases {
		got, err := AESDukptInitialKey(h2b(t, c.bdk), h2b(t, dukptIKID))
		require.NoError(t, err)
		assert.Equal(t, c.want, upper(got))
	}
}

func TestAESDukptTransactionKey(t *testing.T) {
	cases := []struct{ bdk, counter, want string }{
		{dukptBDK128, "00000001", "4F21B565BAD9835E112B6465635EAE44"},
		{dukptBDK128, "00000002", "2F34D68DE10F68D38091A73B9E7C437C"},
		{dukptBDK128, "00000003", "031504E530365CF81264238540518318"},
		{dukptBDK128, "0001FFFE", "E21E8C8D347F8561A2BE752DAA85A111"},
		{dukptBDK128, "00020000", "F7AE9025468A25D37B7249CFFED224C8"},
		{dukptBDK128, "FFFF0000", "F6BA59389BD14A9855BE9727E7C52E3C"},
		{dukptBDK256, "00000001", "54AC2B32B145EA4A554CB8BC44B17467063A799856B1CCC2A138D36E8DBF78B3"},
		{dukptBDK256, "00020001", "44110A1102748D4A3AC326F53D8CAC650212590CA7126D54546DDE0F20E89CEE"},
	}
	for _, c := range cases {
		got, err := AESDukptTransactionKey(h2b(t, c.bdk), h2b(t, dukptIKID+c.counter))
		require.NoError(t, err, c.counter)
		assert.Equal(t, c.want, upper(got), c.counter)
	}
}

func TestAESDukptWorkingKey(t *testing.T) {
	cases := []struct {
		name, bdk, counter string
		usage, keyType     uint16
		want               string
	}{
		{"pin 128/1", dukptBDK128, "00000001", DukptUsagePIN, DukptKeyAES128, "AF8CB133A78F8DC2D1359F18527593FB"},
		{"pin 128/2", dukptBDK128, "00000002", DukptUsagePIN, DukptKeyAES128, "D30BDC73EC9714B000BEC66BDB7B6D09"},
		{"pin 128/3", dukptBDK128, "00000003", DukptUsagePIN, DukptKeyAES128, "7D69F01F3B45449F62C7816ECE723268"},
		{"mac 128/1", dukptBDK128, "00000001", DukptUsageMACGenerate, DukptKeyAES128, "A2DC23DE6FDE0824A2BC321E08E4B8B7"},
		{"mac 128/2", dukptBDK128, "00000002", DukptUsageMACGenerate, DukptKeyAES128, "484C3B06E8562704528CD5B46FB12FB6"},
		{"data 128/1", dukptBDK128, "00000001", DukptUsageDataEncrypt, DukptKeyAES128, "A35C412EFD41FDB98B69797C02DCD08F"},
		{"data 128/3", dukptBDK128, "00000003", DukptUsageDataEncrypt, DukptKeyAES128, "EF17F6AB45B4820C93A3DCB21BC491AD"},
		{"pin 256->128", dukptBDK256, "00000001", DukptUsagePIN, DukptKeyAES128, "09C9C432966811D6B2C3336BAC1B1202"},
		{"pin 256", dukptBDK256, "00000001", DukptUsagePIN, DukptKeyAES256, "8C1AB7BEE973829E30242E0BBBDD4946D540C98FC1B5BDCF94790001A23FD502"},
		{"mac 256", dukptBDK256, "00000002", DukptUsageMACGenerate, DukptKeyAES256, "4417356219B2F93CE3F2671623DDCAB58A8B85AD80662A8D628024000956D426"},
		{"data 256", dukptBDK256, "00000003", DukptUsageDataEncrypt, DukptKeyAES256, "8E70D5DF53F48ED2F2A0B54FC4F45C844579BE96F6F161222CDD50193E2F737F"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := AESDukptWorkingKey(h2b(t, c.bdk), h2b(t, dukptIKID+c.counter), c.usage, c.keyType)
			require.NoError(t, err)
			assert.Equal(t, c.want, upper(got))
		})
	}
}

func TestAESDukptErrors(t *testing.T) {
	bdk := h2b(t, dukptBDK128)
	_, err := AESDukptTransactionKey(bdk, h2b(t, dukptIKID+"0000"))
	assert.ErrorIs(t, err, ErrDukptKSN, "short KSN")
	_, err = AESDukptTransactionKey(bdk, h2b(t, dukptIKID+"00000000"))
	assert.ErrorIs(t, err, ErrDukptKSN, "zero counter")
	_, err = AESDukptTransactionKey(bdk, h2b(t, dukptIKID+"0001FFFF"))
	assert.ErrorIs(t, err, ErrDukptKSN, "17 bits set")
	_, err = AESDukptTransactionKey(bdk[:8], h2b(t, dukptIKID+"00000001"))
	assert.Error(t, err, "8-byte BDK")
	_, err = AESDukptInitialKey(bdk, []byte{1, 2})
	assert.ErrorIs(t, err, ErrDukptKSN)
	_, err = AESDukptWorkingKey(bdk, h2b(t, dukptIKID+"00000001"), DukptUsagePIN, DukptKeyAES256)
	assert.Error(t, err, "working key stronger than BDK")
	_, err = aesDukptDerive(bdk, DukptUsagePIN, 0x0009, make([]byte, 8))
	assert.Error(t, err, "unknown key type")
	_, err = AESDukptKeyType(make([]byte, 8))
	assert.Error(t, err)
	kt, err := AESDukptKeyType(make([]byte, 24))
	require.NoError(t, err)
	assert.Equal(t, DukptKeyAES192, kt)
	assert.Equal(t, 192, dukptKeyBits(DukptKey3TDEA))
}
