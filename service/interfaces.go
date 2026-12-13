// Package service implements the HSM business logic: parsing command fields,
// performing the cryptography and building response data.
package service

import (
	"context"

	"github.com/3dev/thalesSimulator/model"
)

// LMKProvider encrypts and decrypts keys under a Local Master Key set.
// It is defined here, next to its consumer, so it can be mocked in tests.
type LMKProvider interface {
	// Encrypt encrypts a clear key for a key type using a key scheme tag (Z, U, T, X, Y).
	// The key type selects the LMK pair and variant; the clear key length must
	// match the scheme (8, 16 or 24 bytes).
	Encrypt(kt model.KeyType, clear []byte, scheme byte) ([]byte, error)
	// Decrypt reverses Encrypt.
	Decrypt(kt model.KeyType, enc []byte, scheme byte) ([]byte, error)
	// EncryptData encrypts data of any length that is a multiple of 8 bytes
	// under the LMK pair and variant of a key type, with 3DES-CBC and a zero
	// IV. It protects material that is not a DES key, such as RSA private
	// keys.
	EncryptData(kt model.KeyType, data []byte) ([]byte, error)
	// DecryptData reverses EncryptData.
	DecryptData(kt model.KeyType, data []byte) ([]byte, error)
	// MAC returns the ISO 9797-1 algorithm 3 (X9.19) MAC of data, zero
	// padded, under the LMK pair and variant of a key type.
	MAC(kt model.KeyType, data []byte) ([]byte, error)
	// CheckValue returns the 16-character LMK check value reported by NC.
	CheckValue() string
}

// CommandService is the interface the API layer uses to execute a host command.
type CommandService interface {
	// Handle executes the command identified by code with the given body (the
	// bytes after the command code, without header or trailer).
	// It never returns a Go error: failures are reported as an HSM error
	// code in the response.
	Handle(ctx context.Context, code string, body []byte) model.Response
	// Supported reports whether a command code is implemented.
	Supported(code string) bool
}
