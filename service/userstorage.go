package service

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// User storage: an in-memory area of 4096 entries (index 000-FFF) that LA
// loads and LE reads. With fixed blocks (setting S, D or T) each entry is a
// block of 16, 32 or 48 hex characters and a load or read covers up to 32
// consecutive blocks. With variable blocks (V) each entry is one item of
// ASCII, binary or hex data, up to 1000 bytes at indexes 000-07F and 100
// bytes above.
//
// Commands reference stored items with 'K' + index: a variant LMK key
// ([scheme] + 'K' + 3H, e.g. UK01A), a PIN block, a decimalisation table, a
// Diebold table and, with variable blocks, a key block ('SK' + 3H). The
// storage is volatile, as on a real HSM, and shared by all LMKs.

const (
	userStorageSize   = 0x1000
	maxBlocksPerCall  = 0x20
	bigEntryLimit     = 0x80 // indexes below this hold up to 1000 bytes
	bigEntryMaxLength = 1000
	entryMaxLength    = 100
	// dieboldChars is the length of a Diebold table: 32 blocks of 16 hex
	// characters, each block encrypted under the LMK.
	dieboldChars = 512
)

// storageEntry is one user storage entry: its data type ('A' ASCII, 'B'
// binary, 'H' or 'K' hex) and data.
type storageEntry struct {
	kind byte
	data []byte
}

// userStorage is the shared user storage area.
type userStorage struct {
	mu      sync.Mutex
	block   byte // 'S', 'D', 'T' or 'V'
	entries map[int]storageEntry
}

func newUserStorage(block byte) *userStorage {
	if block == 0 {
		block = 'S'
	}
	return &userStorage{block: block, entries: map[int]storageEntry{}}
}

// blockChars is the size of a fixed block in hex characters, 0 for variable.
func (u *userStorage) blockChars() int {
	switch u.block {
	case 'D':
		return 32
	case 'T':
		return 48
	case 'V':
		return 0
	}
	return 16
}

// hexAt returns chars hex characters stored from idx: with fixed blocks the
// blocks from idx on, joined (a double-length key in single blocks takes two
// entries); with variable blocks the entry at idx, hex encoded if binary.
// Errors: 21 index out of range, 12 nothing (or too little) stored there.
func (u *userStorage) hexAt(idx, chars int) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var s string
	if bc := u.blockChars(); bc > 0 {
		var b strings.Builder
		for i := idx; b.Len() < chars; i++ {
			if i >= userStorageSize {
				return "", model.Errorf(model.ErrInvalidIndex, "user storage index %03X out of range", i)
			}
			e, ok := u.entries[i]
			if !ok {
				return "", model.Errorf(model.ErrUserStorage, "nothing stored at user storage index %03X", i)
			}
			b.Write(e.data)
		}
		s = b.String()
	} else {
		e, ok := u.entries[idx]
		if !ok {
			return "", model.Errorf(model.ErrUserStorage, "nothing stored at user storage index %03X", idx)
		}
		s = string(e.data)
		if e.kind == 'B' {
			s = upperHex(e.data)
		}
	}
	if len(s) < chars {
		return "", model.Errorf(model.ErrUserStorage, "user storage index %03X holds %d characters, need %d", idx, len(s), chars)
	}
	return strings.ToUpper(s[:chars]), nil
}

// textAt returns the item at idx as text, for a key block reference. Only
// variable blocks hold key blocks; hex data is decoded to its characters.
func (u *userStorage) textAt(idx int) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.block != 'V' {
		return "", model.Errorf(model.ErrUserStorage, "key block references need variable user storage blocks")
	}
	e, ok := u.entries[idx]
	if !ok {
		return "", model.Errorf(model.ErrUserStorage, "nothing stored at user storage index %03X", idx)
	}
	if e.kind == 'H' || e.kind == 'K' {
		b, err := hex.DecodeString(string(e.data))
		if err != nil {
			return "", model.Errorf(model.ErrUserStorage, "user storage index %03X does not hold hex data", idx)
		}
		return string(b), nil
	}
	return string(e.data), nil
}

// readIndex reads a 3H user storage index.
func readIndex(r *fieldReader) (int, error) {
	idx, err := r.readHexInt(3)
	if err != nil {
		return 0, model.Wrap(model.ErrInvalidIndex, err)
	}
	return idx, nil
}

// readStoredHex reads 'K' + 3H and returns chars hex characters from that
// index. The caller has checked that the field starts with 'K'.
func readStoredHex(r *fieldReader, chars int) (string, error) {
	r.pos++
	idx, err := readIndex(r)
	if err != nil {
		return "", err
	}
	if r.storage == nil {
		return "", model.Errorf(model.ErrUserStorage, "no user storage")
	}
	return r.storage.hexAt(idx, chars)
}

// registerUserStorage installs LA, LE and LC.
func (h *HSM) registerUserStorage() {
	h.handlers["LA"] = h.loadUserStorage
	h.handlers["LE"] = h.readUserStorage
	h.handlers["LC"] = h.verifyDieboldTable
}

// loadUserStorage: LA. Fixed blocks: 'K', index 3H, block count 2H
// ('00'-'20'), then the blocks (16, 32 or 48H each). Variable blocks: data
// type 1A ('A' ASCII, 'B' binary, 'H' or 'K' hex), index 3H, length 4N,
// data. Errors: 21 index range, 15 malformed data or a length over the
// entry's limit.
func (h *HSM) loadUserStorage(_ context.Context, r *fieldReader) (model.Response, error) {
	u := h.storage
	if bc := u.blockChars(); bc > 0 {
		if !r.accept('K') {
			return model.Response{}, inputErr("index flag must be K")
		}
		idx, err := readIndex(r)
		if err != nil {
			return model.Response{}, err
		}
		n, err := r.readHexInt(2)
		if err != nil {
			return model.Response{}, err
		}
		if n > maxBlocksPerCall {
			return model.Response{}, inputErr("block count %d over %d", n, maxBlocksPerCall)
		}
		if idx+n > userStorageSize {
			return model.Response{}, model.Errorf(model.ErrInvalidIndex, "blocks %03X+%d pass the end of user storage", idx, n)
		}
		blocks := make([]string, n)
		for i := range blocks {
			if blocks[i], err = r.readHex(bc); err != nil {
				return model.Response{}, err
			}
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		for i, b := range blocks {
			u.entries[idx+i] = storageEntry{kind: 'H', data: []byte(strings.ToUpper(b))}
		}
		return ok()
	}
	kind, err := r.readString(1)
	if err != nil {
		return model.Response{}, err
	}
	if !strings.Contains("ABHK", kind) {
		return model.Response{}, inputErr("data type %q", kind)
	}
	idx, err := readIndex(r)
	if err != nil {
		return model.Response{}, err
	}
	s, err := r.readDigits(4)
	if err != nil {
		return model.Response{}, err
	}
	n := atoi(s)
	if limit := entryLimit(idx); n > limit {
		return model.Response{}, inputErr("data length %d over %d at index %03X", n, limit, idx)
	}
	data, err := r.readN(n)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if (kind == "H" || kind == "K") && !isHex(string(data)) {
		return model.Response{}, inputErr("hex data is not hex")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.entries[idx] = storageEntry{kind: kind[0], data: append([]byte(nil), data...)}
	return ok()
}

// entryLimit is the most bytes a variable entry at idx holds.
func entryLimit(idx int) int {
	if idx < bigEntryLimit {
		return bigEntryMaxLength
	}
	return entryMaxLength
}

// readUserStorage: LE. Fields: 'K', index 3H, and with fixed blocks a block
// count 2H. Response: the blocks; or, with variable blocks, the data type
// 1A, length 4N and data. Errors: 12 nothing stored, 21 index range.
func (h *HSM) readUserStorage(_ context.Context, r *fieldReader) (model.Response, error) {
	u := h.storage
	if !r.accept('K') {
		return model.Response{}, inputErr("index flag must be K")
	}
	idx, err := readIndex(r)
	if err != nil {
		return model.Response{}, err
	}
	if bc := u.blockChars(); bc > 0 {
		n, err := r.readHexInt(2)
		if err != nil {
			return model.Response{}, err
		}
		if n > maxBlocksPerCall {
			return model.Response{}, inputErr("block count %d over %d", n, maxBlocksPerCall)
		}
		if idx+n > userStorageSize {
			return model.Response{}, model.Errorf(model.ErrInvalidIndex, "blocks %03X+%d pass the end of user storage", idx, n)
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		if n == 0 {
			return ok()
		}
		data, err := u.hexAt(idx, n*bc)
		if err != nil {
			return model.Response{}, err
		}
		return ok(data)
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	e, found := u.entries[idx]
	if !found {
		return model.Response{}, model.Errorf(model.ErrUserStorage, "nothing stored at user storage index %03X", idx)
	}
	return ok(string(e.kind), fmt.Sprintf("%04d", len(e.data)), string(e.data))
}

// verifyDieboldTable: LC. Fields: 'K', index 3H, [% LMK ID]. The Diebold
// table at the index must be 512 hex characters (32 blocks) that each
// decrypt under LMK pair 14-15 variant 0. Errors: 12 nothing stored, 21
// index range.
func (h *HSM) verifyDieboldTable(_ context.Context, r *fieldReader) (model.Response, error) {
	if !r.accept('K') {
		return model.Response{}, inputErr("index flag must be K")
	}
	idx, err := readIndex(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if _, err := h.dieboldTable(idx); err != nil {
		return model.Response{}, err
	}
	return ok()
}

// dieboldTable reads and decrypts the Diebold table at idx: 32 blocks of 8
// bytes, each encrypted under LMK pair 14-15 variant 0 like a single-length
// key, giving a 256-byte table.
func (h *HSM) dieboldTable(idx int) ([]byte, error) {
	s, err := h.storage.hexAt(idx, dieboldChars)
	if err != nil {
		return nil, err
	}
	enc, err := hexBytes(s)
	if err != nil {
		return nil, model.Errorf(model.ErrUserStorage, "Diebold table at %03X is not hex", idx)
	}
	table := make([]byte, 0, len(enc))
	for i := 0; i < len(enc); i += 8 {
		b, err := h.lmk.Decrypt(model.KeyTPK, enc[i:i+8], crypto.SchemeZ)
		if err != nil {
			return nil, internal(err)
		}
		table = append(table, b...)
	}
	return table, nil
}
