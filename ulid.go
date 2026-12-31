package auth

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewULID returns a 26-character Crockford base32 ULID, the ID format of the
// Entity v3 system tables.
func NewULID() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixMilli())<<16)
	_, _ = rand.Read(b[6:])
	out := make([]byte, 26)
	// 128 bits encoded as 26 base32 characters, most significant first.
	var acc uint32
	var bits uint
	i := 25
	for j := 15; j >= 0; j-- {
		acc |= uint32(b[j]) << bits
		bits += 8
		for bits >= 5 {
			out[i] = crockford[acc&31]
			i--
			acc >>= 5
			bits -= 5
		}
	}
	if i >= 0 {
		out[i] = crockford[acc&31]
	}
	return string(out)
}
