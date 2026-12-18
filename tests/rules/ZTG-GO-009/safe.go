package main

import (
	"crypto/rand"
	"encoding/hex"
)

func newResetToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}
