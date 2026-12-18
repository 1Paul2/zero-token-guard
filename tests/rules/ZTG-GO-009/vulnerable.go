package main

import (
	"fmt"
	"math/rand"
)

func newResetToken() string {
	return fmt.Sprintf("%x", rand.Int63())
}
