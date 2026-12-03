package utils

import (
	"testing"
	"time"
)

func TestCheckPasswordHash(t *testing.T) {
	bcryptHash, err := HashPassword("right")
	if err != nil {
		t.Fatal(err)
	}
	legacy := GetSHA256Hash("right")

	cases := []struct {
		name, password, stored string
		want                   bool
	}{
		{"bcrypt match", "right", bcryptHash, true},
		{"bcrypt mismatch", "wrong", bcryptHash, false},
		{"legacy match", "right", legacy, true},
		{"legacy mismatch", "wrong", legacy, false},
		{"empty stored hash", "right", "", false},
		{"signup placeholder", "<PASSWORD>", "<PASSWORD>", false},
	}
	for _, c := range cases {
		if got := CheckPasswordHash(c.password, c.stored); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// Every kind of stored value must cost about as much as a real bcrypt check;
// otherwise response time reveals which accounts exist and what hash they have.
func TestCheckPasswordHashTimingIsUniform(t *testing.T) {
	bcryptHash, _ := HashPassword("right")
	DummyPasswordHash() // warm up the lazily generated dummy hash

	timeOf := func(stored string) time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			CheckPasswordHash("wrong", stored)
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}

	reference := timeOf(bcryptHash)
	for name, stored := range map[string]string{
		"legacy SHA-256": GetSHA256Hash("right"),
		"placeholder":    "<PASSWORD>",
		"empty":          "",
	} {
		if d := timeOf(stored); d < reference/2 {
			t.Errorf("%s took %v, bcrypt takes %v: timing reveals the hash type", name, d, reference)
		}
	}
}
