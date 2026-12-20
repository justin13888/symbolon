package recovery

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/hybrid"
)

const portal = "https://account.example.com"

func TestVerify(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	other, _ := hybrid.GenerateKey()
	now := time.Now()
	line, err := Sign(key, portal, AddPasskey, "ada@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(line, ".")
	forged, _ := Sign(other, portal, AddPasskey, "ada@example.com", now)
	altered := parts[0] + "." + encoding.EncodeToString([]byte(`{"email":"eve@example.com"}`)) + "." + parts[2]
	long, _ := json.Marshal(Line{portal, AddPasskey, "ada@example.com", "id", now, now.Add(Lifetime + time.Hour)})
	signature, _ := key.Sign(version, long)
	endless := version + "." + encoding.EncodeToString(long) + "." + encoding.EncodeToString(signature)

	tests := []struct {
		name, audience, text string
		after                time.Duration
		want                 error
	}{
		{"valid", portal, line, 0, nil},
		{"wrapped by a chat app", portal, line[:80] + "\n " + line[80:] + "\n", 0, nil},
		{"last second", portal, line, Lifetime - 2*time.Second, nil},
		{"expired", portal, line, Lifetime, ErrExpired},
		{"from the future", portal, line, -time.Hour, ErrExpired},
		{"lives too long", portal, endless, 0, ErrExpired},
		{"another server", "https://other.example.com", line, 0, ErrAudience},
		{"another key", portal, forged, 0, hybrid.ErrSignature},
		{"altered", portal, altered, 0, hybrid.ErrSignature},
		{"unsigned", portal, parts[0] + "." + parts[1] + ".", 0, hybrid.ErrSignature},
		{"other version", portal, "symbolon-recovery-v0." + parts[1] + "." + parts[2], 0, ErrMalformed},
		{"too long", portal, line + strings.Repeat("A", maxSize), 0, ErrMalformed},
		{"empty", portal, "", 0, ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(key.Public(), tt.audience, tt.text, now.Add(tt.after))
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if err == nil && (got.Email != "ada@example.com" || got.Purpose != AddPasskey) {
				t.Errorf("wrong content: %+v", got)
			}
		})
	}
}

func TestSignRefusesUnknownPurpose(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	if _, err := Sign(key, portal, "admin", "ada@example.com", time.Now()); err == nil {
		t.Error("signed an unknown purpose")
	}
}
