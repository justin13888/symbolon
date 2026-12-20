package line

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

const portal = "https://account.example.com"

func TestVerify(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	other, _ := hybrid.GenerateKey()
	now := time.Now()
	ada := Line{Audience: portal, Purpose: AddPasskey, Who: "ada@example.com"}
	line, err := Sign(key, ada, now, AddPasskey.Lifetime())
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(line, ".")
	forged, _ := Sign(other, ada, now, AddPasskey.Lifetime())
	altered := parts[0] + "." + encoding.EncodeToString([]byte(`{"who":"eve@example.com"}`)) + "." + parts[2]
	long, _ := json.Marshal(Line{Audience: portal, Purpose: AddPasskey, Who: "ada@example.com", ID: "id", Created: now, Expires: now.Add(MaxLifetime + time.Second)})
	signature, _ := key.Sign(version, long)
	endless := version + "." + encoding.EncodeToString(long) + "." + encoding.EncodeToString(signature)

	tests := []struct {
		name, audience, text string
		after                time.Duration
		want                 error
	}{
		{"valid", portal, line, 0, nil},
		{"wrapped by a chat app", portal, line[:80] + "\n " + line[80:] + "\n", 0, nil},
		{"last second", portal, line, 5*time.Minute - 2*time.Second, nil},
		{"expired", portal, line, 5 * time.Minute, ErrExpired},
		{"from the future", portal, line, -7 * time.Second, ErrExpired},
		{"from a clock slightly ahead", portal, line, -3 * time.Second, nil},
		{"lives too long", portal, endless, 0, ErrExpired},
		{"another server", "https://other.example.com", line, 0, ErrAudience},
		{"another key", portal, forged, 0, hybrid.ErrSignature},
		{"altered", portal, altered, 0, hybrid.ErrSignature},
		{"unsigned", portal, parts[0] + "." + parts[1] + ".", 0, hybrid.ErrSignature},
		{"other version", portal, "symbolon-line-v0." + parts[1] + "." + parts[2], 0, ErrMalformed},
		{"too long", portal, line + strings.Repeat("A", maxSize), 0, ErrMalformed},
		{"empty", portal, "", 0, ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(key.Public(), tt.audience, tt.text, now.Add(tt.after))
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if err == nil && (got.Who != "ada@example.com" || got.Purpose != AddPasskey) {
				t.Errorf("wrong content: %+v", got)
			}
		})
	}
}

func TestSignRefuses(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	good := accounts.Account{ID: "1", Username: "ada", Name: "Ada", Email: "ada@example.com"}
	if _, err := Sign(key, Line{Audience: portal, Purpose: SetAccount, Account: &good}, time.Now(), time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, lifetime := range []time.Duration{0, -time.Hour, MaxLifetime + time.Second} {
		if _, err := Sign(key, Line{Audience: portal, Purpose: Unblock, Who: "ada"}, time.Now(), lifetime); err == nil {
			t.Errorf("signed a line for %s", lifetime)
		}
	}
	for name, l := range map[string]Line{
		"an unknown purpose":   {Audience: portal, Purpose: "admin", Who: "ada"},
		"no portal":            {Purpose: Unblock, Who: "ada"},
		"nobody":               {Audience: portal, Purpose: Unblock},
		"no account":           {Audience: portal, Purpose: SetAccount},
		"two things at once":   {Audience: portal, Purpose: Unblock, Who: "ada", Account: &good},
		"an incomplete person": {Audience: portal, Purpose: SetAccount, Account: &accounts.Account{ID: "1", Username: "ada", Name: "Ada"}},
	} {
		if _, err := Sign(key, l, time.Now(), time.Minute); err == nil {
			t.Errorf("signed %s", name)
		}
	}
}
