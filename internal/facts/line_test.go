package facts

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/accounts"
	"github.com/justin13888/symbolon/internal/hybrid"
)

const domain = "example.com"

func TestVerify(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	other, _ := hybrid.GenerateKey()
	now := time.Now()
	l, err := Sign(key, Line{Audience: domain, Purpose: RemoveAccount, Who: "ada"}, now, 0, MaxLifetime)
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := Sign(other, Line{Audience: domain, Purpose: RemoveAccount, Who: "ada"}, now, 0, MaxLifetime)
	parts := strings.Split(l.Text, ".")
	raw := func(content string) string { // signed, but by something that doesn't check
		signature, _ := key.Sign(version, []byte(content))
		return version + "." + encoding.EncodeToString([]byte(content)) + "." + encoding.EncodeToString(signature)
	}
	later := func(key *hybrid.PrivateKey, version string) string {
		signature, _ := key.Sign(version, []byte("{}"))
		return version + "." + encoding.EncodeToString([]byte("{}")) + "." + encoding.EncodeToString(signature)
	}
	for _, tt := range []struct {
		name, audience, text string
		want                 error
	}{
		{"valid", domain, l.Text, nil},
		{"wrapped by a chat app", domain, l.Text[:80] + "\n " + l.Text[80:] + "\n", nil},
		{"another deployment", "example.org", l.Text, ErrAudience},
		{"another key", domain, forged.Text, hybrid.ErrSignature},
		{"altered", domain, parts[0] + "." + encoding.EncodeToString([]byte(`{"who":"eve"}`)) + "." + parts[2], hybrid.ErrSignature},
		{"unsigned", domain, parts[0] + "." + parts[1] + ".", ErrMalformed},
		{"an older version", domain, "symbolon-line-v1." + parts[1] + "." + parts[2], ErrMalformed},
		{"empty", domain, "", ErrMalformed},
		{"a later version", domain, later(key, "symbolon-line-v4"), ErrLater},
		{"one much later", domain, later(key, "symbolon-line-v120"), ErrLater},
		{"a later version by another key", domain, later(other, "symbolon-line-v4"), ErrLaterUnsigned},
		{"our signature with a later version", domain, "symbolon-line-v4." + parts[1] + "." + parts[2], ErrLaterUnsigned},
		{"a later version in another scheme", domain, "symbolon-line-v4.AAAA.AAAA", ErrLaterUnsigned},
		{"a later version in another form", domain, "symbolon-line-v4.?", ErrLaterUnsigned},
		{"a later version in no form", domain, "symbolon-line-v4", ErrLaterUnsigned},
		{"no version", domain, later(key, "symbolon-line-v"), ErrMalformed},
		{"a version with a sign", domain, later(key, "symbolon-line-v+3"), ErrMalformed},
		{"a version with a zero", domain, later(key, "symbolon-line-v03"), ErrMalformed},
		{"no ID", domain, raw(`{"audience":"example.com","purpose":"remove-account","who":"ada","time":5}`), ErrMalformed},
		{"no time", domain, raw(`{"audience":"example.com","purpose":"remove-account","who":"ada","id":"x"}`), ErrMalformed},
		{"two things", domain, raw(`{"audience":"example.com","purpose":"unblock","who":"ada","id":"x","time":5,"lifts":["b"],"replace":true}`), ErrMalformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(key.Public(), tt.audience, tt.text)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if errors.Is(err, ErrLater) != errors.Is(tt.want, ErrLater) || errors.Is(err, ErrLaterUnsigned) != errors.Is(tt.want, ErrLaterUnsigned) {
				t.Errorf("got %v, want no more than %v", err, tt.want)
			}
			if err == nil && (got.Who != "ada" || got.ID != l.ID || got.Text != l.Text) {
				t.Errorf("wrong content: %+v", got)
			}
		})
	}
}

// What restricts a machine goes in a line that 0.6 refuses, also in a baseline. In one that it would take, it counts for nobody.
func TestRestrictionsTakeANewerLine(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	_, secret := accounts.NewSecret(time.Now().Add(time.Hour))
	plain := accounts.Account{ID: "3", Username: "backup", Name: "Backup", Machine: true, Secrets: []accounts.Secret{secret}}
	from, at := plain, plain
	from.From = []string{accounts.Anywhere}
	secret.Servers = []string{"auth.example.com"}
	at.Secrets = []accounts.Secret{secret}
	for name, tt := range map[string]struct {
		account accounts.Account
		format  string
	}{"neither": {plain, version}, "where it calls from": {from, Restricted}, "where a secret works": {at, Restricted}} {
		for _, l := range []Line{{Purpose: SetAccount, Account: &tt.account}, {Purpose: Baseline, Baseline: &List{Accounts: []accounts.Account{tt.account}}}} {
			l.Audience = domain
			signed, err := Sign(key, l, time.Now(), 0, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			format, rest, _ := strings.Cut(signed.Text, ".")
			got, err := Verify(key.Public(), domain, signed.Text)
			if format != tt.format || err != nil || got.Content() != signed.Content() || len(Needs(*got)) != strings.Count(format, "3") {
				t.Errorf("%s, %s: a line of %s: %+v, %v", name, l.Purpose, format, got, err)
			}
			if read, err := Read(signed.Text); err != nil || read.Content() != signed.Content() {
				t.Errorf("%s, %s: read again: %v", name, l.Purpose, err)
			}
			if format == version {
				continue
			}
			content, _, _ := strings.Cut(rest, ".")
			payload, _ := encoding.DecodeString(content)
			signature, _ := key.Sign(version, payload)
			for _, second := range []string{encoding.EncodeToString(signature), rest[len(content)+1:]} {
				if got, err := Verify(key.Public(), domain, version+"."+content+"."+second); err == nil {
					t.Errorf("%s, %s: in an older line it counts: %+v", name, l.Purpose, got)
				}
			}
		}
	}
}

// TestUsable is rule 10: a person has 30 minutes, whatever the line says.
func TestUsable(t *testing.T) {
	now := time.Now()
	for left, ok := range map[time.Duration]bool{
		time.Second: true, MaxLifetime + Skew: true, 0: false, -time.Second: false, MaxLifetime + 2*Skew: false,
	} {
		l := Line{Expires: now.Add(left).UnixMilli()}
		if err := l.Usable(time.UnixMilli(now.UnixMilli())); (err == nil) != ok {
			t.Errorf("%s left: %v", left, err)
		}
	}
}

// TestSignComesAfter is rule 2's clock: a line comes after what's there even if the clock is slow.
func TestSignComesAfter(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	now := time.Now()
	after := now.Add(time.Hour).UnixMilli()
	l, err := Sign(key, Line{Audience: domain, Purpose: RemoveAccount, Who: "ada"}, now, after, time.Minute)
	if err != nil || l.Time <= after || l.Usable(now) != nil {
		t.Errorf("got %+v, %v", l, err)
	}
}

func TestSignRefuses(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	ada := person("ada", false)
	strange := passkey("ada", "k1")
	strange.ID = []byte("k2")
	for name, l := range map[string]Line{
		"an unknown purpose":              {Purpose: "admin", Who: "ada"},
		"nobody":                          {Purpose: RemoveAccount},
		"no account":                      {Purpose: SetAccount},
		"two things at once":              {Purpose: RemoveAccount, Who: "ada", Account: ada},
		"an incomplete person":            {Purpose: SetAccount, Account: &accounts.Account{ID: "1", Username: "ada", Name: "Ada"}},
		"nothing to lift":                 {Purpose: Unblock, Who: "ada"},
		"a block lifted by a new passkey": {Purpose: AddPasskey, Who: "ada", Passkey: passkey("ada", "k1"), Lifts: []string{"b"}},
		"someone else's passkey":          {Purpose: AddPasskey, Who: "ada", Passkey: passkey("eve", "k1")},
		"a passkey with another's ID":     {Purpose: AddPasskey, Who: "ada", Passkey: strange},
		"a list with someone twice":       {Purpose: Baseline, Baseline: &List{Accounts: []accounts.Account{*ada, *ada}}},
		"a list with a passkey twice":     {Purpose: Baseline, Baseline: &List{Accounts: []accounts.Account{*ada}, Passkeys: []Passkey{*passkey("ada", "k1"), *passkey("ada", "k1")}}},
		"a list with nobody's passkey":    {Purpose: Baseline, Baseline: &List{Accounts: []accounts.Account{*ada}, Passkeys: []Passkey{*passkey("eve", "k1")}}},
	} {
		l.Audience = domain
		if _, err := Sign(key, l, time.Now(), 0, time.Minute); err == nil {
			t.Errorf("signed %s", name)
		}
	}
	good := Line{Audience: domain, Purpose: RemoveAccount, Who: "ada"}
	for _, lifetime := range []time.Duration{0, -time.Hour, MaxLifetime + time.Second} {
		if _, err := Sign(key, good, time.Now(), 0, lifetime); err == nil {
			t.Errorf("signed a line for %s", lifetime)
		}
	}
	good.Audience = ""
	if _, err := Sign(key, good, time.Now(), 0, time.Minute); err == nil {
		t.Error("signed a line for no deployment")
	}
}

// TestLineSurvives has every purpose come back from its text as it was.
func TestLineSurvives(t *testing.T) {
	key, _ := hybrid.GenerateKey()
	for _, l := range []Line{
		set(1, person("ada", true)), remove(1, "ada"), add(1, "ada", "k1"), startOver(1, "ada", "k1", "b1"), unblock(1, "ada", "b1"),
		baseline(1, []accounts.Account{*person("ada", true)}, *passkey("ada", "k1")),
		{Purpose: Invite, Who: "ada@example.com", Replace: true},
	} {
		l.Audience = domain
		signed, err := Sign(key, l, time.Now(), 0, time.Minute)
		if err != nil {
			t.Errorf("%s: %v", l.Purpose, err)
			continue
		}
		got, err := Verify(key.Public(), domain, signed.Text)
		if err != nil {
			t.Errorf("%s: %v", l.Purpose, err)
			continue
		}
		a, _ := json.Marshal(signed)
		b, _ := json.Marshal(got)
		if string(a) != string(b) {
			t.Errorf("%s: got %s, want %s", l.Purpose, b, a)
		}
	}
}

// Every server keeps an unblock for ever, so it can't name just anything.
func TestNamesInALineAreBounded(t *testing.T) {
	for name, ids := range map[string][]string{"a long one": {strings.Repeat("x", maxLabel+1)}, "an empty one": {""}, "many": slices.Repeat([]string{"x"}, maxLabels+1)} {
		if (&Line{Purpose: Unblock, Who: "ada", Lifts: ids}).Check() == nil || (&Line{Purpose: Baseline, Baseline: &List{Waits: ids}}).Check() == nil {
			t.Error(name)
		}
	}
	if err := (&Line{Purpose: Unblock, Who: "ada", Lifts: []string{"x"}}).Check(); err != nil {
		t.Error(err)
	}
}
