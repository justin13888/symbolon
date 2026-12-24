package server

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justin13888/symbolon/internal/store"
	"github.com/justin13888/symbolon/internal/testkit"
)

// Each proof is written down, on the one connection that sign-ins and blocks need too. Someone who holds a token can send as many
// as they like.
func TestFloodOfProofsHoldsNobodyUp(t *testing.T) {
	s, b, session := signedIn(t)
	ben := testkit.Accounts()[1]
	ben.Apps = map[string][]string{"tablet": {}}
	if err := s.store.SetAccount(t.Context(), ben, store.Line{ID: "ben", Created: time.Now().UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	other, benKey := s.member(t, "ben@example.com")
	_, benSession := other.signIn(testkit.Issuer, benKey)

	tokens := func(b *browser, session string, key ed25519.PrivateKey) (access, refresh string) {
		code := b.open(b.begin("client_id", "tablet", "redirect_uri", phone[3]), session)
		_, got := s.call(t, "/oauth/token", []string{prove(t, key, "POST", "/oauth/token")},
			"client_id", "tablet", "grant_type", "authorization_code", "code", code, "redirect_uri", phone[3], "code_verifier", verifier)
		access, _ = got["access_token"].(string)
		refresh, _ = got["refresh_token"].(string)
		return access, refresh
	}
	send := func(r *http.Request, key ed25519.PrivateKey, changes ...any) int {
		r.Header.Set("DPoP", prove(t, key, r.Method, r.URL.Path, changes...))
		response, _ := s.RoundTrip(r)
		return response.StatusCode
	}
	userinfo := func(token string, key ed25519.PrivateKey) int {
		r := httptest.NewRequest(http.MethodGet, testkit.Issuer+"/userinfo", nil)
		r.Header.Set("Authorization", "DPoP "+token)
		return send(r, key, "ath", ath(token))
	}
	renew := func(token string, key ed25519.PrivateKey) int {
		form := url.Values{"client_id": {"tablet"}, "grant_type": {"refresh_token"}, "refresh_token": {token}}
		r := httptest.NewRequest(http.MethodPost, testkit.Issuer+"/oauth/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return send(r, key)
	}

	mine, bens := key(), key()
	access, refresh := tokens(b, session, mine)
	benAccess, _ := tokens(other, benSession, bens)
	for name, flood := range map[string]func() int{
		"userinfo": func() int { return userinfo(access, mine) },
		"renewing": func() int { return renew(refresh, mine) },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			var flooding sync.WaitGroup
			var served, refused atomic.Int64
			for range 200 {
				flooding.Go(func() {
					for ctx.Err() == nil {
						switch status := flood(); status {
						case http.StatusOK:
							served.Add(1)
						case http.StatusTooManyRequests:
							refused.Add(1)
						default:
							t.Errorf("the flood got %d", status)
							return
						}
					}
				})
			}
			defer flooding.Wait()
			defer stop()
			time.Sleep(200 * time.Millisecond)
			soon := func(what string, do func()) {
				t.Helper()
				began := time.Now()
				do()
				took := time.Since(began)
				t.Logf("%s took %v", what, took.Round(time.Millisecond))
				if took > 5*time.Second {
					t.Errorf("%s took %v", what, took)
				}
			}
			for range 3 {
				soon("signing in", func() { s.ledger(t, b, session) })
				soon("blocking someone", func() {
					if err := s.store.Block(t.Context(), "3"); err != nil {
						t.Error(err)
					}
				})
				soon("another person's token", func() {
					if status := userinfo(benAccess, bens); status != http.StatusOK {
						t.Errorf("another person got %d", status)
					}
				})
			}
			if served.Load() == 0 || refused.Load() == 0 {
				t.Errorf("served %d and refused %d", served.Load(), refused.Load())
			}
		})
	}
}
