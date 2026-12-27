package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/justin13888/symbolon/internal/facts"
	"github.com/justin13888/symbolon/internal/testkit"
)

// suite is where the OpenID Foundation's conformance suite answers, through a TLS proxy that this test runs.
const suite = "https://localhost:8443"

// outside reaches the suite as its own pages do.
var outside = &http.Client{
	Timeout:   time.Minute,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

// TestConformance runs the suite's plans against this server, in the containers that "mise run conformance" starts.
func TestConformance(t *testing.T) {
	if os.Getenv("TEST_ISSUER") == "" {
		t.Skip("mise run conformance runs it")
	}
	s := start(t)
	basic, strict := s.suiteApps(t)
	serveSuite(t, s.Public)
	awaitSuite(t)
	var r report
	r.plan(t, s, "fapi2-security-profile-final-test-plan", strict, fields{
		"client_auth_type": "private_key_jwt", "sender_constrain": "dpop", "openid": "openid_connect", "fapi_profile": "plain_fapi",
	})
	r.plan(t, s, "oidcc-basic-certification-test-plan", basic, fields{"server_metadata": "discovery", "client_registration": "static_client"})
	r.plan(t, s, "oidcc-config-certification-test-plan", basic, nil)
	r.write(t)
}

// awaitSuite returns once the suite answers, which takes it a few seconds.
func awaitSuite(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if response, err := outside.Get(suite + "/api/runner/available"); err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
	}
	t.Fatal("the suite doesn't answer")
}

// report is what a run found: a line for each module, the same in each run that finds the same, and a table that counts them.
type report struct{ modules, table, version string }

// outcomes are the columns of the table after the first two. What isn't one of them counts as the last.
var outcomes = []string{"PASSED", "WARNING", "SKIPPED", "REVIEW", "FAILED"}

// write saves the report in the directory RESULTS.
func (r *report) write(t *testing.T) {
	t.Helper()
	if r.version == "" {
		t.Fatal("no module has that name")
	}
	table := fmt.Sprintf("Suite v%s on %s, %s.\n\n", r.version, os.Getenv("COMMIT"), time.Now().UTC().Format(time.DateOnly)) +
		"| Plan | Modules | Passed | Warnings | Skipped | For review | Failed |\n| --- | --- | --- | --- | --- | --- | --- |\n" + r.table
	for name, text := range map[string]string{"results.txt": r.modules, "table.md": table} {
		if err := os.WriteFile(filepath.Join(os.Getenv("RESULTS"), name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// suiteApps adds the suite's apps, and returns what it must know of them: two like "notes", and two like "ledger".
func (s *site) suiteApps(t *testing.T) (basic, strict fields) {
	t.Helper()
	ada := testkit.Accounts()[0]
	about := func(plan, like string, tell func(id string) fields) fields {
		about := fields{
			"alias": plan, "description": "symbolon", "resource": fields{"resourceUrl": testkit.Issuer + "/userinfo"},
			"server": fields{"discoveryUrl": testkit.Issuer + "/.well-known/openid-configuration", "login_hint": ada.Email},
		}
		for _, client := range []string{"client", "client2"} {
			app := *s.config.App(like)
			app.ID = plan + "-" + client
			app.RedirectURIs = []string{suite + "/test/a/" + plan + "/callback", suite + "/test/a/" + plan + "/callback?dummy1=lorem&dummy2=ipsum"}
			s.config.Apps, ada.Apps[app.ID] = append(s.config.Apps, &app), []string{}
			about[client] = tell(app.ID)
		}
		return about
	}
	basic = about("basic", "notes", func(id string) fields {
		s.config.App(id).LegacyWithoutPKCE = true
		return fields{"client_id": id, "client_secret": testkit.Secret}
	})
	basic["client_secret_post"] = basic["client"]
	strict = about("fapi", "ledger", func(id string) fields {
		private := key()
		s.config.App(id).Keys = []ed25519.PublicKey{private.Public().(ed25519.PublicKey)}
		return fields{
			"client_id": id, "scope": "openid profile email offline_access", "dpop_signing_alg": "EdDSA",
			"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: private, KeyID: id, Algorithm: "EdDSA", Use: "sig"}}},
		}
	})
	s.use(t, facts.Line{Purpose: facts.SetAccount, Account: &ada})
	return basic, strict
}

// serveSuite answers for symbolon at the issuer's port, and for the suite at its own, with TLS as FAPI wants it.
func serveSuite(t *testing.T, symbolon http.Handler) {
	t.Helper()
	private, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost", "auth.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(&url.URL{Scheme: "http", Host: "127.0.0.1:8080"})
		r.SetXForwarded()
		r.Out.Host = "localhost"
		for name, value := range map[string]string{
			"X-Forwarded-Host": "localhost", "X-Forwarded-Port": "8443", "X-Ssl-Protocol": "TLSv1.3", "X-Ssl-Cipher": "TLS_AES_128_GCM_SHA256",
		} {
			r.Out.Header.Set(name, value)
		}
	}}
	issuer, _ := url.Parse(testkit.Issuer)
	for port, handler := range map[string]http.Handler{issuer.Port(): symbolon, "8443": proxy} {
		listener, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: handler, MaxHeaderBytes: 32 << 10, TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		}}
		go func() { _ = server.ServeTLS(listener, "", "") }()
		t.Cleanup(func() { _ = server.Close() })
	}
}

// ask calls the suite's API.
func ask(t *testing.T, method, path, contentType string, body, out any) {
	t.Helper()
	text, isText := body.(string)
	if !isText && body != nil {
		raw, _ := json.Marshal(body)
		text = string(raw)
	}
	r, _ := http.NewRequestWithContext(t.Context(), method, suite+path, strings.NewReader(text))
	r.Header.Set("Content-Type", contentType)
	response, err := outside.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode >= http.StatusBadRequest {
		t.Fatalf("%s %s: %d %.300s", method, path, response.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s: %v in %.300s", path, err, raw)
		}
	}
}

// plan runs each module of one of the suite's plans, and adds them to the report.
func (r *report) plan(t *testing.T, s *site, name string, about, variant fields) {
	t.Helper()
	const asJSON = "application/json"
	text := func(v fields) string {
		raw, _ := json.Marshal(v)
		return string(raw)
	}
	query := url.Values{"planName": {name}}
	if variant != nil {
		query.Set("variant", text(variant))
	}
	var made struct {
		ID      string
		Modules []struct {
			TestModule string
			Variant    fields
		}
	}
	ask(t, "POST", "/api/plan?"+query.Encode(), asJSON, about, &made)
	_, key := s.member(t, "ada@example.com")
	counts := make([]int, len(outcomes))
	r.modules += "# " + name + "\n"
	for _, module := range made.Modules {
		t.Run(module.TestModule, func(t *testing.T) {
			query := url.Values{"test": {module.TestModule}, "plan": {made.ID}, "variant": {text(module.Variant)}}
			var test struct{ ID string }
			ask(t, "POST", "/api/runner?"+query.Encode(), asJSON, nil, &test)
			p := &visitor{browser: newBrowser(t, s.Server), key: key, module: module.TestModule}
			var info struct{ Status, Result, Version string }
			var why []string // the suite's checks that failed or warned
			defer func() {
				outcome := info.Result
				if info.Status != "FINISHED" {
					outcome = "STOPPED"
				}
				at := slices.Index(outcomes, outcome)
				if at < 0 {
					at = len(outcomes) - 1
				}
				counts[at]++
				slices.Sort(why)
				line := outcome + " " + strings.TrimPrefix(t.Name(), "TestConformance/") + " " + strings.Join(slices.Compact(why), " ")
				r.modules += strings.TrimSpace(line) + "\n"
				r.version = info.Version
			}()
			// A pushed request that must have expired takes the longest, over 5 minutes.
			for idle, end := 0, time.Now().Add(9*time.Minute); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
				ask(t, "GET", "/api/info/"+test.ID, asJSON, nil, &info)
				if info.Status == "FINISHED" || info.Status == "INTERRUPTED" {
					break
				}
				if info.Status != "WAITING" {
					continue
				}
				var state struct {
					Browser struct {
						URLsWithMethod []struct{ URL, Method string }
					}
				}
				ask(t, "GET", "/api/runner/"+test.ID, asJSON, nil, &state)
				for _, next := range state.Browser.URLsWithMethod {
					idle = 0
					ask(t, "POST", "/api/runner/browser/"+test.ID+"/visit?url="+url.QueryEscape(next.URL), asJSON, nil, nil)
					p.visit(next.Method, next.URL)
				}
				// What's left to wait for may be a picture of the page. The log says what it was.
				if idle++; idle != 10 {
					continue
				}
				var log []struct{ Upload string }
				ask(t, "GET", "/api/log/"+test.ID, asJSON, nil, &log)
				for _, entry := range log {
					if entry.Upload != "" {
						ask(t, "POST", "/api/log/"+test.ID+"/images/"+entry.Upload, "text/plain", blank, nil)
					}
				}
			}
			t.Logf("%s %s", info.Status, info.Result)
			if info.Status != "FINISHED" || info.Result == "FAILED" {
				t.Fail()
			}
			var log []struct{ Result, Src, Msg string }
			ask(t, "GET", "/api/log/"+test.ID, asJSON, nil, &log)
			for _, entry := range log {
				if entry.Result == "FAILURE" || entry.Result == "WARNING" {
					t.Logf("%s %s: %.300s", entry.Result, entry.Src, entry.Msg)
					why = append(why, entry.Src)
				}
			}
		})
	}
	total, row := 0, ""
	for _, count := range counts {
		total += count
		row += fmt.Sprintf(" %d |", count)
	}
	r.table += fmt.Sprintf("| `%s` | %d |%s\n", name, total, row)
}

// blank is a picture of nothing.
const blank = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

// visitor is the person whom the suite sends to pages.
type visitor struct {
	*browser
	key             *testkit.Passkey
	module, session string
	visits          int
}

// submit finds where the suite's own page posts what came after the #.
var submit = regexp.MustCompile(`xhr\.open\('POST', "([^"]+)"`)

// visit opens a page, and signs in where it's asked to.
func (p *visitor) visit(method, address string) {
	p.visits++
	for !strings.HasPrefix(address, suite) {
		if method == "POST" {
			to, form, _ := strings.Cut(address, "?")
			response, err := p.client.Post(to, "application/x-www-form-urlencoded", strings.NewReader(form))
			if err != nil {
				p.t.Fatal(err)
			}
			method, address = "GET", response.Header.Get("Location")
			if strings.HasPrefix(address, "/") {
				address = testkit.Issuer + address
			}
			continue
		}
		status, next, body := p.get(address)
		if next != nil {
			address = next.String()
			continue
		}
		request := requestOf(address)
		if request == "" {
			p.t.Logf("saw %d %s", status, body)
			return
		}
		if strings.Contains(p.module, "reused-request-uri-prior") && p.visits == 1 {
			return // looks at the page, and leaves
		}
		address = p.answer(request)
	}
	response, err := outside.Get(address)
	if err != nil {
		p.t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	if match := submit.FindSubmatch(body); match != nil {
		ask(p.t, "POST", strings.TrimPrefix(strings.ReplaceAll(string(match[1]), `\/`, "/"), suite), "text/plain", "", nil)
	}
}

// requestOf returns the request that the sign-in page is for.
func requestOf(address string) string {
	page, err := url.Parse(address)
	if err != nil || page.Path != "/login" {
		return ""
	}
	return page.Query().Get("request")
}

// answer continues with the last session, or a new one if the app won't have it, and returns where to go next.
func (p *visitor) answer(request string) string {
	var out struct{ Next string }
	api := testkit.Issuer + "/api/requests/" + request
	if strings.HasSuffix(p.module, "user-rejects-authentication") {
		p.post(api+"/cancel", nil, &out)
		return out.Next
	}
	if p.session == "" || p.post(api+"/continue", fields{"session": p.session}, &out) != http.StatusOK {
		p.t.Log("asked for a passkey")
		p.session = p.signInFor(request, p.key)
		if status := p.post(api+"/continue", fields{"session": p.session}, &out); status != http.StatusOK {
			p.t.Fatalf("continue: %d", status)
		}
	}
	return testkit.Issuer + out.Next
}
