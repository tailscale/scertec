package scertecd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/golang-x-crypto/acme"
	"github.com/tailscale/setec/client/setec"
	"github.com/tailscale/setec/setectest"
)

func rootCA(t *testing.T, commonName string) (privKey *ecdsa.PrivateKey, cert *x509.Certificate) {
	t.Helper()

	// create the test CA
	caPriv, err := ecdsa.GenerateKey(elliptic.P521(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caPub := &caPriv.PublicKey
	root := x509.Certificate{
		SerialNumber: randSerial(t),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{commonName},
		},
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(crand.Reader, &root, &root, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}

	selfSigned, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	return caPriv, selfSigned
}

func randSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := crand.Int(crand.Reader, big.NewInt(math.MaxInt64))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestParseCertMetaIssuerChange(t *testing.T) {
	lePriv, leCert := rootCA(t, "Let's Encrypt")

	// create a leaf cert signed by Let's Encrypt
	leafPriv, err := ecdsa.GenerateKey(elliptic.P521(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPub := &leafPriv.PublicKey

	pemBytes := new(bytes.Buffer)
	pkb, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		t.Fatalf("error marshaling leaf private key: %v", err)
	}
	pem.Encode(pemBytes, &pem.Block{Type: "EC PRIVATE KEY", Bytes: pkb})
	leaf := x509.Certificate{
		SerialNumber: randSerial(t),
		NotBefore:    time.Now().Add(-7 * 24 * time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		IsCA:         false,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	leafDER, err := x509.CreateCertificate(crand.Reader, &leaf, leCert, leafPub, lePriv)
	if err != nil {
		t.Fatal(err)
	}
	pem.Encode(pemBytes, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	// append the leaf twice (as a fake intermediate) to appease the cert chain length checks
	pem.Encode(pemBytes, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	cu := certUpdateCheck{
		s: &Server{
			Prefix: "test/scertec/",
			Now:    time.Now,
		},
		dt: domainAndType{
			domain:    "test.tailscale.example",
			typ:       "ecdsa",
			privateCA: false,
		},
		mu: sync.Mutex{},
		lg: log.New(io.Discard, "", 0),
	}

	// parse the LE cert successfully (still with 60 days left)
	cm, err := cu.s.parseCertMeta(pemBytes.Bytes(), false)
	if err != nil {
		t.Fatalf("error parsing cert meta: %v", err)
	}
	if cm == nil {
		t.Fatal("got nil cert meta")
	}

	// swap to private CA mode and assert we get errNeedNewCert when we check again
	cu.dt.privateCA = true
	_, err = cu.s.parseCertMeta(pemBytes.Bytes(), true)
	if err == nil {
		t.Fatal("expected error parsing LE cert as private CA, got nil")
	}
	if !errors.Is(err, errNeedNewCert) {
		t.Fatalf("expected errNeedNewCert, got: %v", err)
	}
}

func TestPrivateCARenewal(t *testing.T) {
	rootPrivKey, rootCert := rootCA(t, "Tailscale Root CA")

	pkb, err := x509.MarshalPKCS8PrivateKey(rootPrivKey)
	if err != nil {
		t.Fatalf("error marshaling root private key: %v", err)
	}
	privKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pkb})
	rootCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCert.Raw})

	// create setec test server with the root CA populated in the DB
	db := setectest.NewDB(t, nil)
	db.MustPut(db.Superuser, "test/scertec/roots/private-key", string(privKeyPEM))
	db.MustPut(db.Superuser, "test/scertec/roots/certificate-latest", string(rootCertPEM))
	ss := setectest.NewServer(t, db, nil)
	hs := httptest.NewServer(ss.Mux)
	defer hs.Close()
	st := setec.Client{Server: hs.URL, DoHTTP: hs.Client().Do}

	// create the certUpdateCheck for the private domain
	secName := "test/scertec/domains/foobar.tailscale.com/ECDSA"
	cu := certUpdateCheck{
		s: &Server{
			SetecClient: st,
			Prefix:      "test/scertec/",
			Now:         time.Now,
		},
		dt: domainAndType{
			domain:    "foobar.tailscale.com",
			typ:       "ECDSA",
			privateCA: true,
		},
		mu: sync.Mutex{},
		lg: log.New(io.Discard, "", 0),
		res: &certUpdateResult{
			SecretName: secName,
			CheckedAt:  time.Now(),
		},
	}

	// perform a private CA renewal
	if err := cu.privateCARenewal(t.Context(), secName); err != nil {
		t.Fatalf("privateCARenewal error: %v", err)
	}

	// retrieve the key & certificate from setec
	sec, err := st.Get(t.Context(), secName)
	if err != nil {
		t.Fatalf("error retrieving secret after renewal: %v", err)
	}
	if sec == nil || sec.Value == nil {
		t.Fatal("got nil secret after renewal")
	}

	// validate the retrieved key/certificate
	t.Logf("renewed secret value:\n%s", sec.Value)
	meta, err := cu.s.parseCertMeta(sec.Value, true)
	if err != nil {
		t.Fatalf("error parsing renewed cert: %v", err)
	}
	if meta == nil {
		t.Fatal("got nil cert meta after renewal")
	}
	if meta.Leaf == nil {
		t.Fatal("got nil Leaf after renewal")
	}

	// verify the leaf certificate is signed by the test root CA
	roots := x509.NewCertPool()
	if ok := roots.AppendCertsFromPEM(rootCertPEM); !ok {
		t.Fatal("failed to append root certificate to pool")
	}
	opts := x509.VerifyOptions{
		DNSName: "foobar.tailscale.com",
		Roots:   roots,
	}
	if _, err := meta.Leaf.Verify(opts); err != nil {
		t.Fatalf("failed to verify leaf certificate against root: %v", err)
	}

	// private CA ECDSA certs must use P-521
	pub, ok := meta.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P521() {
		t.Fatalf("leaf key = %T %v; want ECDSA P-521", meta.Leaf.PublicKey, meta.Leaf.PublicKey)
	}
}

func mustECDSA(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustMLDSA(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(crand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// leafPEM returns a key+cert(s) PEM bundle for a 60-day leaf cert using key,
// issued by a test CA with the given name. The leaf is included twice (the
// second time as a fake intermediate) to satisfy the Let's Encrypt chain length
// check without letting the short-lived test CA cert bring the renewal time in.
func leafPEM(t *testing.T, caName string, key crypto.Signer) []byte {
	t.Helper()
	caPriv, caCert := rootCA(t, caName)
	leaf := x509.Certificate{
		SerialNumber: randSerial(t),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(crand.Reader, &leaf, caCert, key.Public(), caPriv)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := encodePrivateKeyPEM(&buf, key); err != nil {
		t.Fatal(err)
	}
	pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	return buf.Bytes()
}

// replaceWindowTimes returns a time within leaf's replacement window and a
// time outside of it, both within weakKeyReplacePeriod after start.
func replaceWindowTimes(t *testing.T, leaf *x509.Certificate, start time.Time) (in, out time.Time) {
	t.Helper()
	for d := time.Duration(0); d < weakKeyReplacePeriod && (in.IsZero() || out.IsZero()); d += time.Minute {
		if now := start.Add(d); inWeakKeyReplaceWindow(leaf, now) {
			in = now
		} else {
			out = now
		}
	}
	if in.IsZero() || out.IsZero() {
		t.Fatalf("didn't find times both in and out of the replacement window")
	}
	return in, out
}

func TestInWeakKeyReplaceWindow(t *testing.T) {
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Each cert gets a single window per period, of the expected length.
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	var minutes, windows int
	prev := inWeakKeyReplaceWindow(leaf, start.Add(-time.Minute))
	for d := time.Duration(0); d < weakKeyReplacePeriod; d += time.Minute {
		in := inWeakKeyReplaceWindow(leaf, start.Add(d))
		if in {
			minutes++
			if !prev {
				windows++
			}
		}
		prev = in
	}
	if windows != 1 {
		t.Errorf("got %d windows per period; want 1", windows)
	}
	if want := int(weakKeyReplaceWindow / time.Minute); minutes != want {
		t.Errorf("got %d minutes in window per period; want %d", minutes, want)
	}

	// At any one time, such as just after a restart, only a small fraction
	// of certs are in their window.
	const numCerts = 10000
	want := numCerts / int(weakKeyReplacePeriod/weakKeyReplaceWindow)
	var in int
	for i := range numCerts {
		if inWeakKeyReplaceWindow(&x509.Certificate{Raw: fmt.Appendf(nil, "cert %d", i)}, start) {
			in++
		}
	}
	if in == 0 || in > 2*want {
		t.Errorf("%d of %d certs in window at once; want about %d", in, numCerts, want)
	}
}

func TestParseCertMetaWeakKey(t *testing.T) {
	p256 := mustECDSA(t, elliptic.P256())
	p384 := mustECDSA(t, elliptic.P384())
	p521 := mustECDSA(t, elliptic.P521())
	rsa2048 := mustRSA(t, 2048)
	rsa4096 := mustRSA(t, 4096)

	tests := []struct {
		name      string
		key       crypto.Signer
		privateCA bool
		weak      bool
	}{
		{"public-p256", p256, false, true},
		{"public-p384", p384, false, false},
		{"public-p521", p521, false, false},
		{"public-rsa2048", rsa2048, false, true},
		{"public-rsa4096", rsa4096, false, false},
		{"private-p256", p256, true, true},
		{"private-p384", p384, true, true},
		{"private-p521", p521, true, false},
		{"private-rsa2048", rsa2048, true, true},
		{"private-rsa4096", rsa4096, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			caName := "Let's Encrypt"
			if tt.privateCA {
				caName = "Tailscale Root CA"
			}
			p := leafPEM(t, caName, tt.key)
			s := &Server{Now: time.Now}
			m, err := s.parseCertMeta(p, tt.privateCA)
			if m == nil {
				t.Fatalf("got nil cert meta; err=%v", err)
			}
			in, out := replaceWindowTimes(t, m.Leaf, time.Now())

			// Outside of its replacement window, a cert is kept regardless
			// of its key until its renewal time.
			s.Now = func() time.Time { return out }
			if _, err := s.parseCertMeta(p, tt.privateCA); err != nil {
				t.Errorf("outside replacement window: unexpected error: %v", err)
			}

			s.Now = func() time.Time { return in }
			_, err = s.parseCertMeta(p, tt.privateCA)
			if tt.weak {
				if !errors.Is(err, errNeedNewCert) {
					t.Errorf("in replacement window: err = %v; want errNeedNewCert", err)
				}
			} else if err != nil {
				t.Errorf("in replacement window: unexpected error: %v", err)
			}
		})
	}
}

func TestGenCertPrivateKey(t *testing.T) {
	for _, tt := range []struct {
		typ       CertType
		privateCA bool
		want      string
	}{
		{ECDSACert, false, "P-384"},
		{ECDSACert, true, "P-521"},
		{RSACert, false, "RSA-4096"},
		{RSACert, true, "RSA-4096"},
	} {
		cu := &certUpdateCheck{dt: domainAndType{typ: tt.typ, privateCA: tt.privateCA}}
		k, err := cu.genCertPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		var got string
		switch pub := k.Public().(type) {
		case *ecdsa.PublicKey:
			got = pub.Curve.Params().Name
		case *rsa.PublicKey:
			got = fmt.Sprintf("RSA-%d", pub.N.BitLen())
		}
		if got != tt.want {
			t.Errorf("%v privateCA=%v: got %s; want %s", tt.typ, tt.privateCA, got, tt.want)
		}
		if why := weakKeyReason(k.Public(), minECDSABits(tt.privateCA)); why != "" {
			t.Errorf("%v privateCA=%v: generated key considered weak: %s", tt.typ, tt.privateCA, why)
		}
	}
}

// fakeACME is a minimal RFC 8555 ACME server supporting just account
// registration, lookup, and key change. It doesn't verify JWS signatures.
type fakeACME struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	accounts   map[string]string // JWK JSON => account URL
	nAccounts  int
	keyChanges int

	rejectKeyChange bool                  // if true, reject all key changes
	failLookup      func(jwk string) bool // if non-nil and true, fail account requests for jwk
}

func newFakeACME(t *testing.T) *fakeACME {
	f := &fakeACME{t: t, accounts: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) dirURL() string { return f.srv.URL + "/dir" }

type fakeJWS struct {
	Protected struct {
		JWK json.RawMessage `json:"jwk"`
		KID string          `json:"kid"`
	}
	Payload []byte
}

func decodeFakeJWS(b []byte) (*fakeJWS, error) {
	var raw struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	ph, err := base64.RawURLEncoding.DecodeString(raw.Protected)
	if err != nil {
		return nil, err
	}
	j := &fakeJWS{}
	if err := json.Unmarshal(ph, &j.Protected); err != nil {
		return nil, err
	}
	j.Payload, err = base64.RawURLEncoding.DecodeString(raw.Payload)
	return j, err
}

func acmeProblem(w http.ResponseWriter, code int, typ string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"type":%q}`, "urn:ietf:params:acme:error:"+typ)
}

func (f *fakeACME) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", time.Now().UnixNano()))
	switch r.URL.Path {
	case "/dir":
		u := f.srv.URL
		fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q,"keyChange":%q}`,
			u+"/nonce", u+"/new-acct", u+"/new-order", u+"/key-change")
		return
	case "/nonce":
		return
	}

	body, _ := io.ReadAll(r.Body)
	j, err := decodeFakeJWS(body)
	if err != nil {
		acmeProblem(w, 400, "malformed")
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch r.URL.Path {
	case "/new-acct":
		var req struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		json.Unmarshal(j.Payload, &req)
		jwk := string(j.Protected.JWK)
		if f.failLookup != nil && f.failLookup(jwk) {
			acmeProblem(w, 400, "malformed")
			return
		}
		acct, ok := f.accounts[jwk]
		code := http.StatusOK
		if !ok {
			if req.OnlyReturnExisting {
				acmeProblem(w, 400, "accountDoesNotExist")
				return
			}
			f.nAccounts++
			acct = fmt.Sprintf("%s/acct/%d", f.srv.URL, f.nAccounts)
			f.accounts[jwk] = acct
			code = http.StatusCreated
		}
		w.Header().Set("Location", acct)
		w.WriteHeader(code)
		io.WriteString(w, `{"status":"valid"}`)
	case "/key-change":
		if f.rejectKeyChange {
			acmeProblem(w, 400, "badPublicKey")
			return
		}
		inner, err := decodeFakeJWS(j.Payload)
		if err != nil {
			acmeProblem(w, 400, "malformed")
			return
		}
		var req struct {
			Account string          `json:"account"`
			OldKey  json.RawMessage `json:"oldKey"`
		}
		if err := json.Unmarshal(inner.Payload, &req); err != nil {
			acmeProblem(w, 400, "malformed")
			return
		}
		if req.Account != j.Protected.KID || f.accounts[string(req.OldKey)] != req.Account {
			acmeProblem(w, 403, "unauthorized")
			return
		}
		newJWK := string(inner.Protected.JWK)
		if _, ok := f.accounts[newJWK]; ok {
			acmeProblem(w, 409, "conflict")
			return
		}
		delete(f.accounts, string(req.OldKey))
		f.accounts[newJWK] = req.Account
		f.keyChanges++
		io.WriteString(w, `{"status":"valid"}`)
	default:
		http.NotFound(w, r)
	}
}

// register registers key with the fake ACME server, returning the account URL.
func (f *fakeACME) register(t *testing.T, key crypto.Signer) string {
	t.Helper()
	ac := &acme.Client{Key: key, DirectoryURL: f.dirURL()}
	a, err := ac.Register(t.Context(), &acme.Account{}, acme.AcceptTOS)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	return a.URI
}

func newACMETestServer(t *testing.T, dirURL string) (*Server, setec.Client) {
	t.Helper()
	db := setectest.NewDB(t, nil)
	ss := setectest.NewServer(t, db, nil)
	hs := httptest.NewServer(ss.Mux)
	t.Cleanup(hs.Close)
	st := setec.Client{Server: hs.URL, DoHTTP: hs.Client().Do}
	return &Server{
		SetecClient:      st,
		Prefix:           "test/scertec/",
		Logf:             t.Logf,
		acmeDirectoryURL: dirURL,
	}, st
}

func putKey(t *testing.T, st setec.Client, name string, key crypto.Signer) {
	t.Helper()
	var buf bytes.Buffer
	if err := encodePrivateKeyPEM(&buf, key); err != nil {
		t.Fatal(err)
	}
	v, err := st.Put(t.Context(), name, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Activate(t.Context(), name, v); err != nil {
		t.Fatal(err)
	}
}

// checkACMEKey checks that the stored ACME key is an ML-DSA-44 key
// registered to wantAcct, and that any staged acme-key-next matches it.
func checkACMEKey(t *testing.T, dirURL string, st setec.Client, wantAcct string) {
	t.Helper()
	sec, err := st.Get(t.Context(), "test/scertec/acme-key")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(sec.Value)
	key, err := parsePrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if isWeakACMEKey(key) {
		t.Fatalf("stored ACME key is weak: %T", key.Public())
	}
	a, err := (&acme.Client{Key: key, DirectoryURL: dirURL}).GetReg(t.Context(), "")
	if err != nil {
		t.Fatalf("GetReg with stored key: %v", err)
	}
	if wantAcct != "" && a.URI != wantAcct {
		t.Errorf("account = %q; want %q", a.URI, wantAcct)
	}
	next, err := st.Get(t.Context(), "test/scertec/acme-key-next")
	if err == nil && !bytes.Equal(next.Value, sec.Value) {
		t.Errorf("acme-key-next doesn't match acme-key after rotation")
	}
}

func TestACMEKeyNew(t *testing.T) {
	f := newFakeACME(t)
	s, st := newACMETestServer(t, f.dirURL())
	if _, err := s.getACMEClient(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkACMEKey(t, f.dirURL(), st, "")
	if f.keyChanges != 0 {
		t.Errorf("keyChanges = %d; want 0", f.keyChanges)
	}
}

func TestACMEKeyRotateP256(t *testing.T) {
	testACMEKeyRotate(t, mustECDSA(t, elliptic.P256()))
}

func TestACMEKeyRotateRSA4096(t *testing.T) {
	testACMEKeyRotate(t, mustRSA(t, 4096))
}

func testACMEKeyRotate(t *testing.T, old crypto.Signer) {
	f := newFakeACME(t)
	s, st := newACMETestServer(t, f.dirURL())

	acct := f.register(t, old)
	putKey(t, st, "test/scertec/acme-key", old)

	ac, err := s.getACMEClient(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if isWeakACMEKey(ac.Key) {
		t.Fatalf("client still using weak key")
	}
	checkACMEKey(t, f.dirURL(), st, acct)
	if f.keyChanges != 1 {
		t.Errorf("keyChanges = %d; want 1", f.keyChanges)
	}
	if f.nAccounts != 1 {
		t.Errorf("nAccounts = %d; want 1 (account should be migrated, not recreated)", f.nAccounts)
	}

	// A restarted server shouldn't rotate again.
	s2 := &Server{
		SetecClient:      st,
		Prefix:           s.Prefix,
		Logf:             t.Logf,
		acmeDirectoryURL: f.dirURL(),
	}
	if _, err := s2.getACMEClient(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.keyChanges != 1 {
		t.Errorf("after restart keyChanges = %d; want 1", f.keyChanges)
	}
}

// TestACMEKeyRotateResume simulates a crash after the CA accepted the key
// change but before the new key replaced the old one in setec.
func TestACMEKeyRotateResume(t *testing.T) {
	f := newFakeACME(t)
	s, st := newACMETestServer(t, f.dirURL())

	old := mustECDSA(t, elliptic.P256())
	acct := f.register(t, old)
	putKey(t, st, "test/scertec/acme-key", old)

	next := mustMLDSA(t)
	putKey(t, st, "test/scertec/acme-key-next", next)
	oc := &acme.Client{Key: old, DirectoryURL: f.dirURL()}
	if _, err := oc.GetReg(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := oc.AccountKeyRollover(t.Context(), next); err != nil {
		t.Fatal(err)
	}

	if _, err := s.getACMEClient(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkACMEKey(t, f.dirURL(), st, acct)
	if f.keyChanges != 1 {
		t.Errorf("keyChanges = %d; want 1", f.keyChanges)
	}
	if f.nAccounts != 1 {
		t.Errorf("nAccounts = %d; want 1", f.nAccounts)
	}
}

// TestACMEKeyRotatePendingNotApplied simulates a crash after the new key was
// stored but before the key change was sent.
func TestACMEKeyRotatePendingNotApplied(t *testing.T) {
	f := newFakeACME(t)
	s, st := newACMETestServer(t, f.dirURL())

	old := mustECDSA(t, elliptic.P256())
	acct := f.register(t, old)
	putKey(t, st, "test/scertec/acme-key", old)
	putKey(t, st, "test/scertec/acme-key-next", mustMLDSA(t))

	if _, err := s.getACMEClient(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkACMEKey(t, f.dirURL(), st, acct)
	if f.keyChanges != 1 {
		t.Errorf("keyChanges = %d; want 1", f.keyChanges)
	}
}

// TestACMEKeyRotateRejected checks that scertecd keeps working with its old
// key if the CA rejects the key change.
func TestACMEKeyRotateRejected(t *testing.T) {
	f := newFakeACME(t)
	f.rejectKeyChange = true
	s, st := newACMETestServer(t, f.dirURL())

	old := mustECDSA(t, elliptic.P256())
	f.register(t, old)
	putKey(t, st, "test/scertec/acme-key", old)

	ac, err := s.getACMEClient(t.Context())
	if err != nil {
		t.Fatalf("getACMEClient: %v", err)
	}
	if !isWeakACMEKey(ac.Key) {
		t.Errorf("client key = %T; want old P-256 key", ac.Key.Public())
	}
	if f.keyChanges != 0 || f.nAccounts != 1 {
		t.Errorf("keyChanges, nAccounts = %d, %d; want 0, 1", f.keyChanges, f.nAccounts)
	}
	if got := s.metricErrorCount.Get(errTypeACMEKeyRotate); got == nil || got.String() != "1" {
		t.Errorf("%s errors = %v; want 1", errTypeACMEKeyRotate, got)
	}

	// Once the CA accepts it, a restarted server finishes the migration.
	f.rejectKeyChange = false
	s2 := &Server{
		SetecClient:      st,
		Prefix:           s.Prefix,
		Logf:             t.Logf,
		acmeDirectoryURL: f.dirURL(),
	}
	if _, err := s2.getACMEClient(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkACMEKey(t, f.dirURL(), st, "")
	if f.keyChanges != 1 || f.nAccounts != 1 {
		t.Errorf("after restart keyChanges, nAccounts = %d, %d; want 1, 1", f.keyChanges, f.nAccounts)
	}
}

// TestACMEKeyRotateNoFallback checks that scertecd doesn't fall back to an
// old key whose account has already moved to the new key, as that would
// register a new account for the old key.
func TestACMEKeyRotateNoFallback(t *testing.T) {
	f := newFakeACME(t)
	s, st := newACMETestServer(t, f.dirURL())

	// A previous run's key change succeeded, but it didn't promote the
	// new key.
	old := mustECDSA(t, elliptic.P256())
	f.register(t, old)
	putKey(t, st, "test/scertec/acme-key", old)
	next := mustMLDSA(t)
	putKey(t, st, "test/scertec/acme-key-next", next)
	oc := &acme.Client{Key: old, DirectoryURL: f.dirURL()}
	if _, err := oc.GetReg(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := oc.AccountKeyRollover(t.Context(), next); err != nil {
		t.Fatal(err)
	}

	// Now the CA fails lookups of the new key.
	f.failLookup = func(jwk string) bool { return !strings.Contains(jwk, `"kty":"EC"`) }

	if _, err := s.getACMEClient(t.Context()); err == nil {
		t.Fatal("getACMEClient succeeded; want error")
	}
	if f.nAccounts != 1 {
		t.Errorf("nAccounts = %d; want 1", f.nAccounts)
	}
}
