// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package scertecd

import (
	"context"
	"crypto/elliptic"
	"crypto/mldsa"
	"errors"
	"os"
	"testing"

	"github.com/tailscale/scertec/scertecd/internal/acme"
)

const leStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

// TestLEStagingE2E exercises ML-DSA-44 account keys against the real Let's
// Encrypt staging environment: registering a new account and migrating an
// existing P-256 account with keyChange. It creates (and then deactivates)
// real staging accounts, so it only runs when SCERTEC_LE_STAGING=1.
func TestLEStagingE2E(t *testing.T) {
	if os.Getenv("SCERTEC_LE_STAGING") != "1" {
		t.Skip("set SCERTEC_LE_STAGING=1 to run against Let's Encrypt staging")
	}

	newServer := func(t *testing.T) *Server {
		s, _ := newACMETestServer(t, leStagingURL)
		return s
	}
	deactivate := func(t *testing.T, ac *acme.Client) {
		t.Cleanup(func() {
			// t.Context is already canceled when cleanups run.
			if err := ac.DeactivateReg(context.Background()); err != nil {
				t.Errorf("DeactivateReg: %v", err)
			} else {
				t.Logf("deactivated test account")
			}
		})
	}

	t.Run("new-account", func(t *testing.T) {
		s := newServer(t)
		ac, err := s.getACMEClient(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		deactivate(t, ac)
		if _, ok := ac.Key.Public().(*mldsa.PublicKey); !ok {
			t.Fatalf("new account key is %T; want ML-DSA", ac.Key.Public())
		}
		a, err := ac.GetReg(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("registered ML-DSA-44 account %s (status %s)", a.URI, a.Status)
	})

	t.Run("migrate-p256", func(t *testing.T) {
		s := newServer(t)

		// Register an account the way older versions of scertecd did.
		old := mustECDSA(t, elliptic.P256())
		oc := &acme.Client{Key: old, DirectoryURL: leStagingURL}
		acct := &acme.Account{}
		a, err := oc.Register(t.Context(), acct, acme.AcceptTOS)
		if err != nil {
			t.Fatalf("Register P-256 account: %v", err)
		}
		t.Logf("registered P-256 account %s", a.URI)
		putKey(t, s.SetecClient, "test/scertec/acme-key", old)

		ac, err := s.getACMEClient(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		deactivate(t, ac)
		if isWeakACMEKey(ac.Key) {
			t.Fatalf("client still using weak key %T", ac.Key.Public())
		}

		// Confirm that the new key is associated with the original account.
		got, err := ac.GetReg(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		if got.URI != a.URI {
			t.Fatalf("after migration account = %q; want %q", got.URI, a.URI)
		}
		t.Logf("account %s now uses an ML-DSA-44 key", got.URI)

		// Confirm that the old key has been disassociated from the account.
		_, err = (&acme.Client{Key: old, DirectoryURL: leStagingURL}).GetReg(t.Context(), "")
		if !errors.Is(err, acme.ErrNoAccount) {
			t.Errorf("GetReg with old key: err = %v; want ErrNoAccount", err)
		}

		// Confirm that we have an ML-DSA-44 key stored for this account.
		checkACMEKey(t, leStagingURL, s.SetecClient, a.URI)

		// Exercise kid-signed requests and the AKP thumbprint used in dns-01
		// key authorizations. No cert is issued.
		order, err := ac.AuthorizeOrder(t.Context(), []acme.AuthzID{{Type: "dns", Value: "scertec-e2e.tailscale.com"}})
		if err != nil {
			t.Fatalf("AuthorizeOrder: %v", err)
		}
		t.Logf("created order %s (status %s)", order.URI, order.Status)

		// ACME has no way to cancel an order, so deactivate its pending
		// authorizations instead (RFC 8555 section 7.5.2), which invalidates
		// the order. This cleanup runs before the account is deactivated.
		t.Cleanup(func() {
			ctx := context.Background() // t.Context is already canceled when cleanups run.
			for _, u := range order.AuthzURLs {
				if err := ac.RevokeAuthorization(ctx, u); err != nil {
					t.Errorf("RevokeAuthorization %s: %v", u, err)
				}
			}
			o, err := ac.GetOrder(ctx, order.URI)
			if err != nil {
				t.Errorf("GetOrder: %v", err)
				return
			}
			if o.Status != acme.StatusInvalid {
				t.Errorf("order status after deactivating authorizations = %q; want %q", o.Status, acme.StatusInvalid)
			} else {
				t.Logf("order %s is now %s", o.URI, o.Status)
			}
		})
		var found bool
		for _, u := range order.AuthzURLs {
			az, err := ac.GetAuthorization(t.Context(), u)
			if err != nil {
				t.Fatalf("GetAuthorization: %v", err)
			}
			for _, ch := range az.Challenges {
				if ch.Type != "dns-01" {
					continue
				}
				rec, err := ac.DNS01ChallengeRecord(ch.Token)
				if err != nil {
					t.Fatalf("DNS01ChallengeRecord: %v", err)
				}
				t.Logf("dns-01 TXT record value: %s", rec)
				found = true
			}
		}
		if !found {
			t.Error("no dns-01 challenge offered")
		}
	})
}
