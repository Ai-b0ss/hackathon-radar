package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestEmbeddedCertsAndFingerprints(t *testing.T) {
	roots, interm, meta, err := LoadEmbeddedBundle()
	if err != nil {
		t.Fatalf("LoadEmbeddedBundle failed: %v", err)
	}
	if roots == nil || interm == nil {
		t.Fatalf("expected non-nil cert pools")
	}
	if !meta.RUCABundleLoaded || !meta.AIAPoolLoaded {
		t.Fatalf("expected both RU CA and AIA pools loaded: %+v", meta)
	}
	if meta.RootCount != 1 || meta.SubCACount != 2 || meta.GlobalSignIntermCnt != 2 {
		t.Fatalf("unexpected cert counts: %+v", meta)
	}

	wantRootFP := "D26D2D0231B7C39F92CC738512BA54103519E4405D68B5BD703E9788CA8ECF31"
	if got := meta.FingerprintsSHA256["russian_trusted_root_ca.pem"]; len(got) != 1 || got[0] != wantRootFP {
		t.Fatalf("Russian Trusted Root CA fingerprint mismatch: got %v want %s", got, wantRootFP)
	}

	wantGS := map[string]bool{
		"762538439509C411C437D3C567563E1378671281FC4A1464ADD031870843676E": false,
		"A883559231F8388DAF35CE41C8101040AE8FD9B656434247B9475AF592CC08CA": false,
	}
	for _, fp := range meta.FingerprintsSHA256["globalsign_intermediates.pem"] {
		if _, ok := wantGS[fp]; ok {
			wantGS[fp] = true
		}
	}
	for fp, found := range wantGS {
		if !found {
			t.Fatalf("missing expected GlobalSign intermediate fingerprint %s", fp)
		}
	}
}

func TestVerifyPeerChainHandlesMissingIntermediateAndRejectsSelfSigned(t *testing.T) {
	now := time.Now()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	intermKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	intermTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Omitted Intermediate CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intermDER, err := x509.CreateCertificate(rand.Reader, intermTmpl, rootCert, &intermKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create intermediate: %v", err)
	}
	intermCert, _ := x509.ParseCertificate(intermDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "sfedu.example"},
		DNSNames:     []string{"sfedu.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intermCert, &leafKey.PublicKey, intermKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	bundled := x509.NewCertPool()
	bundled.AddCert(intermCert)

	// Without bundled intermediate, peer sending only leaf MUST fail.
	if err := VerifyPeerChain([]*x509.Certificate{leafCert}, "sfedu.example", roots, nil); err == nil {
		t.Fatalf("expected failure when intermediate is missing and not bundled")
	}
	// With bundled intermediate, peer sending only leaf MUST succeed.
	if err := VerifyPeerChain([]*x509.Certificate{leafCert}, "sfedu.example", roots, bundled); err != nil {
		t.Fatalf("expected success with bundled intermediate, got %v", err)
	}
	// Wrong hostname MUST still fail (strict SAN check).
	if err := VerifyPeerChain([]*x509.Certificate{leafCert}, "evil.example", roots, bundled); err == nil {
		t.Fatalf("expected hostname mismatch to fail")
	}

	// Untrusted self-signed cert MUST fail-closed (like moretech.vtb.ru).
	selfKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	selfTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		DNSNames:     []string{"moretech.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	selfDER, _ := x509.CreateCertificate(rand.Reader, selfTmpl, selfTmpl, &selfKey.PublicKey, selfKey)
	selfCert, _ := x509.ParseCertificate(selfDER)
	if err := VerifyPeerChain([]*x509.Certificate{selfCert}, "moretech.example", roots, bundled); err == nil {
		t.Fatalf("expected untrusted self-signed certificate to fail-closed")
	}
}
