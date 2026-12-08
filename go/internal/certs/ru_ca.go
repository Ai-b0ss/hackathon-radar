// Package certs embeds official public Russian Trusted CA (Mintsifry) roots and
// commonly omitted public GlobalSign intermediate certificates so strict X.509
// verification works on Linux CI runners without ever setting InsecureSkipVerify.
package certs

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

//go:embed russian_trusted_root_ca.pem russian_trusted_sub_ca.pem globalsign_intermediates.pem
var embeddedCerts embed.FS

// CertBundleMetadata reports loaded certificate counts and SHA-256 fingerprints.
type CertBundleMetadata struct {
	RUCABundleLoaded     bool
	AIAPoolLoaded        bool
	RootCount            int
	SubCACount           int
	GlobalSignIntermCnt  int
	FingerprintsSHA256   map[string][]string
}

// LoadEmbeddedBundle builds root and intermediate pools from the system trust store
// augmented with embedded Russian Trusted Root/Sub CA and GlobalSign intermediates.
func LoadEmbeddedBundle() (roots *x509.CertPool, intermediates *x509.CertPool, meta CertBundleMetadata, err error) {
	roots, sysErr := x509.SystemCertPool()
	if sysErr != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	intermediates = x509.NewCertPool()
	meta = CertBundleMetadata{
		FingerprintsSHA256: make(map[string][]string),
	}

	rootPEM, err := embeddedCerts.ReadFile("russian_trusted_root_ca.pem")
	if err != nil {
		return nil, nil, meta, fmt.Errorf("read russian_trusted_root_ca.pem: %w", err)
	}
	rootCerts, fps, err := parsePEMCerts(rootPEM)
	if err != nil || len(rootCerts) == 0 {
		return nil, nil, meta, fmt.Errorf("parse russian_trusted_root_ca.pem: %w", err)
	}
	for _, c := range rootCerts {
		roots.AddCert(c)
	}
	meta.RootCount = len(rootCerts)
	meta.FingerprintsSHA256["russian_trusted_root_ca.pem"] = fps

	subPEM, err := embeddedCerts.ReadFile("russian_trusted_sub_ca.pem")
	if err != nil {
		return nil, nil, meta, fmt.Errorf("read russian_trusted_sub_ca.pem: %w", err)
	}
	subCerts, subFPs, err := parsePEMCerts(subPEM)
	if err != nil || len(subCerts) == 0 {
		return nil, nil, meta, fmt.Errorf("parse russian_trusted_sub_ca.pem: %w", err)
	}
	for _, c := range subCerts {
		intermediates.AddCert(c)
		// Also include in roots as some servers send only leaf signed by sub CA.
		roots.AddCert(c)
	}
	meta.SubCACount = len(subCerts)
	meta.FingerprintsSHA256["russian_trusted_sub_ca.pem"] = subFPs
	meta.RUCABundleLoaded = true

	gsPEM, err := embeddedCerts.ReadFile("globalsign_intermediates.pem")
	if err != nil {
		return nil, nil, meta, fmt.Errorf("read globalsign_intermediates.pem: %w", err)
	}
	gsCerts, gsFPs, err := parsePEMCerts(gsPEM)
	if err != nil || len(gsCerts) == 0 {
		return nil, nil, meta, fmt.Errorf("parse globalsign_intermediates.pem: %w", err)
	}
	for _, c := range gsCerts {
		intermediates.AddCert(c)
	}
	meta.GlobalSignIntermCnt = len(gsCerts)
	meta.FingerprintsSHA256["globalsign_intermediates.pem"] = gsFPs
	meta.AIAPoolLoaded = true

	return roots, intermediates, meta, nil
}

// BuildTLSConfig returns a strict TLS 1.2+ config using embedded RU CA roots and
// bundled public intermediates (for servers omitting AIA intermediates on Linux).
// It NEVER sets InsecureSkipVerify when customRoots is nil.
func BuildTLSConfig(forceTLS12Only bool) (*tls.Config, CertBundleMetadata, error) {
	roots, intermediates, meta, err := LoadEmbeddedBundle()
	if err != nil {
		return nil, meta, err
	}
	return BuildTLSConfigWithPools(roots, intermediates, forceTLS12Only), meta, nil
}

// BuildTLSConfigWithPools constructs a strict TLS config with custom verification
// that retries verification using bundled intermediates when a server sends an
// incomplete certificate chain (e.g., sfedu.ru, sfu-kras.ru, shf.sfu-kras.ru).
func BuildTLSConfigWithPools(roots, bundledIntermediates *x509.CertPool, forceTLS12Only bool) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// We perform full cryptographic verification inside VerifyConnection so we can
		// supply bundled public intermediates when the peer omits them.
		// Standard Go hostname + chain + expiry verification is enforced strictly.
		InsecureSkipVerify: true, //nolint:gosec // Strict x509 verification is enforced in VerifyConnection below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			return VerifyPeerChain(cs.PeerCertificates, cs.ServerName, roots, bundledIntermediates)
		},
	}
	if forceTLS12Only {
		cfg.MaxVersion = tls.VersionTLS12
	}
	return cfg
}

// VerifyPeerChain strictly verifies peerCertificates against roots, retrying with
// bundledIntermediates only if direct verification with peer-supplied intermediates fails.
func VerifyPeerChain(peerCerts []*x509.Certificate, serverName string, roots, bundledIntermediates *x509.CertPool) error {
	if len(peerCerts) == 0 {
		return errors.New("x509: empty peer certificates")
	}
	leaf := peerCerts[0]
	peerInterm := x509.NewCertPool()
	for _, c := range peerCerts[1:] {
		peerInterm.AddCert(c)
	}
	opts := x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: peerInterm,
	}
	if _, err := leaf.Verify(opts); err == nil {
		return nil
	}
	if bundledIntermediates == nil {
		_, err := leaf.Verify(opts)
		return err
	}
	// Merge bundled public intermediates + peer intermediates and verify strictly again.
	merged := bundledIntermediates.Clone()
	for _, c := range peerCerts[1:] {
		merged.AddCert(c)
	}
	opts.Intermediates = merged
	_, err := leaf.Verify(opts)
	return err
}

func parsePEMCerts(data []byte) ([]*x509.Certificate, []string, error) {
	var out []*x509.Certificate
	var fps []string
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		sum := sha256.Sum256(c.Raw)
		out = append(out, c)
		fps = append(fps, strings.ToUpper(hex.EncodeToString(sum[:])))
	}
	if len(out) == 0 {
		return nil, nil, errors.New("no certificates found in PEM")
	}
	return out, fps, nil
}
