// SPDX-License-Identifier: GPL-3.0-only

package secure

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
)

// Policy requires TLS 1.3 and hybrid P-384 + ML-KEM-1024 key establishment.
// Peers without this group fail the handshake rather than falling back to
// classical ECDH. Certificate signatures remain conventional X.509 signatures.
// Public client-facing TLS uses a separate policy for legacy app compatibility.
func Policy() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}
}

func roots(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("no CA certificates loaded")
	}
	return pool, nil
}

func Client(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pool, err := roots(caFile)
	if err != nil {
		return nil, err
	}
	config := Policy()
	config.Certificates, config.RootCAs = []tls.Certificate{cert}, pool
	return config, nil
}

func Server(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pool, err := roots(caFile)
	if err != nil {
		return nil, err
	}
	config := Policy()
	config.Certificates, config.ClientCAs, config.ClientAuth = []tls.Certificate{cert}, pool, tls.RequireAndVerifyClientCert
	return config, nil
}

// TrustClient configures server authentication without presenting a client identity.
func TrustClient(caFile string) (*tls.Config, error) {
	pool, err := roots(caFile)
	if err != nil {
		return nil, err
	}
	config := Policy()
	config.RootCAs = pool
	return config, nil
}
