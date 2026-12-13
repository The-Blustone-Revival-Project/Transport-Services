// SPDX-License-Identifier: GPL-3.0-only

// Package devpki generates synthetic, short-lived certificates for local demos
// and integration tests. It is not a production certificate authority.
package devpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)) }

func Generate(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(entries) > 0 {
		return errors.New("certificate destination must be empty; refusing key replacement")
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	write := func(name string, data []byte) error {
		p := filepath.Join(dir, name)
		f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(data)
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if os.Geteuid() == 0 {
			return os.Chown(p, 65532, 65532)
		}
		return nil
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	n, err := serial()
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "Blustone development CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(7 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	// Use the issued CA (including its generated SubjectKeyIdentifier) as the
	// parent so leaves receive AuthorityKeyIdentifier for strict TLS verifiers.
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	caDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return err
	}
	if err = write("ca.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caDER})); err != nil {
		return err
	}
	for _, name := range []string{"session-service", "accounts", "adapter-a", "adapter-b", "natara", "discovery", "healthcheck", "untrusted-adapter"} {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return e
		}
		n, e := serial()
		if e != nil {
			return e
		}
		cert := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if name == "session-service" || name == "accounts" {
			cert.DNSNames = []string{name, "localhost"}
			cert.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			u, _ := url.Parse("spiffe://blustone.local/" + name)
			cert.URIs = []*url.URL{u}
		}
		der, e = x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
		if e != nil {
			return e
		}
		if e = write(name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
			return e
		}
		kd, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return e
		}
		if e = write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})); e != nil {
			return e
		}
	}
	master := make([]byte, 32)
	if _, err = rand.Read(master); err != nil {
		return err
	}
	defer clear(master)
	if err = write("storage.key", master); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return os.Chown(dir, 65532, 65532)
	}
	return nil
}
