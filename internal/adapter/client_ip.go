// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIPConfig describes one ingress topology. Never switch modes based on
// the presence of a public header. Behind a proxy the socket belongs to it.
type ClientIPConfig struct {
	Source         string         `json:"source,omitempty"`
	Header         string         `json:"header,omitempty"`
	TrustedProxies []netip.Prefix `json:"trusted_proxies,omitempty"`
}

const clientIPHeader = "X-Blustone-Client-IP"

func (c ClientIPConfig) validate() error {
	switch c.Source {
	case "", "socket":
		if c.Header == "" && len(c.TrustedProxies) == 0 {
			return nil
		}
	case "trusted_proxy":
		if !strings.HasPrefix(strings.ToLower(c.Header), "x-") || len(c.Header) < 3 || len(c.Header) > 100 ||
			strings.EqualFold(c.Header, clientIPHeader) || len(c.TrustedProxies) == 0 {
			break
		}
		for _, ch := range c.Header {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return errors.New("invalid client_ip.header")
			}
		}
		for _, p := range c.TrustedProxies {
			if !p.IsValid() || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
				return errors.New("invalid client_ip.trusted_proxies prefix")
			}
		}
		return nil
	}
	return errors.New("invalid client_ip configuration")
}

// The configured gateway must overwrite (never append to) the single-IP
// header. Malformed or missing data should cost a hint, never a login.
func (c ClientIPConfig) forward(dst http.Header, r *http.Request) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return
	}
	ip := peer.Addr().Unmap()
	if c.Source == "trusted_proxy" {
		trusted := false
		for _, p := range c.TrustedProxies {
			if p.Contains(ip) {
				trusted = true
				break
			}
		}
		if !trusted {
			return
		}
		values := r.Header.Values(c.Header)
		if len(values) != 1 {
			return
		}
		ip, err = netip.ParseAddr(values[0])
		if err != nil {
			return
		}
		ip = ip.Unmap()
	}
	if ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() {
		dst.Set(clientIPHeader, ip.String())
	}
}
