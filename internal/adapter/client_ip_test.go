// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIPTrust(t *testing.T) {
	proxy := ClientIPConfig{Source: "trusted_proxy", Header: "X-Azure-SocketIP", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/32")}}
	if err := proxy.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ClientIPConfig{
		{Source: "auto"}, {Header: "X-Foo"}, {Source: "trusted_proxy", Header: proxy.Header},
		{Source: proxy.Source, Header: "X-Test\n", TrustedProxies: proxy.TrustedProxies},
		{Source: proxy.Source, Header: proxy.Header, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
	} {
		if bad.validate() == nil {
			t.Fatal("unsafe configuration")
		}
	}
	for _, tc := range []struct {
		source ClientIPConfig
		peer   string
		values []string
		want   string
	}{
		{ClientIPConfig{}, "[2001:db8::7]:12", []string{"192.0.2.3"}, "2001:db8::7"},
		{ClientIPConfig{Source: "socket"}, "127.0.0.1:83", nil, ""},
		{proxy, "10.1.2.3:23", []string{"::ffff:192.0.2.7"}, "192.0.2.7"},
		{proxy, "10.1.2.3:23", []string{"2001:db8::7"}, "2001:db8::7"},
		{proxy, "192.0.2.1:23", []string{"192.0.2.7"}, ""},
		{proxy, "10.1.2.3:23", []string{"192.0.2.7", "192.0.2.7"}, ""},
		{proxy, "10.1.2.3:23", []string{"192.0.2.7,192.0.2.8"}, ""},
		{proxy, "10.1.2.3:23", nil, ""},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.values {
			r.Header.Add(proxy.Header, v)
		}
		dst := http.Header{}
		tc.source.forward(dst, r)
		if dst.Get(clientIPHeader) != tc.want {
			t.Errorf("%+v got %s", tc, dst.Get(clientIPHeader))
		}
	}
}
