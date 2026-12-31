// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"blustone-transport/internal/session"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

type webAdapter struct {
	host, origin string
	client       *http.Client
	sessions     session.WebService
}

const deviceCookie = "__Host-blustone_device"
const aliasCookie = "__Host-blustone_grant"

// Record only successful, OTP-authorized launches before returning or caching
// the native reply. The bearer itself never enters the session database.
func (a *webAdapter) register(r *http.Request, native string, body []byte, header http.Header) bool {
	var v struct {
		Code int                    `json:"result_code"`
		Data struct{ Token string } `json:"ret_data"`
	}
	if json.Unmarshal(body, &v) != nil {
		return false
	}
	if v.Code != 1 {
		return true
	}
	ttl, e := strconv.Atoi(header.Get("X-Blustone-Web-TTL"))
	if e != nil || len(v.Data.Token) != 43 {
		return false
	}
	_, e = a.sessions.Web(r.Context(), session.WebGrant{Native: native, Alias: session.WebDigest(v.Data.Token), Lifetime: ttl})
	return e == nil
}

func webCookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}
func cookieValue(r *http.Request, name string) string {
	if c, e := r.Cookie(name); e == nil && len(c.Value) == 43 {
		return c.Value
	}
	return ""
}

var webRoutes = map[string]string{
	"/web/fight-club": "GET", "/web-api/fight-club": "GET", "/web-api/fight-club/claim": "POST",
	"/web/account": "GET", "/web-api/me": "GET", "/web-api/link": "POST",
	"/web-api/country": "POST", "/web-api/delete": "POST", "/web-api/export": "POST", "/web-api/logout": "POST",
}

// The account origin is distinct from the native host. Construct the entire
// upstream request here. Do not forward query credentials, proxy headers,
// arbitrary cookies, client session identifiers or caller-selected hosts.
func (a *webAdapter) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	open := r.URL.Path == "/web/account" || r.URL.Path == "/web/fight-club"
	method, ok := webRoutes[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		w.WriteHeader(405)
		return
	}
	deny := func() {
		if open {
			locale := "en"
			switch requested := r.URL.Query().Get("lang"); requested {
			case "en", "ko", "ja", "zh-CN", "zh-TW":
				locale = requested
			case "zh":
				locale = "zh-CN"
			case "zh-hant":
				locale = "zh-TW"
			}
			http.Redirect(w, r, "/"+locale+"/complete.html#expired", 303)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		io.WriteString(w, `{"error":"session_expired"}`)
	}
	alias, device := cookieValue(r, aliasCookie), cookieValue(r, deviceCookie)
	if open {
		values := r.URL.Query()["web_token"]
		if len(values) != 1 || len(values[0]) != 43 {
			deny()
			return
		}
		alias = session.WebDigest(values[0])
		if device == "" {
			var secret [32]byte
			rand.Read(secret[:])
			device = base64.RawURLEncoding.EncodeToString(secret[:])
		}
	} else if r.URL.RawQuery != "" || alias == "" || device == "" {
		deny()
		return
	}
	expires, err := a.sessions.Web(r.Context(), session.WebGrant{Alias: alias, Device: session.WebDigest(device), Open: open})
	if errors.Is(err, session.ErrNotFound) {
		deny()
		return
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if open {
		// Send even on a transient upstream failure so the same device can retry.
		webCookie(w, deviceCookie, device, 31*86400)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, a.origin+r.URL.Path, nil)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	req.Host = a.host
	if open {
		q := req.URL.Query()
		q.Set("lang", r.URL.Query().Get("lang"))
		req.URL.RawQuery = q.Encode()
	} else {
		if r.Method == "POST" {
			req.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		}
		for _, k := range []string{"Origin", "Content-Type", "X-CSRF-Token", "X-Page-Language"} {
			if v := r.Header.Get(k); v != "" {
				req.Header.Set(k, v)
			}
		}
		name := "__Host-pv_web"
		if r.URL.Path == "/web-api/fight-club" || r.URL.Path == "/web-api/fight-club/claim" {
			name = "__Host-pv_event"
		}
		if value := cookieValue(r, name); value != "" {
			req.AddCookie(&http.Cookie{Name: name, Value: value})
		}
	}
	req.Header.Set("X-Blustone-Web-Session", alias)
	res, err := a.client.Do(req)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer res.Body.Close()
	for _, k := range []string{"Location", "Set-Cookie", "Content-Type", "Content-Disposition", "X-Content-Type-Options"} {
		for _, v := range res.Header.Values(k) {
			w.Header().Add(k, v)
		}
	}
	if open && res.StatusCode == 303 && len(res.Cookies()) > 0 {
		webCookie(w, aliasCookie, alias, max(1, int(expires-time.Now().Unix())))
	}
	if r.URL.Path == "/web-api/logout" && res.StatusCode == 200 {
		webCookie(w, aliasCookie, "", -1)
	}
	w.WriteHeader(res.StatusCode)
	io.Copy(w, res.Body)
}
