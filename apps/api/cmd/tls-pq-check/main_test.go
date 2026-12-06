package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A Go server and a Go client with default settings agree on the hybrid
// group: nothing in our code narrows CurvePreferences (EPIC-032 T16).
func TestGoDefaultsNegotiateX25519MLKEM768(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "https://")
	curve, version, err := check(addr, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if curve != tls.X25519MLKEM768 || version != tls.VersionTLS13 {
		t.Fatalf("negotiated %s over %s", curve, tls.VersionName(version))
	}
}
