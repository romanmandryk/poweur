// Command tls-pq-check connects to each host:port given and reports the key
// exchange TLS negotiated. It exits non-zero unless every endpoint used the
// hybrid post-quantum X25519MLKEM768 (EPIC-032 T16). The client is Go's
// default, which is what the CLI, the relay's federation and the bridges use.
//
//	tls-pq-check relay.poweur.net:443 oauth.poweur.org:443 email.poweur.org:443
//	tls-pq-check -insecure localhost:8443   # a local Caddy with an internal CA
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	insecure := flag.Bool("insecure", false, "skip certificate verification (local test servers only)")
	timeout := flag.Duration("timeout", 10*time.Second, "per-endpoint timeout")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: tls-pq-check [-insecure] host:port...")
		os.Exit(2)
	}
	failed := false
	for _, addr := range flag.Args() {
		curve, version, err := check(addr, *insecure, *timeout)
		switch {
		case err != nil:
			fmt.Printf("%s: %v\n", addr, err)
			failed = true
		case curve != tls.X25519MLKEM768:
			fmt.Printf("%s: %s with %s, not X25519MLKEM768\n", addr, tls.VersionName(version), curve)
			failed = true
		default:
			fmt.Printf("%s: %s with %s\n", addr, tls.VersionName(version), curve)
		}
	}
	if failed {
		os.Exit(1)
	}
}

// check performs one handshake and returns the negotiated group and version.
func check(addr string, insecure bool, timeout time.Duration) (tls.CurveID, uint16, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, 0, err
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure, //nolint:gosec // opt-in, for local test servers
	})
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	return state.CurveID, state.Version, nil
}
