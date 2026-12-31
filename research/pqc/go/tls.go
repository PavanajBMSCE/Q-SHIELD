//go:build ignore

// TLS 1.3 handshakes and HTTPS requests with classical and hybrid key exchange, over loopback with a simulated link.
//   tls bench N      JSON timings; groups interleaved in random order; every connection is new (no resumption)
//   tls serve GROUP  prints "PORT n" and the group negotiated by each client (for interoperability tests)
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mr "math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

var groups = map[string]tls.CurveID{"X25519": tls.X25519, "X25519MLKEM768": tls.X25519MLKEM768}

// link delays every write by half a round trip and counts bytes.
type link struct { net.Conn; delay time.Duration; sent, recv *int64 }
func (l link) Write(b []byte) (int, error) { if l.delay > 0 { time.Sleep(l.delay) }; n, e := l.Conn.Write(b); atomic.AddInt64(l.sent, int64(n)); return n, e }
func (l link) Read(b []byte) (int, error) { n, e := l.Conn.Read(b); atomic.AddInt64(l.recv, int64(n)); return n, e }
type listener struct { net.Listener; delay time.Duration }
func (l listener) Accept() (net.Conn, error) { c, e := l.Listener.Accept(); if e != nil { return nil, e }; var a, b int64; return link{c, l.delay, &a, &b}, nil }

func main() {
	if os.Args[1] == "connect" { // connect ADDR GROUP CA.pem
		pemBytes, err := os.ReadFile(os.Args[4]); if err != nil { panic(err) }; pool := x509.NewCertPool(); pool.AppendCertsFromPEM(pemBytes)
		c, err := tls.Dial("tcp", os.Args[2], &tls.Config{RootCAs: pool, ServerName: "localhost", CurvePreferences: []tls.CurveID{groups[os.Args[3]]}, MinVersion: tls.VersionTLS13})
		if err != nil { fmt.Println("ERROR", err); return }
		fmt.Fprint(c, "ping"); b, _ := io.ReadAll(c); fmt.Println(c.ConnectionState().CurveID.String(), string(b)); return
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"localhost"}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key); if err != nil { panic(err) }
	cert, _ := x509.ParseCertificate(der); pool := x509.NewCertPool(); pool.AddCert(cert)
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.TLS.CurveID.String()) })
	serve := func(c *tls.Config, d time.Duration) string { l, e := net.Listen("tcp", "127.0.0.1:0"); if e != nil { panic(e) }; go (&http.Server{Handler: h}).Serve(tls.NewListener(listener{l, d}, c)); return l.Addr().String() }
	if os.Args[1] == "serve" {
		c := conf.Clone(); if os.Args[2] != "any" { c.CurvePreferences = []tls.CurveID{groups[os.Args[2]]} }
		if len(os.Args) > 3 { // certificate and key for the other implementation
			k, _ := x509.MarshalPKCS8PrivateKey(key); os.WriteFile(os.Args[3], append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), 0o600) }
		a := serve(c, 0); _, p, _ := net.SplitHostPort(a); fmt.Println("PORT", p); io.Copy(io.Discard, os.Stdin); return
	}
	n, _ := strconv.Atoi(os.Args[2]); out := map[string]map[string][]float64{}; bytes := map[string][2]int64{}
	for _, rtt := range []int{0, 20} {
		d := time.Duration(rtt) * time.Millisecond / 2; addr := serve(conf, d); names := []string{"X25519", "X25519MLKEM768"}; m := n; if rtt > 0 { m = n / 8 }
		for i := -20; i < m; i++ {
			mr.Shuffle(2, func(a, b int) { names[a], names[b] = names[b], names[a] })
			for _, g := range names {
				raw, err := net.Dial("tcp", addr); if err != nil { panic(err) }
				var s, r int64; t0 := time.Now(); c := tls.Client(link{raw, d, &s, &r}, &tls.Config{RootCAs: pool, ServerName: "localhost", CurvePreferences: []tls.CurveID{groups[g]}, MinVersion: tls.VersionTLS13})
				if err := c.Handshake(); err != nil { panic(err) }
				t1 := time.Now(); hs := [2]int64{atomic.LoadInt64(&s), atomic.LoadInt64(&r)}
				fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); body, _ := io.ReadAll(c); t2 := time.Now()
				if c.ConnectionState().CurveID != groups[g] || len(body) == 0 { panic("wrong group") }
				c.Close(); if i < 0 { continue }
				k := fmt.Sprintf("%s rtt=%dms", g, rtt); if out[k] == nil { out[k] = map[string][]float64{} }
				out[k]["handshake_ms"] = append(out[k]["handshake_ms"], float64(t1.Sub(t0).Nanoseconds())/1e6); out[k]["request_ms"] = append(out[k]["request_ms"], float64(t2.Sub(t0).Nanoseconds())/1e6); bytes[g] = hs
			}
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"timing": out, "handshake_bytes_client_server": bytes})
}
