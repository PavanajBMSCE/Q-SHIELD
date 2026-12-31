// probe HOST:PORT - prints which obsolete handshakes the server completes: "tls1.0 tls1.1 rc4-3des", or "none"; exit 3 if it completes no handshake at all.
package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func try(addr string, min, max uint16, suites []uint16) bool {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: min, MaxVersion: max, CipherSuites: suites, ServerName: "localhost"})
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func main() {
	var all, broken []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		all = append(all, s.ID)
		if strings.Contains(s.Name, "RC4") || strings.Contains(s.Name, "3DES") {
			broken = append(broken, s.ID)
		}
	}
	a, found := os.Args[1], []string{}
	if try(a, tls.VersionTLS10, tls.VersionTLS10, all) {
		found = append(found, "tls1.0")
	}
	if try(a, tls.VersionTLS11, tls.VersionTLS11, all) {
		found = append(found, "tls1.1")
	}
	if try(a, tls.VersionTLS12, tls.VersionTLS12, broken) {
		found = append(found, "rc4-3des")
	}
	if len(found) == 0 {
		if !try(a, tls.VersionTLS10, tls.VersionTLS13, all) {
			os.Exit(3)
		}
		found = append(found, "none")
	}
	fmt.Println(strings.Join(found, " "))
}
