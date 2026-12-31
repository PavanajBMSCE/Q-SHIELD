//go:build ignore

// Independent SSH peer (golang.org/x/crypto/ssh) for the Paramiko migration study.
//   go run sshpeer.go server KEX      prints "PORT n", serves exec (echo of command) and SFTP (in memory)
//   go run sshpeer.go client KEX ADDR runs exec "whoami" and prints the negotiated algorithm and output
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func check(err error) {
	if err != nil {
		fmt.Println("ERROR", err)
		os.Exit(1)
	}
}

func main() {
	kex := []string{os.Args[2]}
	if os.Args[1] == "client" {
		cfg := &ssh.ClientConfig{User: "tester", Auth: []ssh.AuthMethod{ssh.Password("pw")}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}
		cfg.KeyExchanges = kex
		c, err := ssh.Dial("tcp", os.Args[3], cfg)
		check(err)
		s, err := c.NewSession()
		check(err)
		out, err := s.Output("whoami")
		check(err)
		fmt.Printf("KEX %s\nOUT %s\n", c.Conn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange, out)
		return
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	signer, err := ssh.NewSignerFromKey(priv)
	check(err)
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if m.User() == "tester" && string(p) == "pw" {
			return nil, nil
		}
		return nil, fmt.Errorf("denied")
	}}
	cfg.KeyExchanges = kex
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	fmt.Printf("PORT %d\n", l.Addr().(*net.TCPAddr).Port)
	store := sftp.InMemHandler()
	for {
		nc, err := l.Accept()
		check(err)
		go func() {
			_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			for nch := range chans {
				ch, creqs, err := nch.Accept()
				if err != nil {
					return
				}
				go func() {
					for r := range creqs {
						switch r.Type {
						case "exec":
							r.Reply(true, nil)
							io.WriteString(ch, "ran:"+string(r.Payload[4:]))
							ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							ch.Close()
						case "subsystem":
							r.Reply(true, nil)
							go func() { sftp.NewRequestServer(ch, store).Serve(); ch.Close() }()
						default:
							r.Reply(false, nil)
						}
					}
				}()
			}
		}()
	}
}
