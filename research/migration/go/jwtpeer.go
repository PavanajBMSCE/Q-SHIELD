//go:build ignore

// Independent JOSE peer (golang-jwt v5 over Go crypto/mldsa) for the PyJWT migration study.
//   jwtpeer issue ALG  < seed(hex)            prints token
//   jwtpeer verify ALG < "pub(hex)\ntoken"    prints VALID <sub> or INVALID <error>
package main

import (
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	params := map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}[os.Args[2]]
	var a, tok string
	fmt.Scanln(&a)
	raw, err := hex.DecodeString(a)
	if err != nil {
		panic(err)
	}
	if os.Args[1] == "issue" {
		k, err := mldsa.NewPrivateKey(params, raw)
		if err != nil {
			panic(err)
		}
		s, err := jwt.NewWithClaims(jwt.GetSigningMethod(os.Args[2]), jwt.MapClaims{"sub": "from-go"}).SignedString(k)
		if err != nil {
			panic(err)
		}
		fmt.Print(s)
		return
	}
	fmt.Scanln(&tok)
	pub, err := mldsa.NewPublicKey(params, raw)
	if err != nil {
		panic(err)
	}
	t, err := jwt.Parse(tok, func(*jwt.Token) (any, error) { return pub, nil }, jwt.WithValidMethods([]string{os.Args[2]}))
	if err != nil {
		fmt.Print("INVALID ", err)
		return
	}
	s, _ := t.Claims.GetSubject()
	fmt.Print("VALID ", s)
}
