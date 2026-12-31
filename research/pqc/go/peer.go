// Line-oriented peer over Go's standard library (crypto/mlkem, crypto/mldsa).  One JSON request per line on stdin.
package main

import (
	"bufio"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

func h(s string) []byte { b, err := hex.DecodeString(s); if err != nil { panic(err) }; return b }

var sets = map[string]func() mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44, "ML-DSA-65": mldsa.MLDSA65, "ML-DSA-87": mldsa.MLDSA87}

func do(r map[string]string) (out map[string]string, err error) {
	x := hex.EncodeToString
	switch r["op"] + ":" + r["alg"] {
	case "pub:ML-KEM-768", "dec:ML-KEM-768":
		k, err := mlkem.NewDecapsulationKey768(h(r["seed"]))
		if err != nil { return nil, err }
		if r["op"] == "pub" { return map[string]string{"pub": x(k.EncapsulationKey().Bytes())}, nil }
		ss, err := k.Decapsulate(h(r["ct"]))
		return map[string]string{"ss": x(ss)}, err
	case "pub:ML-KEM-1024", "dec:ML-KEM-1024":
		k, err := mlkem.NewDecapsulationKey1024(h(r["seed"]))
		if err != nil { return nil, err }
		if r["op"] == "pub" { return map[string]string{"pub": x(k.EncapsulationKey().Bytes())}, nil }
		ss, err := k.Decapsulate(h(r["ct"]))
		return map[string]string{"ss": x(ss)}, err
	case "enc:ML-KEM-768":
		k, err := mlkem.NewEncapsulationKey768(h(r["pub"]))
		if err != nil { return nil, err }
		ss, ct := k.Encapsulate()
		return map[string]string{"ss": x(ss), "ct": x(ct)}, nil
	case "enc:ML-KEM-1024":
		k, err := mlkem.NewEncapsulationKey1024(h(r["pub"]))
		if err != nil { return nil, err }
		ss, ct := k.Encapsulate()
		return map[string]string{"ss": x(ss), "ct": x(ct)}, nil
	}
	p, ok := sets[r["alg"]]
	if !ok { return nil, fmt.Errorf("unsupported") }
	if r["op"] == "ver" {
		k, err := mldsa.NewPublicKey(p(), h(r["pub"]))
		if err != nil { return nil, err }
		return map[string]string{"ok": fmt.Sprint(mldsa.Verify(k, h(r["msg"]), h(r["sig"]), &mldsa.Options{}) == nil)}, nil
	}
	k, err := mldsa.NewPrivateKey(p(), h(r["seed"]))
	if err != nil { return nil, err }
	if r["op"] == "pub" { return map[string]string{"pub": x(k.PublicKey().Bytes())}, nil }
	sig, err := k.Sign(rand.Reader, h(r["msg"]), &mldsa.Options{})
	return map[string]string{"sig": x(sig)}, err
}

func main() {
	in := bufio.NewScanner(os.Stdin); in.Buffer(nil, 1<<20)
	for in.Scan() {
		var r map[string]string
		json.Unmarshal(in.Bytes(), &r)
		out, err := do(r)
		if err != nil { out = map[string]string{"error": err.Error()} }
		b, _ := json.Marshal(out); fmt.Println(string(b))
	}
}
