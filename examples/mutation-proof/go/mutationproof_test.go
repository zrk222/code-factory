package mutationproof

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func TestManifest(t *testing.T) {
	a, b, c, d := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	data, err := Emit([]Entry{{b, d, "SURVIVED"}, {a, c, "CAUGHT"}})
	if err != nil {
		t.Fatal(err)
	}
	expected := `{"entries":[["` + a + `","` + c + `","CAUGHT"],["` + b + `","` + d + `","SURVIVED"]],"schema":"factory.mutation-set.v1"}`
	if string(data) != expected {
		t.Fatalf("unexpected canonical bytes %s", data)
	}
	summary, err := Verify(data, digest(data))
	if err != nil || summary != (Summary{Caught: 1, Total: 2}) {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
	malformed := []string{
		expected + "\n",
		strings.Replace(expected, `"schema":`, `"schema":"factory.mutation-set.v1","schema":`, 1),
		strings.Replace(expected, `"schema":`, `"extra":1,"schema":`, 1),
		strings.Replace(expected, d, c, 1),
		strings.Replace(expected, b, a, 1),
		strings.Replace(expected, a, strings.ToUpper(a), 1),
		strings.Replace(expected, "SURVIVED", "UNKNOWN", 1),
		`{"entries":[],"schema":"factory.mutation-set.v1"}`,
		strings.Replace(expected, "CAUGHT", "\\u0043AUGHT", 1),
	}
	for _, bad := range malformed {
		if _, err := Verify([]byte(bad), digest([]byte(bad))); err == nil {
			t.Errorf("accepted invalid manifest: %s", bad)
		}
	}
	if _, err := Verify(data, a); err == nil {
		t.Error("accepted incorrect external digest")
	}
	if _, err := Emit([]Entry{{a, c, "CAUGHT"}, {a, d, "CAUGHT"}}); err == nil {
		t.Error("emitted duplicate trial")
	}
	if _, err := Emit(make([]Entry, 1001)); err == nil {
		t.Error("emitted excessive entries")
	}
}

func TestWitness(t *testing.T) {
	data, err := Emit([]Entry{{strings.Repeat("a", 64), strings.Repeat("b", 64), "CAUGHT"}})
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	pinned := key.Public().(ed25519.PublicKey)
	expected := digest(data)
	signature := ed25519.Sign(key, []byte(witnessDomain+expected))
	if summary, err := VerifyWitness(data, expected, pinned, signature); err != nil || summary.Caught != 1 {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
	wrongKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if _, err := VerifyWitness(data, expected, wrongKey, signature); err == nil {
		t.Error("accepted wrong witness key")
	}
	if _, err := VerifyWitness(data, expected, pinned[:31], signature); err == nil {
		t.Error("accepted truncated witness key")
	}
	signature[0] ^= 1
	if _, err := VerifyWitness(data, expected, pinned, signature); err == nil {
		t.Error("accepted tampered witness")
	}
}
func TestCrossLanguageGolden(t *testing.T) {
	data, err := Emit([]Entry{
		{strings.Repeat("c", 64), strings.Repeat("d", 64), "SURVIVED"},
		{strings.Repeat("a", 64), strings.Repeat("b", 64), "CAUGHT"},
	})
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	pin := digest(data)
	publicKey := key.Public().(ed25519.PublicKey)
	signature := ed25519.Sign(key, []byte(witnessDomain+pin))
	const goldenPin = "2e411b9e8e4e0effb0cde2c7cd345f9883fd3fb313e55a5d8d02181566a637b7"
	const goldenPublic = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
	const goldenSignature = "0bc4e87eb73c722937c557045f08deb9ce0d306db29fcf528493bac8538887121504883c2d3c69599e37290322a0334c3c21220a593e1c790ed6505b8e226c02"
	if pin != goldenPin || hex.EncodeToString(publicKey) != goldenPublic || hex.EncodeToString(signature) != goldenSignature {
		t.Fatal("cross-language vector mismatch")
	}
	fixedPublicKey, err := hex.DecodeString(goldenPublic)
	if err != nil {
		t.Fatal(err)
	}
	fixedSignature, err := hex.DecodeString(goldenSignature)
	if err != nil {
		t.Fatal(err)
	}
	if summary, err := VerifyWitness(data, goldenPin, fixedPublicKey, fixedSignature); err != nil || summary != (Summary{Caught: 1, Total: 2}) {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
}

func TestOversizedManifest(t *testing.T) {
	data := bytes.Repeat([]byte(" "), 160001)
	if _, err := Verify(data, digest(data)); err == nil || err.Error() != "manifest digest mismatch" {
		t.Fatalf("oversized manifest must fail the input guard, got %v", err)
	}
}
