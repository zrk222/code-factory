package mutationproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
)

const schema = "factory.mutation-set.v1"
const witnessDomain = "factory.mutation-witness.v1\n"

type Entry struct {
	TrialSHA256   string
	ReceiptSHA256 string
	Outcome       string
}

type Summary struct {
	Caught int
	Total  int
}

type manifest struct {
	Entries [][]string `json:"entries"`
	Schema  string     `json:"schema"`
}

func isDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validate(m manifest) (Summary, error) {
	if m.Schema != schema || len(m.Entries) == 0 || len(m.Entries) > 1000 {
		return Summary{}, errors.New("invalid schema or entry count")
	}
	receipts := make(map[string]bool, len(m.Entries))
	summary := Summary{Total: len(m.Entries)}
	previous := ""
	for _, row := range m.Entries {
		if len(row) != 3 || !isDigest(row[0]) || !isDigest(row[1]) {
			return Summary{}, errors.New("invalid entry")
		}
		if row[0] <= previous || receipts[row[1]] {
			return Summary{}, errors.New("unordered or duplicate digest")
		}
		previous = row[0]
		receipts[row[1]] = true
		switch row[2] {
		case "CAUGHT":
			summary.Caught++
		case "SURVIVED":
		default:
			return Summary{}, errors.New("invalid outcome")
		}
	}
	return summary, nil
}

// Emit validates entries and emits canonical manifest bytes in trial digest order.
func Emit(entries []Entry) ([]byte, error) {
	if len(entries) == 0 || len(entries) > 1000 {
		return nil, errors.New("invalid entry count")
	}
	rows := make([][]string, len(entries))
	for i, entry := range entries {
		rows[i] = []string{entry.TrialSHA256, entry.ReceiptSHA256, entry.Outcome}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	m := manifest{Entries: rows, Schema: schema}
	if _, err := validate(m); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// Verify requires an independently supplied digest and strictly canonical manifest bytes.
func Verify(data []byte, expectedSHA256 string) (Summary, error) {
	if len(data) > 160000 || !isDigest(expectedSHA256) || digest(data) != expectedSHA256 {
		return Summary{}, errors.New("manifest digest mismatch")
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Summary{}, err
	}
	summary, err := validate(m)
	if err != nil {
		return Summary{}, err
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(data, canonical) {
		return Summary{}, errors.New("noncanonical manifest")
	}
	return summary, nil
}

// VerifyWitness verifies a detached signature using an independently pinned raw Ed25519 key.
func VerifyWitness(data []byte, expectedSHA256 string, publicKey, signature []byte) (Summary, error) {
	summary, err := Verify(data, expectedSHA256)
	if err != nil {
		return Summary{}, err
	}
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(publicKey), []byte(witnessDomain+expectedSHA256), signature) {
		return Summary{}, errors.New("invalid witness signature")
	}
	return summary, nil
}
