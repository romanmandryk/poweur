package cli

import (
	"encoding/json"
	"testing"

	idpkg "github.com/poweur/identity"
)

func TestIsSealV1(t *testing.T) {
	doc := func(alg string) []byte {
		raw, _ := json.Marshal(idpkg.SealedDocument{Version: idpkg.HistoryVersion, Alg: alg, EphemeralPublicKey: "e", Nonce: "n", Ciphertext: "c"})
		return raw
	}
	if !isSealV1(doc(idpkg.SealAlgorithm)) {
		t.Fatal("a v1 document was not recognised")
	}
	if isSealV1(doc(idpkg.SealAlgorithmV2)) {
		t.Fatal("a v2 document was taken for v1")
	}
	if isSealV1([]byte("not json")) {
		t.Fatal("garbage was taken for v1")
	}
}
