package pqccrypto

import (
	"bytes"
	"fmt"
	"testing"
)

// Both algorithms verify the same set of messages through the entry point
// used by ante. Key generation, signing and input preparation are untimed.
func BenchmarkFactorVerify(b *testing.B) {
	domain := []byte("doravota/pqcauth/tx/v1")
	for _, algorithm := range []struct {
		name string
		id   Algorithm
	}{{"ML-DSA-65", AlgorithmMLDSA65}, {"SLH-DSA-SHA2-128s", AlgorithmSLHDSASHA2128s}} {
		type sample struct{ pk, msg, sig, invalid []byte }
		samples := make([]sample, 8)
		for i := range samples {
			pk, sk, err := GenerateKey(algorithm.id, bytes.NewReader(bytes.Repeat([]byte{byte(i + 1)}, 48)))
			if err != nil {
				b.Fatal(err)
			}
			msg := bytes.Repeat([]byte{byte(i)}, 1024)
			var sig []byte
			if algorithm.id == AlgorithmSLHDSASHA2128s {
				sig, err = signSLH(sk, msg, domain, bytes.NewReader(bytes.Repeat([]byte{byte(i)}, 16)))
			} else {
				sig, err = Sign(algorithm.id, sk, msg, domain)
			}
			clear(sk)
			if err != nil {
				b.Fatal(err)
			}
			invalid := bytes.Clone(sig)
			invalid[0] ^= 1
			samples[i] = sample{pk, msg, sig, invalid}
		}
		for _, invalid := range []bool{false, true} {
			mode := "valid"
			if invalid {
				mode = "invalid"
			}
			b.Run(fmt.Sprintf("%s/%s", algorithm.name, mode), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					s := &samples[i%len(samples)]
					sig := s.sig
					if invalid {
						sig = s.invalid
					}
					if err := Verify(algorithm.id, s.pk, s.msg, domain, sig); (err != nil) != invalid {
						b.Fatalf("unexpected verification result: %v", err)
					}
				}
			})
		}
	}
}
