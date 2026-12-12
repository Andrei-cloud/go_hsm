package crypto

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestGenerateKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		bits      int
		parity    bool
		wantBytes int
		wantErr   error
	}{
		{name: "single length with odd parity", bits: KeyLength64, parity: true, wantBytes: 8, wantErr: nil},
		{name: "double length with odd parity", bits: KeyLength128, parity: true, wantBytes: 16, wantErr: nil},
		{name: "triple length without parity", bits: KeyLength192, parity: false, wantBytes: 24, wantErr: nil},
		{name: "invalid length", bits: 32, parity: true, wantBytes: 0, wantErr: ErrInvalidKeyLength},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			keyHex, kcvHex, err := GenerateKey(testCase.bits, testCase.parity)
			if testCase.wantErr != nil {
				if !errors.Is(err, testCase.wantErr) {
					t.Fatalf("GenerateKey() error = %v, want %v", err, testCase.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("GenerateKey() unexpected error: %v", err)
			}

			raw, err := hex.DecodeString(keyHex)
			if err != nil {
				t.Fatalf("invalid key hex: %v", err)
			}

			if len(raw) != testCase.wantBytes {
				t.Errorf("key len = %d, want %d", len(raw), testCase.wantBytes)
			}

			if testCase.parity && !ValidateKeyParity(raw) {
				t.Error("expected generated key to have valid odd parity")
			}

			if len(kcvHex) != KCVLength*2 {
				t.Errorf("kcv hex len = %d, want %d", len(kcvHex), KCVLength*2)
			}
		})
	}
}

func TestCalculateKCV(t *testing.T) {
	t.Parallel()

	// Known DES KCV vector: 0123456789ABCDEFFEDCBA9876543210 -> 08D7B4.
	key, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}

	kcv := CalculateKCV(key)
	if got := strings.ToUpper(hex.EncodeToString(kcv)); got != "08D7B4" {
		t.Fatalf("CalculateKCV = %s, want 08D7B4", got)
	}

	// Empty key returns 3 zero bytes.
	if got := hex.EncodeToString(CalculateKCV(nil)); got != "000000" {
		t.Fatalf("CalculateKCV(nil) = %s, want 000000", got)
	}
}

func TestSplitAndCombineComponents(t *testing.T) {
	t.Parallel()

	orig := "0123456789abcdeffedcba9876543210"

	comps, kcvHex, err := SplitKey(orig, 3)
	if err != nil {
		t.Fatalf("SplitKey() error = %v", err)
	}

	if len(comps) != 3 {
		t.Fatalf("component count = %d, want 3", len(comps))
	}

	if strings.ToUpper(kcvHex) != "08D7B4" {
		t.Fatalf("SplitKey KCV = %s, want 08D7B4", kcvHex)
	}

	if !ValidateComponentConsistency(orig, comps) {
		t.Fatal("ValidateComponentConsistency returned false for valid split")
	}

	recombined, err := CombineComponents(comps)
	if err != nil {
		t.Fatalf("CombineComponents() error = %v", err)
	}

	if !strings.EqualFold(recombined, orig) {
		t.Fatalf("CombineComponents() = %s, want %s", recombined, orig)
	}
}
