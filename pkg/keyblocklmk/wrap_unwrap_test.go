package keyblocklmk

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
)

// Test LMK for consistent testing.
const testLMKHex = "9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A"

func getTestLMK() []byte {
	lmk, _ := hex.DecodeString(testLMKHex)

	return lmk
}

// TestWrapUnwrapRoundTrip tests that wrapping and unwrapping a key returns the original key.
func TestWrapUnwrapRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		key    []byte
		header Header
	}{
		{
			name: "AES-128 key Thales S format",
			key:  []byte("0123456789ABCDEF"), // 16 bytes
			header: Header{
				Version:       VersionAES,
				KeyUsage:      "B0",
				Algorithm:     'A',
				ModeOfUse:     'E',
				KeyVersionNum: "00",
				Exportability: 'S',
				KeyContext:    1,
			},
		},
		{
			name: "AES-192 key Thales S format",
			key:  []byte("0123456789ABCDEF01234567"), // 24 bytes
			header: Header{
				Version:       VersionAES,
				KeyUsage:      "B1",
				Algorithm:     'A',
				ModeOfUse:     'E',
				KeyVersionNum: "00",
				Exportability: 'S',
				KeyContext:    1,
			},
		},
		{
			name: "AES-256 key Thales S format",
			key:  []byte("0123456789ABCDEF0123456789ABCDEF"), // 32 bytes
			header: Header{
				Version:       VersionAES,
				KeyUsage:      "B2",
				Algorithm:     'A',
				ModeOfUse:     'E',
				KeyVersionNum: "00",
				Exportability: 'S',
				KeyContext:    1,
			},
		},
		{
			name: "3DES key Thales S format",
			key:  []byte("0123456789ABCDEF01234567"), // 24 bytes for 3DES
			header: Header{
				Version:       VersionAES,
				KeyUsage:      "P0",
				Algorithm:     'T',
				ModeOfUse:     'E',
				KeyVersionNum: "00",
				Exportability: 'S',
				KeyContext:    1,
			},
		},
	}

	lmk := getTestLMK()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			keyBlock, err := WrapKeyBlock(lmk, tt.header, nil, tt.key)
			if err != nil {
				t.Fatalf("WrapKeyBlock failed: %v", err)
			}

			// Verify bytes 1-4 of header encode actual block length (excluding 'S').
			wantLenField := fmt.Sprintf("%04d", len(keyBlock)-1)
			if gotLen := string(keyBlock[2:6]); gotLen != wantLenField {
				t.Fatalf("declared length = %q, want %q", gotLen, wantLenField)
			}

			// Verify LMK ID bytes 14-15 match numeric KeyContext.
			if gotLMK := string(keyBlock[15:17]); gotLMK != tt.header.LMKID() {
				t.Fatalf("header LMK ID = %q, want %q", gotLMK, tt.header.LMKID())
			}

			header, clearKey, err := UnwrapKeyBlock(lmk, keyBlock)
			if err != nil {
				t.Fatalf("UnwrapKeyBlock failed: %v", err)
			}

			if !bytes.Equal(clearKey, tt.key) {
				t.Errorf("Key mismatch: expected %X, got %X", tt.key, clearKey)
			}

			if *header != tt.header {
				t.Errorf("Header mismatch: expected %+v, got %+v", tt.header, *header)
			}
		})
	}
}

// TestWrapKeyBlockFormat tests that the wrap function produces correctly formatted key blocks.
func TestWrapKeyBlockFormat(t *testing.T) {
	t.Parallel()

	lmk := getTestLMK()
	key := []byte("0123456789ABCDEF")
	header := Header{
		Version:       VersionAES,
		KeyUsage:      "B0",
		Algorithm:     'A',
		ModeOfUse:     'E',
		KeyVersionNum: "00",
		Exportability: 'S',
		KeyContext:    1,
	}

	keyBlockS, err := WrapKeyBlock(lmk, header, nil, key)
	if err != nil {
		t.Fatalf("WrapKeyBlock failed for S format: %v", err)
	}

	if len(keyBlockS) == 0 || keyBlockS[0] != 'S' {
		t.Error("Thales S format key block should start with 'S'")
	}

	// For 16-byte key: 2B length + 16B key = 18B -> padded to 32B -> 64 hex chars ciphertext.
	// Body: 16 header + 64 ciphertext + 16 MAC = 96 chars; total with 'S' = 97 chars.
	if len(keyBlockS) != 97 {
		t.Errorf("Thales S format key block length = %d, want 97", len(keyBlockS))
	}

	if string(keyBlockS[1:17]) != "10096B0AE00S0001" {
		t.Errorf("header = %q, want %q", string(keyBlockS[1:17]), "10096B0AE00S0001")
	}
}

// TestMACValidation tests that MAC validation correctly fails for corrupted key blocks.
func TestMACValidation(t *testing.T) {
	t.Parallel()

	lmk := getTestLMK()
	key := []byte("0123456789ABCDEF")
	header := Header{
		Version:       VersionAES,
		KeyUsage:      "B0",
		Algorithm:     'A',
		ModeOfUse:     'E',
		KeyVersionNum: "00",
		Exportability: 'S',
		KeyContext:    1,
	}

	keyBlock, err := WrapKeyBlock(lmk, header, nil, key)
	if err != nil {
		t.Fatalf("WrapKeyBlock failed: %v", err)
	}

	if _, _, err = UnwrapKeyBlock(lmk, keyBlock); err != nil {
		t.Fatalf("UnwrapKeyBlock failed for valid key block: %v", err)
	}

	corruptedKeyBlock := append([]byte(nil), keyBlock...)
	tail := &corruptedKeyBlock[len(corruptedKeyBlock)-1]

	if *tail == '0' {
		*tail = '1'
	} else {
		*tail = '0'
	}

	_, _, err = UnwrapKeyBlock(lmk, corruptedKeyBlock)
	if !errors.Is(err, ErrMACVerificationFailed) {
		t.Errorf("Expected ErrMACVerificationFailed, got: %v", err)
	}
}

// TestDifferentKeySizes tests wrapping and unwrapping keys of different sizes.
func TestDifferentKeySizes(t *testing.T) {
	t.Parallel()

	lmk := getTestLMK()
	header := Header{
		Version:       VersionAES,
		KeyUsage:      "B0",
		Algorithm:     'A',
		ModeOfUse:     'E',
		KeyVersionNum: "00",
		Exportability: 'S',
		KeyContext:    1,
	}

	keySizes := []int{8, 14, 16, 24, 32, 40}

	for _, size := range keySizes {
		t.Run(fmt.Sprintf("KeySize_%d_bytes", size), func(t *testing.T) {
			t.Parallel()

			key := make([]byte, size)
			for i := range key {
				key[i] = byte(i % 256)
			}

			keyBlock, err := WrapKeyBlock(lmk, header, nil, key)
			if err != nil {
				t.Fatalf("WrapKeyBlock failed for %d-byte key: %v", size, err)
			}

			_, clearKey, err := UnwrapKeyBlock(lmk, keyBlock)
			if err != nil {
				t.Fatalf("UnwrapKeyBlock failed for %d-byte key: %v", size, err)
			}

			if !bytes.Equal(clearKey, key) {
				t.Errorf("Key mismatch for %d-byte key: expected %X, got %X", size, key, clearKey)
			}
		})
	}
}

// TestInvalidInputs tests error handling for invalid inputs and malformed blocks.
func TestInvalidInputs(t *testing.T) {
	t.Parallel()

	lmk := getTestLMK()
	header := Header{
		Version:       VersionAES,
		KeyUsage:      "B0",
		Algorithm:     'A',
		ModeOfUse:     'E',
		KeyVersionNum: "00",
		Exportability: 'S',
		KeyContext:    1,
	}

	if _, err := WrapKeyBlock(lmk, header, nil, []byte{}); !errors.Is(err, ErrKeyBlockFormat) {
		t.Errorf("expected ErrKeyBlockFormat for empty key, got %v", err)
	}

	invalidHeader := header
	invalidHeader.KeyUsage = ""
	if _, err := WrapKeyBlock(lmk, invalidHeader, nil, []byte("test")); !errors.Is(err, ErrKeyBlockFormat) {
		t.Errorf("expected ErrKeyBlockFormat for invalid header, got %v", err)
	}

	badContext := header

	badContext.KeyContext = 100
	if _, err := WrapKeyBlock(lmk, badContext, nil, []byte("01234567")); !errors.Is(err, ErrKeyBlockFormat) {
		t.Errorf("expected ErrKeyBlockFormat for KeyContext > 99, got %v", err)
	}

	malformedCases := []struct {
		name  string
		block []byte
	}{
		{"empty", []byte{}},
		{"short", []byte("short")},
		{"wrong scheme prefix", []byte("R10064B0AE00S0001000000000000000000000000000000000000000000000000")},
		{"zero length header", []byte("S10000B0AE00S0001000000000000000000000000000000000000000000000000")},
		{"mismatched length", []byte("S10099B0AE00S0001000000000000000000000000000000000000000000000000")},
		{"non-block-aligned ciphertext", []byte("S10066B0AE00S000100000000000000000000000000000000000000000000000000")},
		{"non-digit LMK ID", []byte("S10064B0AE00S00XX000000000000000000000000000000000000000000000000")},
	}

	for _, testCase := range malformedCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			_, _, err := UnwrapKeyBlock(lmk, testCase.block)
			if !errors.Is(err, ErrKeyBlockFormat) {
				t.Errorf("UnwrapKeyBlock(%s) err = %v, want ErrKeyBlockFormat", testCase.name, err)
			}
		})
	}
}

// BenchmarkWrapKeyBlock benchmarks the WrapKeyBlock function.
func BenchmarkWrapKeyBlock(b *testing.B) {
	lmk := getTestLMK()
	key := []byte("0123456789ABCDEF")
	header := Header{
		Version:       VersionAES,
		KeyUsage:      "B0",
		Algorithm:     'A',
		ModeOfUse:     'E',
		KeyVersionNum: "00",
		Exportability: 'S',
		KeyContext:    1,
	}

	b.ResetTimer()

	for range b.N {
		if _, err := WrapKeyBlock(lmk, header, nil, key); err != nil {
			b.Fatalf("WrapKeyBlock failed: %v", err)
		}
	}
}

// BenchmarkUnwrapKeyBlock benchmarks the UnwrapKeyBlock function.
func BenchmarkUnwrapKeyBlock(b *testing.B) {
	lmk := getTestLMK()
	key := []byte("0123456789ABCDEF")
	header := Header{
		Version:       VersionAES,
		KeyUsage:      "B0",
		Algorithm:     'A',
		ModeOfUse:     'E',
		KeyVersionNum: "00",
		Exportability: 'S',
		KeyContext:    1,
	}

	keyBlock, err := WrapKeyBlock(lmk, header, nil, key)
	if err != nil {
		b.Fatalf("WrapKeyBlock failed: %v", err)
	}

	b.ResetTimer()

	for range b.N {
		if _, _, err := UnwrapKeyBlock(lmk, keyBlock); err != nil {
			b.Fatalf("UnwrapKeyBlock failed: %v", err)
		}
	}
}
