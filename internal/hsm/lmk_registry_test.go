package hsm

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
)

func TestDefaultLMKRegistry_VariantRoundTrip(t *testing.T) {
	t.Parallel()

	reg, err := NewDefaultLMKRegistry()
	if err != nil {
		t.Fatalf("NewDefaultLMKRegistry() error = %v", err)
	}

	engine, found := reg.Lookup("00")
	if !found {
		t.Fatal("expected LMK 00 to be registered")
	}

	if engine.GetLMKType() != LMKTypeVariant {
		t.Fatalf("LMK 00 type = %v, want LMKTypeVariant", engine.GetLMKType())
	}

	clearKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	if err != nil {
		t.Fatalf("decode clear key: %v", err)
	}

	enc, err := engine.EncryptUnderLMK(clearKey, "001", 'U', "00")
	if err != nil {
		t.Fatalf("EncryptUnderLMK failed: %v", err)
	}

	dec, err := engine.DecryptUnderLMK(enc, "001", 'U', "00")
	if err != nil {
		t.Fatalf("DecryptUnderLMK failed: %v", err)
	}

	if !bytes.Equal(dec, clearKey) {
		t.Fatalf("decrypted key = %x, want %x", dec, clearKey)
	}
}

func TestDefaultLMKRegistry_KeyBlockRoundTrip(t *testing.T) {
	t.Parallel()

	reg, err := NewDefaultLMKRegistry()
	if err != nil {
		t.Fatalf("NewDefaultLMKRegistry() error = %v", err)
	}

	engine, found := reg.Lookup("01")
	if !found {
		t.Fatal("expected LMK 01 to be registered")
	}

	if engine.GetLMKType() != LMKTypeKeyBlock {
		t.Fatalf("LMK 01 type = %v, want LMKTypeKeyBlock", engine.GetLMKType())
	}

	kbProvider, isKB := engine.(KeyBlockLMKProvider)
	if !isKB {
		t.Fatal("expected LMK 01 to be KeyBlockLMKProvider")
	}

	clearKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	if err != nil {
		t.Fatalf("decode clear key: %v", err)
	}

	header := keyblocklmk.Header{
		Version:        '1',
		KeyUsage:       "P0",
		Algorithm:      'T',
		ModeOfUse:      'B',
		KeyVersionNum:  "00",
		Exportability:  'N',
		OptionalBlocks: 0,
		KeyContext:     0,
	}

	wrapped, err := kbProvider.WrapWithHeader(header, clearKey)
	if err != nil {
		t.Fatalf("WrapWithHeader failed: %v", err)
	}

	unwrapped, err := engine.DecryptUnderLMK(wrapped, "", 'S', "01")
	if err != nil {
		t.Fatalf("DecryptUnderLMK failed: %v", err)
	}

	if !bytes.Equal(unwrapped, clearKey) {
		t.Fatalf("unwrapped key = %x, want %x", unwrapped, clearKey)
	}
}

func TestLMKRegistry_InvalidKeyBlockLMK(t *testing.T) {
	t.Parallel()

	custom := NewLMKRegistry()
	if err := custom.RegisterKeyBlockLMK("02", "not-hex"); err == nil {
		t.Error("expected error for invalid hex")
	}

	if err := custom.RegisterKeyBlockLMK("02", "01020304"); err == nil {
		t.Error("expected error for short key block LMK")
	}
}
