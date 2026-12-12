package hsm

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
	"github.com/andrei-cloud/go_hsm/pkg/variantlmk"
)

const keyBlockLMKByteLen = 32

var (
	errInvalidKeyBlockLMKHex = errors.New("invalid key block LMK hex")
	errInvalidKeyBlockLMKLen = errors.New("key block LMK must be 32 bytes")
)

// LMKType represents the type of LMK: Variant or KeyBlock.
type LMKType int

const (
	// LMKTypeVariant identifies a Thales variant LMK.
	LMKTypeVariant LMKType = iota
	// LMKTypeKeyBlock identifies an AES-256 key-block LMK.
	LMKTypeKeyBlock
)

// LMKEngine defines a unified interface for variant and key-block LMKs.
type LMKEngine interface {
	EncryptUnderLMK(key []byte, keyType string, schemeTag byte, lmkID string) ([]byte, error)
	DecryptUnderLMK(data []byte, keyType string, schemeTag byte, lmkID string) ([]byte, error)
	GetLMKType() LMKType
}

// LMKRegistry holds registered host-side LMK engines indexed by LMK identifier.
type LMKRegistry struct {
	engines map[string]LMKEngine
}

// NewLMKRegistry returns an empty LMKRegistry.
func NewLMKRegistry() *LMKRegistry {
	return &LMKRegistry{
		engines: make(map[string]LMKEngine),
	}
}

// NewDefaultLMKRegistry creates an LMKRegistry preloaded with the default
// variant LMK ("00") and default AES-256 key-block LMK ("01").
func NewDefaultLMKRegistry() (*LMKRegistry, error) {
	reg := NewLMKRegistry()

	if err := reg.RegisterVariantLMK("00"); err != nil {
		return nil, fmt.Errorf("register default variant LMK: %w", err)
	}

	defaultHex := hex.EncodeToString(keyblocklmk.DefaultTestAESLMK)
	if err := reg.RegisterKeyBlockLMK("01", defaultHex); err != nil {
		return nil, fmt.Errorf("register default key block LMK: %w", err)
	}

	return reg, nil
}

// Lookup returns the registered LMKEngine for lmkID.
//
//nolint:ireturn // Lookup intentionally returns the polymorphic LMKEngine interface.
func (r *LMKRegistry) Lookup(lmkID string) (LMKEngine, bool) {
	if r == nil {
		return nil, false
	}

	engine, ok := r.engines[lmkID]

	return engine, ok
}

// RegisterVariantLMK registers a variant LMK provider backed by the default LMK set under lmkID.
func (r *LMKRegistry) RegisterVariantLMK(lmkID string) error {
	lmkSet, err := variantlmk.LoadDefaultLMKSet()
	if err != nil {
		return fmt.Errorf("load default variant LMK set: %w", err)
	}

	r.engines[lmkID] = VariantLMKProvider{lmkSet: lmkSet}

	return nil
}

// RegisterKeyBlockLMK registers an AES-256 key-block LMK provider under lmkID.
func (r *LMKRegistry) RegisterKeyBlockLMK(lmkID, lmkHex string) error {
	lmk, err := hex.DecodeString(lmkHex)
	if err != nil {
		return fmt.Errorf("%w for id %s: %w", errInvalidKeyBlockLMKHex, lmkID, err)
	}

	if len(lmk) != keyBlockLMKByteLen {
		return fmt.Errorf("%w, got %d", errInvalidKeyBlockLMKLen, len(lmk))
	}

	r.engines[lmkID] = KeyBlockLMKProvider{lmk: lmk}

	return nil
}

// VariantLMKProvider implements LMKEngine using the variant LMK scheme.
type VariantLMKProvider struct {
	lmkSet variantlmk.LMKSet
}

// EncryptUnderLMK encrypts key under the variant LMK.
func (p VariantLMKProvider) EncryptUnderLMK(
	key []byte,
	keyType string,
	schemeTag byte,
	_ string,
) ([]byte, error) {
	encrypted, err := variantlmk.EncryptKeyUnderScheme(keyType, schemeTag, key, p.lmkSet, false)
	if err != nil {
		return nil, fmt.Errorf("encrypt under variant LMK: %w", err)
	}

	return encrypted, nil
}

// DecryptUnderLMK decrypts data under the variant LMK.
func (p VariantLMKProvider) DecryptUnderLMK(
	data []byte,
	keyType string,
	schemeTag byte,
	_ string,
) ([]byte, error) {
	decrypted, err := variantlmk.DecryptKeyUnderScheme(keyType, schemeTag, data, p.lmkSet, false)
	if err != nil {
		return nil, fmt.Errorf("decrypt under variant LMK: %w", err)
	}

	return decrypted, nil
}

// GetLMKType returns LMKTypeVariant.
func (p VariantLMKProvider) GetLMKType() LMKType {
	return LMKTypeVariant
}

// KeyBlockLMKProvider implements LMKEngine for AES-256 key-block LMK wrap/unwrap operations.
type KeyBlockLMKProvider struct {
	lmk []byte
}

// EncryptUnderLMK encrypts clear key into a key block under the LMK using a default header.
func (p KeyBlockLMKProvider) EncryptUnderLMK(
	key []byte,
	keyType string,
	_ byte,
	_ string,
) ([]byte, error) {
	header := keyblocklmk.Header{
		Version:        'S',
		KeyUsage:       keyType,
		Algorithm:      'A',
		ModeOfUse:      'B',
		KeyVersionNum:  "00",
		Exportability:  'N',
		OptionalBlocks: 0,
		KeyContext:     '1',
	}

	wrapped, err := keyblocklmk.WrapKeyBlock(p.lmk, header, nil, key)
	if err != nil {
		return nil, fmt.Errorf("wrap key block: %w", err)
	}

	return wrapped, nil
}

// DecryptUnderLMK unwraps a key block under the LMK and returns the clear key.
func (p KeyBlockLMKProvider) DecryptUnderLMK(
	data []byte,
	_ string,
	_ byte,
	_ string,
) ([]byte, error) {
	_, clearKey, err := keyblocklmk.UnwrapKeyBlock(p.lmk, data)
	if err != nil {
		return nil, fmt.Errorf("unwrap key block: %w", err)
	}

	return clearKey, nil
}

// WrapWithHeader encrypts clear key into a key block using the provided header.
func (p KeyBlockLMKProvider) WrapWithHeader(header keyblocklmk.Header, key []byte) ([]byte, error) {
	wrapped, err := keyblocklmk.WrapKeyBlock(p.lmk, header, nil, key)
	if err != nil {
		return nil, fmt.Errorf("wrap key block with header: %w", err)
	}

	return wrapped, nil
}

// GetLMKType returns LMKTypeKeyBlock.
func (p KeyBlockLMKProvider) GetLMKType() LMKType {
	return LMKTypeKeyBlock
}
