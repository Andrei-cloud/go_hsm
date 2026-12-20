package hsm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
	"github.com/andrei-cloud/go_hsm/pkg/variantlmk"
)

const (
	keyBlockLMKByteLen = 32
	lmkIDLen           = 2

	// DefaultVariantLMKID is the default variant LMK slot ("00").
	DefaultVariantLMKID = "00"
	// DefaultKeyBlockLMKID is the default AES-256 key-block LMK slot ("01").
	DefaultKeyBlockLMKID = "01"
)

var (
	errInvalidKeyBlockLMKHex = errors.New("invalid key block LMK hex")
	errInvalidKeyBlockLMKLen = errors.New("key block LMK must be 32 bytes")

	// ErrInvalidLMKID is returned when an LMK identifier is malformed or not registered (HSM error 13).
	ErrInvalidLMKID = errors.New("invalid LMK identifier")
	// ErrIncompatibleKeyBlockLMKID is returned when a key block LMK ID does not match the target LMK (HSM error A3).
	ErrIncompatibleKeyBlockLMKID = errors.New("incompatible key block LMK identifier")
	// ErrIncompatibleLMKScheme is returned when an operation mixes variant and key-block LMKs (HSM error A1).
	ErrIncompatibleLMKScheme = errors.New("incompatible LMK schemes")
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

// LMKRegistry holds registered host-side LMK engines indexed by 2-digit LMK identifier.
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

	if err := reg.RegisterVariantLMK(DefaultVariantLMKID); err != nil {
		return nil, fmt.Errorf("register default variant LMK: %w", err)
	}

	defaultHex := hex.EncodeToString(keyblocklmk.DefaultTestAESLMK)
	if err := reg.RegisterKeyBlockLMK(DefaultKeyBlockLMKID, defaultHex); err != nil {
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

// LookupKeyBlock returns the KeyBlockLMKProvider registered under lmkID.
// If lmkID is malformed or missing it returns ErrInvalidLMKID; if lmkID is a
// variant LMK it returns ErrIncompatibleKeyBlockLMKID.
func (r *LMKRegistry) LookupKeyBlock(lmkID string) (KeyBlockLMKProvider, error) {
	if _, err := parseLMKID(lmkID); err != nil {
		return KeyBlockLMKProvider{}, err
	}

	engine, found := r.Lookup(lmkID)
	if !found {
		return KeyBlockLMKProvider{}, fmt.Errorf("%w: %s", ErrInvalidLMKID, lmkID)
	}

	provider, isKB := engine.(KeyBlockLMKProvider)
	if !isKB || engine.GetLMKType() != LMKTypeKeyBlock {
		return KeyBlockLMKProvider{}, fmt.Errorf("%w: LMK %s is not a key-block LMK", ErrIncompatibleKeyBlockLMKID, lmkID)
	}

	return provider, nil
}

// RegisterVariantLMK registers a variant LMK provider backed by the default LMK set under lmkID.
func (r *LMKRegistry) RegisterVariantLMK(lmkID string) error {
	if _, err := parseLMKID(lmkID); err != nil {
		return err
	}

	lmkSet, err := variantlmk.LoadDefaultLMKSet()
	if err != nil {
		return fmt.Errorf("load default variant LMK set: %w", err)
	}

	r.engines[lmkID] = VariantLMKProvider{lmkSet: lmkSet}

	return nil
}

// RegisterKeyBlockLMK registers an AES-256 key-block LMK provider under lmkID.
func (r *LMKRegistry) RegisterKeyBlockLMK(lmkID, lmkHex string) error {
	lmkNum, err := parseLMKID(lmkID)
	if err != nil {
		return err
	}

	lmk, err := hex.DecodeString(lmkHex)
	if err != nil {
		return fmt.Errorf("%w for id %s: %w", errInvalidKeyBlockLMKHex, lmkID, err)
	}

	if len(lmk) != keyBlockLMKByteLen {
		return fmt.Errorf("%w, got %d", errInvalidKeyBlockLMKLen, len(lmk))
	}

	r.engines[lmkID] = KeyBlockLMKProvider{
		lmk:      lmk,
		lmkID:    lmkID,
		lmkIDNum: lmkNum,
	}

	return nil
}

func parseLMKID(lmkID string) (byte, error) {
	if len(lmkID) != lmkIDLen || lmkID[0] < '0' || lmkID[0] > '9' || lmkID[1] < '0' || lmkID[1] > '9' {
		return 0, fmt.Errorf("%w: %q", ErrInvalidLMKID, lmkID)
	}

	val, err := strconv.Atoi(lmkID)
	if err != nil {
		return 0, fmt.Errorf("%w: %q", ErrInvalidLMKID, lmkID)
	}

	return byte(val), nil //nolint:gosec // 2 ASCII digits are in 0..99.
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
	lmk      []byte
	lmkID    string
	lmkIDNum byte
}

// EncryptUnderLMK encrypts clear key into a key block under the LMK using a default header.
func (p KeyBlockLMKProvider) EncryptUnderLMK(
	key []byte,
	keyType string,
	_ byte,
	_ string,
) ([]byte, error) {
	header := keyblocklmk.Header{
		Version:        keyblocklmk.VersionAES,
		KeyUsage:       keyType,
		Algorithm:      'A',
		ModeOfUse:      'B',
		KeyVersionNum:  "00",
		Exportability:  'N',
		OptionalBlocks: 0,
		KeyContext:     p.lmkIDNum,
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
	return p.WrapWithOptions(header, nil, key)
}

// WrapWithOptions encrypts clear key into a key block with optional blocks using this LMK's ID.
func (p KeyBlockLMKProvider) WrapWithOptions(
	header keyblocklmk.Header,
	optBlocks []keyblocklmk.OptionalBlock,
	key []byte,
) ([]byte, error) {
	if header.Version == 0 {
		header.Version = keyblocklmk.VersionAES
	}

	if p.lmkID != "" {
		header.KeyContext = p.lmkIDNum
	}

	wrapped, err := keyblocklmk.WrapKeyBlock(p.lmk, header, optBlocks, key)
	if err != nil {
		return nil, fmt.Errorf("wrap key block with header: %w", err)
	}

	return wrapped, nil
}

// UnwrapWithRawHeader unwraps a Thales 'S' key block under this LMK and returns its Header,
// raw 16-byte ASCII header, and clear key.
func (p KeyBlockLMKProvider) UnwrapWithRawHeader(data []byte) (*keyblocklmk.Header, []byte, []byte, error) {
	header, rawHeader, clearKey, err := keyblocklmk.UnwrapKeyBlockWithRawHeader(p.lmk, data)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unwrap key block: %w", err)
	}

	return header, rawHeader, clearKey, nil
}

// EncryptPIN encrypts a clear PIN under this AES-256 key-block LMK ('J' + 32H format).
func (p KeyBlockLMKProvider) EncryptPIN(pin, account string) (string, error) {
	enc, err := cryptoutils.EncryptPINUnderAESLMK(p.lmk, pin, account)
	if err != nil {
		return "", fmt.Errorf("encrypt pin under key block lmk %s: %w", p.lmkID, err)
	}

	return enc, nil
}

// DecryptPIN decrypts a 'J' + 32H PIN encrypted under this AES-256 key-block LMK.
func (p KeyBlockLMKProvider) DecryptPIN(enc, account string) (string, error) {
	pin, err := cryptoutils.DecryptPINUnderAESLMK(p.lmk, enc, account)
	if err != nil {
		return "", fmt.Errorf("decrypt pin under key block lmk %s: %w", p.lmkID, err)
	}

	return pin, nil
}

// GetLMKType returns LMKTypeKeyBlock.
func (p KeyBlockLMKProvider) GetLMKType() LMKType {
	return LMKTypeKeyBlock
}
