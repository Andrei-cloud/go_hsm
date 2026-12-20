// Package hsm provides the HSM service implementation and key management.
package hsm

import (
	"errors"
	"fmt"

	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
	"github.com/andrei-cloud/go_hsm/pkg/variantlmk"
)

// FirmwareVersion is the constant firmware version for the HSM.
const FirmwareVersion = "7000-E000"

var errNilHSMInstance = errors.New("hsm instance is nil")

// UnwrappedKeyBlock holds the parsed header, raw 16-byte ASCII header, and clear key
// produced by unwrapping a Thales 'S' key block.
type UnwrappedKeyBlock struct {
	Header    *keyblocklmk.Header
	RawHeader []byte
	ClearKey  []byte
}

// HSMInterface defines the interface for HSM operations.
type HSMInterface interface {
	// GenerateRandomKey generates a cryptographically secure random key of the specified length.
	GenerateRandomKey(length int) ([]byte, error)

	// EncryptKeyWithVariantScheme encrypts key data under a variant LMK using a specific key type and scheme tag.
	EncryptKeyWithVariantScheme(keyData []byte, keyTypeStr string, schemeTag byte) ([]byte, error)

	// DecryptKeyWithVariantScheme decrypts key data that was encrypted under a variant LMK.
	DecryptKeyWithVariantScheme(
		encryptedKeyData []byte,
		keyTypeStr string,
		schemeTag byte,
	) ([]byte, error)

	// FirmwareVersion returns the HSM firmware version.
	FirmwareVersion() string

	// EncryptPINUnderLMK encrypts a clear PIN under LMK pair 02-03, bound to the
	// 12-digit account number (go_hsm's own encoding, see cryptoutils.EncryptPINUnderLMK).
	EncryptPINUnderLMK(pin, account string) (string, error)

	// DecryptPINUnderLMK opens a PIN encrypted by EncryptPINUnderLMK for the same account.
	DecryptPINUnderLMK(enc, account string) (string, error)

	// EncryptPINUnderKeyBlockLMK encrypts a clear PIN under the AES key-block LMK identified by lmkID
	// (defaulting to DefaultKeyBlockLMKID when empty), returning payShield v3.4 'J' + 32H format.
	EncryptPINUnderKeyBlockLMK(pin, account, lmkID string) (string, error)

	// DecryptPINUnderKeyBlockLMK opens a 'J' + 32H PIN under the AES key-block LMK identified by lmkID.
	DecryptPINUnderKeyBlockLMK(enc, account, lmkID string) (string, error)

	// WrapKeyBlock wraps a clear key into a Thales 'S' key block under the specified key-block LMK.
	WrapKeyBlock(
		header keyblocklmk.Header,
		optBlocks []keyblocklmk.OptionalBlock,
		key []byte,
		lmkID string,
	) ([]byte, error)

	// UnwrapKeyBlock unwraps a Thales 'S' key block, verifying LMK ID consistency when lmkID is non-empty,
	// and returns the parsed header, raw 16-byte ASCII header, and clear key.
	UnwrapKeyBlock(keyBlock []byte, lmkID string) (UnwrappedKeyBlock, error)

	// LMKType reports the LMKType registered under lmkID.
	LMKType(lmkID string) (LMKType, bool)
}

// HSM represents the hardware security module server.
// It holds the Variant LMK set, host-side LMKRegistry (including key-block LMKs),
// firmware version, and PCI compliance mode.
type HSM struct {
	VariantLmkSet   variantlmk.LMKSet
	lmkRegistry     *LMKRegistry
	PciMode         bool
	firmwareVersion string
}

// NewHSM creates a new HSM instance with default Variant ("00") and Key-Block ("01") LMKs.
func NewHSM(firmwareVersion string, pciMode bool) (*HSM, error) {
	reg, err := NewDefaultLMKRegistry()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize default lmk registry: %w", err)
	}

	return NewHSMWithRegistry(firmwareVersion, pciMode, reg)
}

// NewHSMWithRegistry creates a new HSM instance backed by the provided LMKRegistry.
func NewHSMWithRegistry(firmwareVersion string, pciMode bool, reg *LMKRegistry) (*HSM, error) {
	variantLmkSet, err := variantlmk.LoadDefaultLMKSet()
	if err != nil {
		return nil, fmt.Errorf("failed to load default variant lmk set: %w", err)
	}

	if reg == nil {
		reg, err = NewDefaultLMKRegistry()
		if err != nil {
			return nil, fmt.Errorf("failed to initialize default lmk registry: %w", err)
		}
	}

	return &HSM{
		VariantLmkSet:   variantLmkSet,
		lmkRegistry:     reg,
		PciMode:         pciMode,
		firmwareVersion: firmwareVersion,
	}, nil
}

// GenerateRandomKey generates a cryptographically secure random key of the specified length.
func (h *HSM) GenerateRandomKey(length int) ([]byte, error) {
	return cryptoutils.GenerateRandomKey(length)
}

// EncryptKeyWithVariantScheme encrypts key data under a variant LMK using a specific key type and scheme tag ('U' or 'T').
func (h *HSM) EncryptKeyWithVariantScheme(
	keyData []byte,
	keyTypeStr string,
	schemeTag byte,
) ([]byte, error) {
	if h == nil {
		return nil, errNilHSMInstance
	}

	keyTypeDetails, err := variantlmk.GetKeyTypeDetails(keyTypeStr, h.PciMode)
	if err != nil {
		return nil, fmt.Errorf("failed to get key type details: %w", err)
	}

	if keyTypeDetails.LMKPair < 0 || keyTypeDetails.LMKPair >= len(h.VariantLmkSet) {
		return nil, fmt.Errorf(
			"invalid lmk pair index %d for key type %s",
			keyTypeDetails.LMKPair,
			keyTypeStr,
		)
	}

	baseLMKPair := h.VariantLmkSet[keyTypeDetails.LMKPair]

	keyTypeVariantedLMK, err := baseLMKPair.ApplyVariant(keyTypeDetails.VariantID)
	if err != nil {
		return nil, fmt.Errorf("failed to apply key type variant to lmk: %w", err)
	}

	encryptedKey, err := variantlmk.EncryptUnderVariantLMK(keyData, keyTypeVariantedLMK, schemeTag)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt key under variant lmk scheme: %w", err)
	}

	return encryptedKey, nil
}

// DecryptKeyWithVariantScheme decrypts key data that was encrypted under a variant LMK
// using a specific key type and scheme tag ('U' or 'T').
func (h *HSM) DecryptKeyWithVariantScheme(
	encryptedKeyData []byte,
	keyTypeStr string,
	schemeTag byte,
) ([]byte, error) {
	if h == nil {
		return nil, errNilHSMInstance
	}

	keyTypeDetails, err := variantlmk.GetKeyTypeDetails(keyTypeStr, h.PciMode)
	if err != nil {
		return nil, fmt.Errorf("failed to get key type details: %w", err)
	}

	if keyTypeDetails.LMKPair < 0 || keyTypeDetails.LMKPair >= len(h.VariantLmkSet) {
		return nil, fmt.Errorf(
			"invalid lmk pair index %d for key type %s",
			keyTypeDetails.LMKPair,
			keyTypeStr,
		)
	}

	baseLMKPair := h.VariantLmkSet[keyTypeDetails.LMKPair]

	keyTypeVariantedLMK, err := baseLMKPair.ApplyVariant(keyTypeDetails.VariantID)
	if err != nil {
		return nil, fmt.Errorf("failed to apply key type variant to lmk: %w", err)
	}

	decryptedKey, err := variantlmk.DecryptUnderVariantLMK(
		encryptedKeyData,
		keyTypeVariantedLMK,
		schemeTag,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key under variant lmk scheme: %w", err)
	}

	return decryptedKey, nil
}

// FirmwareVersion returns the HSM firmware version.
func (h *HSM) FirmwareVersion() string {
	return h.firmwareVersion
}

// LMKType reports the registered LMKType for lmkID.
func (h *HSM) LMKType(lmkID string) (LMKType, bool) {
	if h == nil || h.lmkRegistry == nil {
		return LMKTypeVariant, false
	}

	engine, ok := h.lmkRegistry.Lookup(lmkID)
	if !ok {
		return LMKTypeVariant, false
	}

	return engine.GetLMKType(), true
}

// WrapKeyBlock wraps key into a Thales 'S' key block under the specified key-block LMK.
// When lmkID is empty, DefaultKeyBlockLMKID ("01") is used.
func (h *HSM) WrapKeyBlock(
	header keyblocklmk.Header,
	optBlocks []keyblocklmk.OptionalBlock,
	key []byte,
	lmkID string,
) ([]byte, error) {
	if h == nil {
		return nil, errNilHSMInstance
	}

	if lmkID == "" {
		lmkID = DefaultKeyBlockLMKID
	}

	provider, err := h.lmkRegistry.LookupKeyBlock(lmkID)
	if err != nil {
		return nil, err
	}

	return provider.WrapWithOptions(header, optBlocks, key)
}

// UnwrapKeyBlock unwraps a Thales 'S' key block and returns its parsed header, raw 16-byte ASCII
// header, and clear key. If lmkID is provided, it must match the header's LMK identifier and
// reference a registered key-block LMK; if empty, the header's LMK identifier is looked up.
func (h *HSM) UnwrapKeyBlock(keyBlock []byte, lmkID string) (UnwrappedKeyBlock, error) {
	if h == nil {
		return UnwrappedKeyBlock{}, errNilHSMInstance
	}

	if len(keyBlock) < 1+keyblocklmk.HeaderSize || keyBlock[0] != keyblocklmk.KeyBlockScheme {
		return UnwrappedKeyBlock{}, fmt.Errorf("%w: invalid key block header prefix", keyblocklmk.ErrKeyBlockFormat)
	}

	hdr, _, err := keyblocklmk.ParseHeader(keyBlock[1 : 1+keyblocklmk.HeaderSize])
	if err != nil {
		return UnwrappedKeyBlock{}, fmt.Errorf("parse key block header: %w", err)
	}

	provider, err := h.resolveKeyBlockProvider(hdr.LMKID(), lmkID)
	if err != nil {
		return UnwrappedKeyBlock{}, err
	}

	header, rawHeader, clearKey, err := provider.UnwrapWithRawHeader(keyBlock)
	if err != nil {
		return UnwrappedKeyBlock{}, err
	}

	return UnwrappedKeyBlock{
		Header:    header,
		RawHeader: rawHeader,
		ClearKey:  clearKey,
	}, nil
}

// lmkPair0203Index is the LMK set index of LMK pair 02-03, which protects PINs.
const lmkPair0203Index = 1

// EncryptPINUnderLMK encrypts a clear PIN under LMK pair 02-03, bound to the
// 12-digit account number.
func (h *HSM) EncryptPINUnderLMK(pin, account string) (string, error) {
	key := h.lmkPair0203()
	defer clear(key)

	enc, err := cryptoutils.EncryptPINUnderLMK(key, pin, account)
	if err != nil {
		return "", fmt.Errorf("encrypt pin under lmk: %w", err)
	}

	return enc, nil
}

// DecryptPINUnderLMK opens a PIN encrypted by EncryptPINUnderLMK for the same
// account number.
func (h *HSM) DecryptPINUnderLMK(enc, account string) (string, error) {
	key := h.lmkPair0203()
	defer clear(key)

	pin, err := cryptoutils.DecryptPINUnderLMK(key, enc, account)
	if err != nil {
		return "", fmt.Errorf("decrypt pin under lmk: %w", err)
	}

	return pin, nil
}

// EncryptPINUnderKeyBlockLMK encrypts a clear PIN under the specified AES key-block LMK
// (defaulting to DefaultKeyBlockLMKID when empty), returning payShield v3.4 'J' + 32H format.
func (h *HSM) EncryptPINUnderKeyBlockLMK(pin, account, lmkID string) (string, error) {
	if h == nil {
		return "", errNilHSMInstance
	}

	if lmkID == "" {
		lmkID = DefaultKeyBlockLMKID
	}

	provider, err := h.lmkRegistry.LookupKeyBlock(lmkID)
	if err != nil {
		return "", err
	}

	return provider.EncryptPIN(pin, account)
}

// DecryptPINUnderKeyBlockLMK opens a 'J' + 32H PIN encrypted under the specified AES key-block LMK.
func (h *HSM) DecryptPINUnderKeyBlockLMK(enc, account, lmkID string) (string, error) {
	if h == nil {
		return "", errNilHSMInstance
	}

	if lmkID == "" {
		lmkID = DefaultKeyBlockLMKID
	}

	provider, err := h.lmkRegistry.LookupKeyBlock(lmkID)
	if err != nil {
		return "", err
	}

	return provider.DecryptPIN(enc, account)
}

func (h *HSM) resolveKeyBlockProvider(headerLMKID, requestedLMKID string) (KeyBlockLMKProvider, error) {
	if requestedLMKID == "" {
		return h.lmkRegistry.LookupKeyBlock(headerLMKID)
	}

	provider, err := h.lmkRegistry.LookupKeyBlock(requestedLMKID)
	if err != nil {
		return KeyBlockLMKProvider{}, err
	}

	if headerLMKID != requestedLMKID {
		return KeyBlockLMKProvider{}, fmt.Errorf(
			"%w: header LMK %s does not match requested LMK %s",
			ErrIncompatibleKeyBlockLMKID,
			headerLMKID,
			requestedLMKID,
		)
	}

	return provider, nil
}

// lmkPair0203 returns a copy of the LMK pair 02-03 key (left || right).
func (h *HSM) lmkPair0203() []byte {
	pair := h.VariantLmkSet[lmkPair0203Index]

	return append(append([]byte{}, pair.Left...), pair.Right...)
}
