// Package hsm provides the HSM service implementation and key management.
package hsm

import (
	"errors"
	"fmt"

	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/variantlmk"
)

// FirmwareVersion is the constant firmware version for the HSM.
const FirmwareVersion = "7000-E000"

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
}

// HSM represents the hardware security module server.
// It holds the Variant LMK set for scheme-based encryption,
// firmware version, and PCI compliance mode.
type HSM struct {
	VariantLmkSet   variantlmk.LMKSet
	PciMode         bool
	firmwareVersion string
}

// NewHSM creates a new HSM instance.
// firmwareVersion is the HSM firmware version string.
// pciMode determines which set of key type definitions to use for Variant LMK operations.
func NewHSM(firmwareVersion string, pciMode bool) (*HSM, error) {
	variantLmkSet, err := variantlmk.LoadDefaultLMKSet()
	if err != nil {
		return nil, fmt.Errorf("failed to load default variant lmk set: %w", err)
	}

	return &HSM{
		VariantLmkSet:   variantLmkSet,
		PciMode:         pciMode,
		firmwareVersion: firmwareVersion,
	}, nil
}

// GenerateRandomKey generates a cryptographically secure random key of the specified length.
func (h *HSM) GenerateRandomKey(length int) ([]byte, error) {
	return cryptoutils.GenerateRandomKey(length)
}

// EncryptKeyWithVariantScheme encrypts key data under a variant LMK using a specific key type and scheme tag ('U' or 'T').
// keyData is the plaintext key to be encrypted (16 bytes for 'U', 24 bytes for 'T').
// keyTypeStr is the string representation of the key type (e.g., "001", "209").
// schemeTag is 'U' for double-length TDES keys or 'T' for triple-length TDES keys.
func (h *HSM) EncryptKeyWithVariantScheme(
	keyData []byte,
	keyTypeStr string,
	schemeTag byte,
) ([]byte, error) {
	if h == nil {
		return nil, errors.New("hsm instance is nil")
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

	// Apply the key-type specific variant to the LMK pair.
	keyTypeVariantedLMK, err := baseLMKPair.ApplyVariant(keyTypeDetails.VariantID)
	if err != nil {
		return nil, fmt.Errorf("failed to apply key type variant to lmk: %w", err)
	}

	// Encrypt the key data using the 'U' or 'T' scheme with the key-type-varianted LMK.
	encryptedKey, err := variantlmk.EncryptUnderVariantLMK(keyData, keyTypeVariantedLMK, schemeTag)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt key under variant lmk scheme: %w", err)
	}

	return encryptedKey, nil
}

// DecryptKeyWithVariantScheme decrypts key data that was encrypted under a variant LMK
// using a specific key type and scheme tag ('U' or 'T').
// encryptedKeyData is the ciphertext key to be decrypted.
// keyTypeStr is the string representation of the key type (e.g., "001", "209").
// schemeTag is 'U' for double-length TDES keys or 'T' for triple-length TDES keys.
func (h *HSM) DecryptKeyWithVariantScheme(
	encryptedKeyData []byte,
	keyTypeStr string,
	schemeTag byte,
) ([]byte, error) {
	if h == nil {
		return nil, errors.New("hsm instance is nil")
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

	// Apply the key-type specific variant to the LMK pair.
	keyTypeVariantedLMK, err := baseLMKPair.ApplyVariant(keyTypeDetails.VariantID)
	if err != nil {
		return nil, fmt.Errorf("failed to apply key type variant to lmk: %w", err)
	}

	// Decrypt the key data using the 'U' or 'T' scheme with the key-type-varianted LMK.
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

// lmkPair0203 returns a copy of the LMK pair 02-03 key (left || right).
func (h *HSM) lmkPair0203() []byte {
	pair := h.VariantLmkSet[lmkPair0203Index]

	return append(append([]byte{}, pair.Left...), pair.Right...)
}
