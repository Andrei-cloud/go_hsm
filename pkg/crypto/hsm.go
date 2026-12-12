// Package crypto provides HSM key primitives over DES/3DES: key generation
// with parity control, key check values (KCV), and split-key component
// creation and combination for ceremonial key ceremonies.
package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// Constants for key handling.
const (
	// Supported DES key lengths in bits.
	KeyLength64  = 64  // Single length DES key (8 bytes).
	KeyLength128 = 128 // Double length DES key (16 bytes).
	KeyLength192 = 192 // Triple length DES key (24 bytes).

	// KCVLength is the number of bytes in a key check value.
	KCVLength = 3

	bitsPerByte     = 8
	minSplit        = 2
	hexCharsPerByte = 2
)

// Common errors.
var (
	ErrInvalidKeyLength      = errors.New("invalid key length")
	ErrInvalidHexString      = errors.New("invalid hex string")
	ErrInvalidKeyFormat      = errors.New("invalid key format")
	ErrInvalidComponentCount = errors.New("invalid component count")
)

// GenerateKey generates a random cryptographic key of the specified length in bits.
// Returns the key as a hex string and its KCV, or an error if the length is invalid.
// If enforceOddParity is true, each byte in the key will have odd parity.
func GenerateKey(lengthBits int, enforceOddParity bool) (string, string, error) {
	if lengthBits != KeyLength64 &&
		lengthBits != KeyLength128 &&
		lengthBits != KeyLength192 {
		return "", "", ErrInvalidKeyLength
	}

	keyBytes := make([]byte, lengthBits/bitsPerByte)
	defer clear(keyBytes)

	if _, err := rand.Read(keyBytes); err != nil {
		return "", "", fmt.Errorf("failed to generate random key: %w", err)
	}

	if enforceOddParity {
		fixed := cryptoutils.FixKeyParity(keyBytes)
		copy(keyBytes, fixed)
		clear(fixed)
	}

	kcv := CalculateKCV(keyBytes)

	return hex.EncodeToString(keyBytes), hex.EncodeToString(kcv), nil
}

// SplitKey splits a key into the specified number of XOR components.
// The key must be provided as a hex string.
// Returns the components as hex strings and the KCV of the original key.
func SplitKey(keyHex string, numComponents int) ([]string, string, error) {
	if numComponents < minSplit {
		return nil, "", ErrInvalidComponentCount
	}

	if err := validateHexString(keyHex, 0); err != nil {
		return nil, "", err
	}

	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, "", ErrInvalidHexString
	}
	defer clear(keyBytes)

	componentLists := make([][]byte, numComponents)
	for i := range numComponents {
		componentLists[i] = make([]byte, len(keyBytes))
	}

	defer cleanComponentLists(componentLists)

	for i := range numComponents - 1 {
		if _, err := rand.Read(componentLists[i]); err != nil {
			return nil, "", fmt.Errorf("failed to generate component: %w", err)
		}
	}

	copy(componentLists[numComponents-1], keyBytes)

	for i := range numComponents - 1 {
		xorBytes(componentLists[numComponents-1], componentLists[i])
	}

	kcv := CalculateKCV(keyBytes)

	components := make([]string, numComponents)
	for i := range numComponents {
		components[i] = hex.EncodeToString(componentLists[i])
	}

	return components, hex.EncodeToString(kcv), nil
}

// CombineComponents combines multiple key components to reconstruct the original key.
// Components must be provided as hex strings.
// Returns the reconstructed key as a hex string.
func CombineComponents(components []string) (string, error) {
	if len(components) < minSplit {
		return "", ErrInvalidComponentCount
	}

	for _, comp := range components {
		if err := validateHexString(comp, 0); err != nil {
			return "", err
		}
	}

	firstComponent, err := hex.DecodeString(components[0])
	if err != nil {
		return "", ErrInvalidHexString
	}
	defer clear(firstComponent)

	resultBytes := make([]byte, len(firstComponent))
	copy(resultBytes, firstComponent)
	defer clear(resultBytes)

	for _, comp := range components[1:] {
		componentBytes, err := hex.DecodeString(comp)
		if err != nil {
			return "", ErrInvalidHexString
		}

		if len(componentBytes) != len(resultBytes) {
			clear(componentBytes)

			return "", ErrInvalidKeyLength
		}

		xorBytes(resultBytes, componentBytes)
		clear(componentBytes)
	}

	return hex.EncodeToString(resultBytes), nil
}

// CalculateKCV calculates a 3-byte Key Check Value for a key using DES/3DES.
// For single length key (8 bytes) - uses single DES (K1K1K1).
// For double length key (16 bytes) - uses triple DES (EDE) with K1,K2,K1.
// For triple length key (24 bytes) - uses triple DES (EDE).
// If DES encryption fails or length is invalid, it falls back to using the first 3 bytes of the key.
func CalculateKCV(keyBytes []byte) []byte {
	if len(keyBytes) == 0 {
		return make([]byte, KCVLength)
	}

	kcvHex, err := cryptoutils.KeyCV(cryptoutils.Raw2B(keyBytes), KCVLength*hexCharsPerByte)
	if err == nil {
		if kcv, decErr := hex.DecodeString(string(kcvHex)); decErr == nil && len(kcv) == KCVLength {
			return kcv
		}
	}

	kcv := make([]byte, KCVLength)
	copy(kcv, keyBytes)

	return kcv
}

// ValidateKeyParity checks if all bytes in a DES key have odd parity.
func ValidateKeyParity(key []byte) bool {
	return cryptoutils.CheckKeyParity(key)
}

// ValidateComponentConsistency checks if the components will XOR back to the original key.
// Returns true if the components are consistent, false otherwise.
func ValidateComponentConsistency(original string, components []string) bool {
	origBytes, err := hex.DecodeString(original)
	if err != nil {
		return false
	}
	defer clear(origBytes)

	recombined, err := CombineComponents(components)
	if err != nil {
		return false
	}

	recombinedBytes, err := hex.DecodeString(recombined)
	if err != nil {
		return false
	}
	defer clear(recombinedBytes)

	return bytes.Equal(origBytes, recombinedBytes)
}

func validateHexString(hexStr string, lengthBytes int) error {
	if len(hexStr)%2 != 0 {
		return ErrInvalidHexString
	}

	if lengthBytes > 0 && len(hexStr)/2 != lengthBytes {
		return ErrInvalidKeyLength
	}

	if _, err := hex.DecodeString(hexStr); err != nil {
		return ErrInvalidHexString
	}

	return nil
}

func xorBytes(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}

func cleanComponentLists(components [][]byte) {
	for i := range components {
		clear(components[i])
	}
}
