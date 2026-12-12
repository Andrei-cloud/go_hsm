package logic

import (
	"crypto/des"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	testLMKKeyHex       = "0123456789ABCDEFFEDCBA9876543210"
	testFirmwareVersion = "7000-E000"
)

// SetupTestLMKProvider sets LMKProviderInstance to a deterministic test provider for unit tests.
// The test provider uses a fixed LMK key and deterministic random key generation.
func SetupTestLMKProvider() error {
	testKey, err := hex.DecodeString(testLMKKeyHex)
	if err != nil {
		return fmt.Errorf("invalid test key hex: %w", err)
	}

	if len(testKey) != 16 {
		return errors.New("test key must be 16 bytes (double-length DES key)")
	}

	SetLMKProvider(LMKProvider{
		EncryptUnderLMK: func(plainKey []byte, _ string, _ byte) ([]byte, error) {
			return testEncryptWithLMK(plainKey, testKey)
		},
		DecryptUnderLMK: func(encryptedKey []byte, _ string, _ byte) ([]byte, error) {
			return encryptedKey, nil
		},
		RandomKey: testRandomKey,
		FirmwareVersion: func() (string, error) {
			return testFirmwareVersion, nil
		},
		EncryptPINUnderLMK: func(pin, account string) (string, error) {
			enc, err := cryptoutils.EncryptPINUnderLMK(testKey, pin, account)

			return enc, testPINUnderLMKError(err)
		},
		DecryptPINUnderLMK: func(enc, account string) (string, error) {
			pin, err := cryptoutils.DecryptPINUnderLMK(testKey, enc, account)

			return pin, testPINUnderLMKError(err)
		},
	})

	return nil
}

// testEncryptWithLMK encrypts data using the test LMK key.
func testEncryptWithLMK(plainKey, testKey []byte) ([]byte, error) {
	if len(plainKey) == 0 || len(plainKey)%8 != 0 {
		return nil, errors.New("invalid plaintext key length")
	}

	block, err := des.NewTripleDESCipher(cryptoutils.PrepareTripleDESKey(testKey))
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	result := make([]byte, len(plainKey))
	for i := 0; i < len(plainKey); i += 8 {
		block.Encrypt(result[i:i+8], plainKey[i:i+8])
	}

	return result, nil
}

// testRandomKey generates deterministic pseudo-random keys for testing.
func testRandomKey(length int) ([]byte, error) {
	if length != 8 && length != 16 && length != 24 {
		return nil, errors.New("invalid key length")
	}

	result := make([]byte, length)
	for i := 0; i < length; i++ {
		result[i] = byte((i*7 + 0x42) % 256)
	}

	// Set odd parity for DES keys.
	for i := 0; i < length; i++ {
		b := result[i]
		bitCount := 0
		for j := 1; j < 8; j++ {
			if (b & (1 << j)) != 0 {
				bitCount++
			}
		}
		if bitCount%2 == 0 {
			result[i] |= 1
		} else {
			result[i] &= 0xFE
		}
	}

	return result, nil
}

// testPINUnderLMKError maps cryptoutils PIN under LMK errors to HSM errors, as the
// host does.
func testPINUnderLMKError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cryptoutils.ErrPINUnderLMKInvalid):
		return errorcodes.Err14
	case errors.Is(err, cryptoutils.ErrPINUnderLMKLength):
		return errorcodes.Err24
	case errors.Is(err, cryptoutils.ErrPINUnderLMKAccount):
		return errorcodes.Err15
	default:
		return errorcodes.Err68
	}
}
