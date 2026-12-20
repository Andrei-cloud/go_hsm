//go:build !wasm

package logic

import (
	"crypto/des"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
)

const (
	testLMKKeyHex           = "0123456789ABCDEFFEDCBA9876543210"
	testSecondaryAESLMKHex  = "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"
	testFirmwareVersion     = "7000-E000"
	testVariantLMKID        = "00"
	testPrimaryKeyBlockID   = "01"
	testSecondaryKeyBlockID = "02"
	testAESKeyLen32         = 32
	testByteModulo          = 256
	testRandStep            = 11
	testRandSeed            = 0x5A
)

var errInvalidRandomByteLen = errors.New("invalid random byte length")

// SetupTestLMKProvider sets LMKProviderInstance to a deterministic test provider for unit tests.
// The test provider uses a fixed variant LMK ("00"), the default AES-256 key-block LMK ("01"),
// and a secondary AES-256 key-block LMK ("02") for cross-LMK negative tests.
func SetupTestLMKProvider() error {
	testKey, err := hex.DecodeString(testLMKKeyHex)
	if err != nil {
		return fmt.Errorf("invalid test key hex: %w", err)
	}

	if len(testKey) != doubleKeyLength {
		return errors.New("test key must be 16 bytes (double-length DES key)")
	}

	secondaryLMK, err := hex.DecodeString(testSecondaryAESLMKHex)
	if err != nil {
		return fmt.Errorf("invalid secondary AES LMK hex: %w", err)
	}

	kbLMKs := map[string][]byte{
		testPrimaryKeyBlockID:   keyblocklmk.DefaultTestAESLMK,
		testSecondaryKeyBlockID: secondaryLMK,
	}

	SetLMKProvider(LMKProvider{
		EncryptUnderLMK: func(plainKey []byte, _ string, _ byte) ([]byte, error) {
			return testEncryptWithLMK(plainKey, testKey)
		},
		DecryptUnderLMK: func(encryptedKey []byte, _ string, _ byte) ([]byte, error) {
			return encryptedKey, nil
		},
		RandomKey: testRandomKey,
		RandomBytes: func(length int) ([]byte, error) {
			if length <= 0 {
				return nil, errInvalidRandomByteLen
			}

			out := make([]byte, length)
			for idx := range length {
				out[idx] = byte((idx*testRandStep + testRandSeed) % testByteModulo)
			}

			return out, nil
		},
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
		WrapLMKKeyBlock: func(headerTemplate, clearKey []byte, lmkID string) ([]byte, error) {
			return testWrapKeyBlock(kbLMKs, headerTemplate, clearKey, lmkID)
		},
		UnwrapLMKKeyBlock: func(keyBlock []byte, lmkID string) ([]byte, []byte, error) {
			return testUnwrapKeyBlock(kbLMKs, keyBlock, lmkID)
		},
		EncryptPINUnderKeyBlockLMK: func(pin, account, lmkID string) (string, error) {
			lmk, err := testLookupKeyBlockLMK(kbLMKs, lmkID)
			if err != nil {
				return "", err
			}

			enc, err := cryptoutils.EncryptPINUnderAESLMK(lmk, pin, account)

			return enc, testPINUnderLMKError(err)
		},
		DecryptPINUnderKeyBlockLMK: func(enc, account, lmkID string) (string, error) {
			lmk, err := testLookupKeyBlockLMK(kbLMKs, lmkID)
			if err != nil {
				return "", err
			}

			pin, err := cryptoutils.DecryptPINUnderAESLMK(lmk, enc, account)

			return pin, testPINUnderLMKError(err)
		},
		LMKTypeForID: func(lmkID string) (byte, error) {
			if lmkID == testVariantLMKID {
				return lmkKindVariant, nil
			}

			if _, exists := kbLMKs[lmkID]; exists {
				return lmkKindKeyBlock, nil
			}

			return 0, errorcodes.Err13
		},
	})

	return nil
}

func testLookupKeyBlockLMK(kbLMKs map[string][]byte, lmkID string) ([]byte, error) {
	if lmkID == "" {
		lmkID = testPrimaryKeyBlockID
	}

	if lmkID == testVariantLMKID {
		return nil, errorcodes.ErrA3
	}

	lmk, exists := kbLMKs[lmkID]
	if !exists {
		return nil, errorcodes.Err13
	}

	return lmk, nil
}

func testWrapKeyBlock(kbLMKs map[string][]byte, headerTemplate, clearKey []byte, lmkID string) ([]byte, error) {
	if lmkID == "" {
		lmkID = testPrimaryKeyBlockID
	}

	lmk, err := testLookupKeyBlockLMK(kbLMKs, lmkID)
	if err != nil {
		return nil, err
	}

	header, optBlocks, err := testParseHeaderTemplate(headerTemplate, lmkID)
	if err != nil {
		return nil, err
	}

	wrapped, err := keyblocklmk.WrapKeyBlock(lmk, header, optBlocks, clearKey)
	if err != nil {
		return nil, mapTestKeyBlockErr(err, true)
	}

	return wrapped, nil
}

func testParseHeaderTemplate(
	headerTemplate []byte,
	lmkID string,
) (keyblocklmk.Header, []keyblocklmk.OptionalBlock, error) {
	if len(headerTemplate) < keyblocklmk.HeaderSize {
		return keyblocklmk.Header{}, nil, errorcodes.Err83
	}

	header, _, err := keyblocklmk.ParseHeader(headerTemplate[:keyblocklmk.HeaderSize])
	if err != nil {
		return keyblocklmk.Header{}, nil, errorcodes.Err83
	}

	var optBlocks []keyblocklmk.OptionalBlock

	if len(headerTemplate) > keyblocklmk.HeaderSize {
		blocks, consumed, optErr := keyblocklmk.ParseOptionalBlocks(
			headerTemplate[keyblocklmk.HeaderSize:],
			int(header.OptionalBlocks),
		)
		if optErr != nil || keyblocklmk.HeaderSize+consumed != len(headerTemplate) {
			return keyblocklmk.Header{}, nil, errorcodes.Err83
		}

		optBlocks = blocks
	}

	if header.Version == 0 {
		header.Version = keyblocklmk.VersionAES
	}

	header.KeyContext = (lmkID[0]-'0')*decimalBaseTen + (lmkID[1] - '0')

	return header, optBlocks, nil
}

func testUnwrapKeyBlock(kbLMKs map[string][]byte, keyBlock []byte, lmkID string) ([]byte, []byte, error) {
	if len(keyBlock) < 1+keyblocklmk.HeaderSize || keyBlock[0] != keyblocklmk.KeyBlockScheme {
		return nil, nil, errorcodes.Err83
	}

	hdr, _, err := keyblocklmk.ParseHeader(keyBlock[1 : 1+keyblocklmk.HeaderSize])
	if err != nil {
		return nil, nil, errorcodes.Err83
	}

	lmk, err := testResolveUnwrapLMK(kbLMKs, hdr.LMKID(), lmkID)
	if err != nil {
		return nil, nil, err
	}

	_, rawHeader, clearKey, err := keyblocklmk.UnwrapKeyBlockWithRawHeader(lmk, keyBlock)
	if err != nil {
		return nil, nil, mapTestKeyBlockErr(err, false)
	}

	return rawHeader, clearKey, nil
}

func testResolveUnwrapLMK(kbLMKs map[string][]byte, headerID, requestedID string) ([]byte, error) {
	if requestedID == "" {
		return testLookupKeyBlockLMK(kbLMKs, headerID)
	}

	lmk, err := testLookupKeyBlockLMK(kbLMKs, requestedID)
	if err != nil {
		return nil, err
	}

	if headerID != requestedID {
		return nil, errorcodes.ErrA3
	}

	return lmk, nil
}

func mapTestKeyBlockErr(err error, isWrap bool) error {
	switch {
	case errors.Is(err, keyblocklmk.ErrMACVerificationFailed):
		return errorcodes.ErrA4
	case errors.Is(err, keyblocklmk.ErrKeyBlockFormat):
		return errorcodes.Err83
	case isWrap:
		return errorcodes.ErrB2
	default:
		return errorcodes.Err68
	}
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
	if length != singleKeyLength && length != doubleKeyLength && length != tripleKeyLength && length != testAESKeyLen32 {
		return nil, errors.New("invalid key length")
	}

	result := make([]byte, length)
	for i := range length {
		result[i] = byte((i*7 + 0x42) % 256)
	}

	// Set odd parity for DES/TDES key lengths; AES-256 keys do not use DES parity.
	if length != testAESKeyLen32 {
		for idx := range length {
			val := result[idx]
			bitCount := 0

			for j := 1; j < 8; j++ {
				if (val & (1 << j)) != 0 {
					bitCount++
				}
			}

			if bitCount%2 == 0 {
				result[idx] |= 1
			} else {
				result[idx] &= 0xFE
			}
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
	case errors.Is(err, cryptoutils.ErrPINUnderLMKTag):
		return errorcodes.Err46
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
