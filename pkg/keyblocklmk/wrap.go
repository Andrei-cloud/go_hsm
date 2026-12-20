package keyblocklmk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

const (
	bitsPerByte          = 8
	hexCharsPerByte      = 2
	byteMask             = 0xFF
	thalesMACLengthBytes = 8                                      // 64-bit AES-CMAC authenticator for Thales 'S' version 1
	thalesMACLengthHex   = thalesMACLengthBytes * hexCharsPerByte // 16 ASCII uppercase hex characters
	maxKeyBits           = 0xFFFF
)

// WrapKeyBlock encrypts a clear key under the LMK in Thales 'S' key block format.
//
// Example:
//
//	lmk := []byte{0x00, 0x01, 0x02, ...} // 32-byte AES-256 LMK
//	header := Header{
//		Version:        VersionAES,
//		KeyUsage:       "P0",
//		Algorithm:      'T',
//		ModeOfUse:      'B',
//		KeyVersionNum:  "00",
//		Exportability:  'N',
//		OptionalBlocks: 0,
//		KeyContext:     1,
//	}
//	clearKey := []byte{0x12, 0x34, 0x56, ...}
//	keyBlock, err := WrapKeyBlock(lmk, header, nil, clearKey)
func WrapKeyBlock(
	lmk []byte,
	header Header,
	optBlocks []OptionalBlock,
	key []byte,
) ([]byte, error) {
	if err := validateWrapInputs(header, optBlocks, key); err != nil {
		return nil, err
	}

	if header.OptionalBlocks == 0 && len(optBlocks) > 0 {
		header.OptionalBlocks = byte(len(optBlocks)) //nolint:gosec // validated <= maxTwoDigitVal.
	}

	optBuf, err := marshalOptionalBlocks(optBlocks)
	if err != nil {
		return nil, err
	}

	plain, err := buildPaddedKeyPayload(key)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	// Total block length excludes the leading 'S' scheme tag:
	// 16-byte ASCII header + optional blocks + hex ciphertext + 16-char hex MAC.
	totalLen := HeaderSize + len(optBuf) + len(plain)*hexCharsPerByte + thalesMACLengthHex

	headerBytes, err := header.MarshalBytes(totalLen)
	if err != nil {
		return nil, err
	}

	kbek, kbak, err := deriveEncryptionAndMACKeys(lmk, len(lmk))
	if err != nil {
		return nil, fmt.Errorf("key derivation failed: %w", err)
	}
	defer clear(kbek)
	defer clear(kbak)

	hexCiphertext, err := encryptKeyBlockPayload(kbek, headerBytes, plain)
	if err != nil {
		return nil, err
	}

	macInput := make([]byte, 0, len(headerBytes)+len(optBuf)+len(hexCiphertext))
	macInput = append(macInput, headerBytes...)
	macInput = append(macInput, optBuf...)
	macInput = append(macInput, hexCiphertext...)

	authFull, err := computeAESCMAC(kbak, macInput)
	if err != nil {
		return nil, fmt.Errorf("cmac computation failed: %w", err)
	}
	defer clear(authFull)

	hexMAC := strings.ToUpper(hex.EncodeToString(authFull[:thalesMACLengthBytes]))

	result := make([]byte, 0, 1+totalLen)
	result = append(result, KeyBlockScheme)
	result = append(result, headerBytes...)
	result = append(result, optBuf...)
	result = append(result, hexCiphertext...)
	result = append(result, hexMAC...)

	return result, nil
}

func validateWrapInputs(header Header, optBlocks []OptionalBlock, key []byte) error {
	if len(key) == 0 {
		return fmt.Errorf("%w: key cannot be empty", ErrKeyBlockFormat)
	}

	if len(key)*bitsPerByte > maxKeyBits {
		return fmt.Errorf("%w: key length %d bytes exceeds maximum", ErrKeyBlockFormat, len(key))
	}

	if len(optBlocks) > maxTwoDigitVal {
		return fmt.Errorf("%w: too many optional blocks (%d)", ErrKeyBlockFormat, len(optBlocks))
	}

	if header.OptionalBlocks != 0 && int(header.OptionalBlocks) != len(optBlocks) {
		return fmt.Errorf(
			"%w: header optional block count %d does not match %d provided blocks",
			ErrKeyBlockFormat,
			header.OptionalBlocks,
			len(optBlocks),
		)
	}

	return nil
}

func marshalOptionalBlocks(optBlocks []OptionalBlock) ([]byte, error) {
	var buf []byte

	for _, opt := range optBlocks {
		encoded, err := opt.MarshalBytes()
		if err != nil {
			return nil, err
		}

		buf = append(buf, encoded...)
	}

	return buf, nil
}

func buildPaddedKeyPayload(key []byte) ([]byte, error) {
	keyBits := len(key) * bitsPerByte
	//nolint:gosec // keyBits <= maxKeyBits verified by validateWrapInputs.
	lengthField := []byte{byte(keyBits >> bitsPerByte), byte(keyBits & byteMask)}
	plain := slices.Concat(lengthField, key)

	padLen := aes.BlockSize - (len(plain) % aes.BlockSize)
	if padLen == aes.BlockSize {
		padLen = 0
	}

	if padLen > 0 {
		padding := make([]byte, padLen)
		if _, err := rand.Read(padding); err != nil {
			clear(plain)

			return nil, fmt.Errorf("random pad generation failed: %w", err)
		}

		plain = append(plain, padding...)
	}

	return plain, nil
}

func encryptKeyBlockPayload(kbek, headerBytes, plain []byte) ([]byte, error) {
	cipherBlock, err := aes.NewCipher(kbek)
	if err != nil {
		return nil, fmt.Errorf("aes cipher init failed: %w", err)
	}

	// Bind the complete 16-byte cleartext header (including the real length) as the AES-CBC IV.
	cbc := cipher.NewCBCEncrypter(cipherBlock, headerBytes)
	ciphertext := make([]byte, len(plain))
	cbc.CryptBlocks(ciphertext, plain)

	return []byte(strings.ToUpper(hex.EncodeToString(ciphertext))), nil
}
