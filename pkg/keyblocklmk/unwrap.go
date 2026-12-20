package keyblocklmk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
)

const (
	aesBlockHexLen     = aes.BlockSize * hexCharsPerByte
	keyLengthPrefixLen = 2
	minKeyBlockBodyLen = HeaderSize + aesBlockHexLen + thalesMACLengthHex
)

// UnwrapDiagnostics contains diagnostic information from key block unwrapping.
type UnwrapDiagnostics struct {
	ReceivedMAC   []byte
	CalculatedMAC []byte
}

// UnwrapKeyBlock decrypts a key block using the LMK and returns the Header and clear key.
// The key block must be in Thales 'S' format.
func UnwrapKeyBlock(lmk, keyBlock []byte) (*Header, []byte, error) {
	header, _, clearKey, err := UnwrapKeyBlockWithRawHeader(lmk, keyBlock)

	return header, clearKey, err
}

// UnwrapKeyBlockWithRawHeader decrypts a Thales 'S' key block under lmk and returns
// the parsed Header, a copy of the 16-byte raw ASCII header, and the clear key.
func UnwrapKeyBlockWithRawHeader(lmk, keyBlock []byte) (*Header, []byte, []byte, error) {
	body, header, optLen, err := parseAndValidateKeyBlock(keyBlock)
	if err != nil {
		return nil, nil, nil, err
	}

	macOffset := len(body) - thalesMACLengthHex

	binCiphertext, binRecvMAC, err := decodeKeyBlockSections(body[HeaderSize+optLen:macOffset], body[macOffset:])
	if err != nil {
		return nil, nil, nil, err
	}

	kbek, kbak, err := deriveEncryptionAndMACKeys(lmk, len(lmk))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("key derivation failed: %w", err)
	}
	defer clear(kbek)
	defer clear(kbak)

	if err := verifyKeyBlockMAC(kbak, body[:macOffset], binRecvMAC); err != nil {
		return nil, nil, nil, err
	}

	rawHeader := append([]byte(nil), body[:HeaderSize]...)

	clearKey, err := decryptKeyBlockPayload(kbek, rawHeader, binCiphertext)
	if err != nil {
		return nil, nil, nil, err
	}

	return &header, rawHeader, clearKey, nil
}

func decodeKeyBlockSections(hexCiphertext, hexMAC []byte) ([]byte, []byte, error) {
	if len(hexCiphertext) < aesBlockHexLen || len(hexCiphertext)%aesBlockHexLen != 0 {
		return nil, nil, fmt.Errorf("%w: encrypted key data length is not a valid AES block multiple", ErrKeyBlockFormat)
	}

	binRecvMAC, err := hex.DecodeString(string(hexMAC))
	if err != nil || len(binRecvMAC) != thalesMACLengthBytes {
		return nil, nil, fmt.Errorf("%w: invalid MAC hex encoding", ErrKeyBlockFormat)
	}

	binCiphertext, err := hex.DecodeString(string(hexCiphertext))
	if err != nil || len(binCiphertext) == 0 || len(binCiphertext)%aes.BlockSize != 0 {
		return nil, nil, fmt.Errorf("%w: invalid ciphertext hex encoding", ErrKeyBlockFormat)
	}

	return binCiphertext, binRecvMAC, nil
}

func parseAndValidateKeyBlock(keyBlock []byte) ([]byte, Header, int, error) {
	if len(keyBlock) == 0 {
		return nil, Header{}, 0, fmt.Errorf("%w: key block is empty", ErrKeyBlockFormat)
	}

	if keyBlock[0] != KeyBlockScheme {
		return nil, Header{}, 0, fmt.Errorf(
			"%w: expected scheme tag %q, got %q",
			ErrKeyBlockFormat,
			KeyBlockScheme,
			keyBlock[0],
		)
	}

	body := keyBlock[1:]
	if len(body) < minKeyBlockBodyLen {
		return nil, Header{}, 0, fmt.Errorf("%w: key block too short (%d bytes)", ErrKeyBlockFormat, len(body))
	}

	header, declaredLen, err := ParseHeader(body[:HeaderSize])
	if err != nil {
		return nil, Header{}, 0, err
	}

	if declaredLen != len(body) {
		return nil, Header{}, 0, fmt.Errorf(
			"%w: declared length %d does not match actual length %d",
			ErrKeyBlockFormat,
			declaredLen,
			len(body),
		)
	}

	_, optLen, err := ParseOptionalBlocks(body[HeaderSize:], int(header.OptionalBlocks))
	if err != nil {
		return nil, Header{}, 0, err
	}

	if HeaderSize+optLen+thalesMACLengthHex > len(body) {
		return nil, Header{}, 0, fmt.Errorf("%w: key block data too short for MAC", ErrKeyBlockFormat)
	}

	return body, header, optLen, nil
}

func verifyKeyBlockMAC(kbak, macInput, binRecvMAC []byte) error {
	calcFull, err := computeAESCMAC(kbak, macInput)
	if err != nil {
		return fmt.Errorf("cmac computation failed: %w", err)
	}
	defer clear(calcFull)

	if subtle.ConstantTimeCompare(binRecvMAC, calcFull[:thalesMACLengthBytes]) != 1 {
		return ErrMACVerificationFailed
	}

	return nil
}

func decryptKeyBlockPayload(kbek, headerIV, binCiphertext []byte) ([]byte, error) {
	cipherBlock, err := aes.NewCipher(kbek)
	if err != nil {
		return nil, fmt.Errorf("aes cipher init failed: %w", err)
	}

	plainPadded := make([]byte, len(binCiphertext))
	defer clear(plainPadded)

	cbc := cipher.NewCBCDecrypter(cipherBlock, headerIV)
	cbc.CryptBlocks(plainPadded, binCiphertext)

	if len(plainPadded) < keyLengthPrefixLen {
		return nil, fmt.Errorf("%w: decrypted payload too short", ErrKeyBlockFormat)
	}

	keyBits := int(plainPadded[0])<<bitsPerByte | int(plainPadded[1])
	if keyBits == 0 || keyBits%bitsPerByte != 0 {
		return nil, fmt.Errorf("%w: invalid key bit length %d", ErrKeyBlockFormat, keyBits)
	}

	expectedBytes := keyBits / bitsPerByte
	if expectedBytes > len(plainPadded)-keyLengthPrefixLen {
		return nil, fmt.Errorf("%w: declared key length %d exceeds payload", ErrKeyBlockFormat, expectedBytes)
	}

	clearKey := make([]byte, expectedBytes)
	copy(clearKey, plainPadded[keyLengthPrefixLen:keyLengthPrefixLen+expectedBytes])

	return clearKey, nil
}
