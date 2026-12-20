package cryptoutils

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// KeyBlockPINTag is the payShield v3.4 prefix tag for an AES Key-Block LMK encrypted PIN ('J' + 32H).
	KeyBlockPINTag byte = 'J'

	aesPINBlockBytes  = 16
	aesPINHexLen      = aesPINBlockBytes * 2
	aesPINWireLen     = 1 + aesPINHexLen
	aesPINPayloadLen  = 13 // 1 byte PIN len + 6 bytes BCD PIN + 6 bytes BCD account
	aesPINAuthTagLen  = 3  // 3 bytes truncated AES-CMAC over payload
	aesPINBCDBytes    = 6  // 12 digits packed as 6 BCD bytes
	aesLMKKeyByteLen  = 32 // AES-256 key-block LMK
	aesPINSubkeyUsage = 0x0002
	aesPINAuthUsage   = 0x0003
	aesAlgID256       = 0x0004

	bcdNibblesPerByte = 2
	bcdNibbleShift    = 4
	bcdNibbleMask     = 0x0F
	bcdPadNibbleF     = 0x0F
	bcdPadNibbleZero  = 0x00
	bcdMaxDigit       = 9
	aesBitsPerByte    = 8
	aesByteMask       = 0xFF
	aesMSBShift       = 7
	aesCMACRb         = 0x87
	aesCMACPadByte    = 0x80
)

// ErrPINUnderLMKTag is returned when a Key-Block LMK encrypted PIN does not carry the 'J' + 32H format.
var ErrPINUnderLMKTag = errors.New("pin under lmk: invalid tag for encrypted PIN")

// AESKeyCV computes the official AES Key Check Value (AES-CMAC of 16 zero bytes)
// and returns the leftmost hexDigits uppercase ASCII hex characters (1..32).
func AESKeyCV(aesKey []byte, hexDigits int) ([]byte, error) {
	if hexDigits <= 0 || hexDigits > aesPINHexLen {
		return nil, ErrPINUnderLMKInvalid
	}

	var zeroBlock [aes.BlockSize]byte

	mac, err := aesPINCMAC(aesKey, zeroBlock[:])
	if err != nil {
		return nil, err
	}
	defer clear(mac)

	hexMAC := strings.ToUpper(hex.EncodeToString(mac))

	return []byte(hexMAC[:hexDigits]), nil
}

// EncryptPINUnderAESLMK encrypts a clear PIN (4-12 digits) under an AES-256 key-block LMK,
// bound to the 12-digit account number, returning payShield v3.4 "'J' + 32H" format.
//
// As with EncryptPINUnderLMK, the internal cipher layout is simulator-specific: it
// round-trips through DecryptPINUnderAESLMK inside go_hsm and enforces account binding
// and integrity authentication, but is not byte-compatible with a physical payShield.
func EncryptPINUnderAESLMK(lmk []byte, pin, account string) (string, error) {
	if len(pin) < pinLMKMinPIN || len(pin) > pinLMKMaxPIN || !allDigits(pin) {
		return "", ErrPINUnderLMKLength
	}

	if len(account) != pinLMKAccountLen || !allDigits(account) {
		return "", ErrPINUnderLMKAccount
	}

	encKey, macKey, err := deriveAESPINKeys(lmk)
	if err != nil {
		return "", err
	}
	defer clear(encKey)
	defer clear(macKey)

	var plain [aesPINBlockBytes]byte
	defer clear(plain[:])

	plain[0] = byte(len(pin)) //nolint:gosec // len(pin) is in 4..12.
	packBCDDigits(plain[1:1+aesPINBCDBytes], pin, bcdPadNibbleF)
	packBCDDigits(plain[1+aesPINBCDBytes:aesPINPayloadLen], account, bcdPadNibbleZero)

	tag, err := aesPINCMAC(macKey, plain[:aesPINPayloadLen])
	if err != nil {
		return "", err
	}
	defer clear(tag)

	copy(plain[aesPINPayloadLen:], tag[:aesPINAuthTagLen])

	cipherBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return "", fmt.Errorf("pin under aes lmk: %w", err)
	}

	var ciphertext [aesPINBlockBytes]byte
	cipherBlock.Encrypt(ciphertext[:], plain[:])

	return string(KeyBlockPINTag) + strings.ToUpper(hex.EncodeToString(ciphertext[:])), nil
}

// DecryptPINUnderAESLMK decrypts a "'J' + 32H" PIN encrypted by EncryptPINUnderAESLMK
// and verifies its integrity tag and binding to account.
func DecryptPINUnderAESLMK(lmk []byte, enc, account string) (string, error) {
	ciphertext, err := parseAESPINCiphertext(enc, account)
	if err != nil {
		return "", err
	}

	encKey, macKey, err := deriveAESPINKeys(lmk)
	if err != nil {
		return "", err
	}
	defer clear(encKey)
	defer clear(macKey)

	cipherBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return "", fmt.Errorf("pin under aes lmk: %w", err)
	}

	var plain [aesPINBlockBytes]byte
	defer clear(plain[:])

	cipherBlock.Decrypt(plain[:], ciphertext)

	return verifyAndExtractAESPIN(macKey, plain[:], account)
}

func parseAESPINCiphertext(enc, account string) ([]byte, error) {
	if len(account) != pinLMKAccountLen || !allDigits(account) {
		return nil, ErrPINUnderLMKAccount
	}

	if len(enc) == 0 || enc[0] != KeyBlockPINTag {
		return nil, ErrPINUnderLMKTag
	}

	if len(enc) != aesPINWireLen {
		return nil, ErrPINUnderLMKInvalid
	}

	ciphertext, err := hex.DecodeString(enc[1:])
	if err != nil || len(ciphertext) != aesPINBlockBytes {
		return nil, ErrPINUnderLMKInvalid
	}

	return ciphertext, nil
}

func verifyAndExtractAESPIN(macKey, plain []byte, account string) (string, error) {
	wantTag, err := aesPINCMAC(macKey, plain[:aesPINPayloadLen])
	if err != nil {
		return "", err
	}
	defer clear(wantTag)

	if subtle.ConstantTimeCompare(plain[aesPINPayloadLen:], wantTag[:aesPINAuthTagLen]) != 1 {
		return "", ErrPINUnderLMKInvalid
	}

	var wantAccount [aesPINBCDBytes]byte
	packBCDDigits(wantAccount[:], account, bcdPadNibbleZero)

	if subtle.ConstantTimeCompare(plain[1+aesPINBCDBytes:aesPINPayloadLen], wantAccount[:]) != 1 {
		return "", ErrPINUnderLMKInvalid
	}

	pinLen := int(plain[0])
	if pinLen < pinLMKMinPIN || pinLen > pinLMKMaxPIN {
		return "", ErrPINUnderLMKInvalid
	}

	pin, ok := unpackBCDPIN(plain[1:1+aesPINBCDBytes], pinLen)
	if !ok {
		return "", ErrPINUnderLMKInvalid
	}

	return pin, nil
}

func packBCDDigits(dst []byte, digits string, padNibble byte) {
	for idx := range dst {
		high := padNibble
		if pos := idx * bcdNibblesPerByte; pos < len(digits) {
			high = digits[pos] - '0'
		}

		low := padNibble
		if pos := idx*bcdNibblesPerByte + 1; pos < len(digits) {
			low = digits[pos] - '0'
		}

		dst[idx] = (high << bcdNibbleShift) | (low & bcdNibbleMask)
	}
}

func unpackBCDPIN(src []byte, pinLen int) (string, bool) {
	out := make([]byte, pinLen)

	for nibbleIdx := range len(src) * bcdNibblesPerByte {
		curByte := src[nibbleIdx/bcdNibblesPerByte]

		var nib byte
		if nibbleIdx%bcdNibblesPerByte == 0 {
			nib = curByte >> bcdNibbleShift
		} else {
			nib = curByte & bcdNibbleMask
		}

		if nibbleIdx < pinLen {
			if nib > bcdMaxDigit {
				return "", false
			}

			out[nibbleIdx] = '0' + nib
		} else if nib != bcdPadNibbleF {
			return "", false
		}
	}

	return string(out), true
}

func deriveAESPINKeys(lmk []byte) ([]byte, []byte, error) {
	if len(lmk) != aesLMKKeyByteLen {
		return nil, nil, fmt.Errorf("pin under aes lmk: %w", ErrPINUnderLMKInvalid)
	}

	encKey, err := deriveAES256Subkey(lmk, aesPINSubkeyUsage)
	if err != nil {
		return nil, nil, err
	}

	macKey, err := deriveAES256Subkey(lmk, aesPINAuthUsage)
	if err != nil {
		clear(encKey)

		return nil, nil, err
	}

	return encKey, macKey, nil
}

func deriveAES256Subkey(lmk []byte, usage uint16) ([]byte, error) {
	const keyBits = uint16(aesLMKKeyByteLen * aesBitsPerByte)

	out := make([]byte, 0, aesLMKKeyByteLen)

	for counter := byte(1); counter <= bcdNibblesPerByte; counter++ {
		var input [aes.BlockSize]byte

		input[0] = counter
		input[1] = byte(usage >> aesBitsPerByte)
		input[2] = byte(usage & aesByteMask)
		input[3] = 0x00
		input[4] = byte(aesAlgID256 >> aesBitsPerByte)
		input[5] = byte(aesAlgID256 & aesByteMask)
		input[6] = byte(keyBits >> aesBitsPerByte)
		input[7] = byte(keyBits & aesByteMask)

		mac, err := aesPINCMAC(lmk, input[:])
		if err != nil {
			clear(out)

			return nil, err
		}

		out = append(out, mac...)
		clear(mac)
	}

	return out[:aesLMKKeyByteLen], nil
}

func aesPINCMAC(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pin under aes lmk cmac: %w", err)
	}

	var zero, subL [aes.BlockSize]byte
	block.Encrypt(subL[:], zero[:])

	subKey1 := cmacSubkey(subL[:])
	subKey2 := cmacSubkey(subKey1)

	nBlocks := max((len(data)+aes.BlockSize-1)/aes.BlockSize, 1)

	var state [aes.BlockSize]byte

	for idx := range nBlocks {
		var blk [aes.BlockSize]byte

		start := idx * aes.BlockSize
		end := min(start+aes.BlockSize, len(data))

		if start < len(data) {
			copy(blk[:], data[start:end])
		}

		if idx == nBlocks-1 {
			if len(data) > 0 && len(data)%aes.BlockSize == 0 {
				xorBytes(blk[:], subKey1)
			} else {
				blk[len(data)%aes.BlockSize] = aesCMACPadByte
				xorBytes(blk[:], subKey2)
			}
		}

		xorBytes(state[:], blk[:])
		block.Encrypt(state[:], state[:])
	}

	out := make([]byte, aes.BlockSize)
	copy(out, state[:])

	return out, nil
}

func cmacSubkey(src []byte) []byte {
	out := make([]byte, len(src))
	carry := byte(0)

	for idx := len(src) - 1; idx >= 0; idx-- {
		nextCarry := src[idx] >> aesMSBShift
		out[idx] = (src[idx] << 1) | carry
		carry = nextCarry
	}

	if src[0]&aesCMACPadByte != 0 {
		out[len(out)-1] ^= aesCMACRb
	}

	return out
}

func xorBytes(dst, src []byte) {
	for idx := range dst {
		dst[idx] ^= src[idx]
	}
}
