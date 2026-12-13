package cryptoutils

import (
	"crypto/des" //nolint:gosec // The variant LMK is a TDES key.
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// PIN under LMK (variant LMK): a simulator-specific encoding.
//
// A PIN of n digits (4-12) encrypted under the LMK is n+1 decimal digits, as on a
// payShield with a variant LMK, but the encoding is go_hsm's own: it round-trips
// inside go_hsm and is not byte-compatible with a physical payShield.
//
// With K the LMK pair 02-03 and the 12-digit account number A:
//   - keystream S = the 16 hex digits of TDES-K("0000" || A), each taken mod 10;
//   - check digit c = the first digit, mod 10, of TDES-K(P xor ("0000" || A)), where
//     P is the PIN length (2N) and the PIN, padded with 'F' to 16 hex digits;
//   - encrypted PIN = (PIN || c) + S, digit by digit mod 10.
//
// The result is bound to the account number: decrypting with another account
// number, or a changed value, fails the check digit (ErrPINUnderLMKInvalid) except
// for the 1-in-10 chance a single check digit allows.
const (
	pinLMKAccountLen = 12
	pinLMKBlockHex   = 16
	pinLMKMinPIN     = 4
	pinLMKMaxPIN     = 12
	pinLMKDecimal    = 10
	pinLMKHexDigits  = "0123456789ABCDEF"
	pinLMKDigits     = "0123456789"
)

var (
	// ErrPINUnderLMKInvalid: the value does not decrypt to a PIN for this account.
	ErrPINUnderLMKInvalid = errors.New("pin under lmk: invalid for this account number")
	// ErrPINUnderLMKLength: the clear PIN is not 4-12 digits, or the encrypted PIN not 5-13.
	ErrPINUnderLMKLength = errors.New("pin under lmk: PIN length out of range")
	// ErrPINUnderLMKAccount: the account number is not 12 digits.
	ErrPINUnderLMKAccount = errors.New("pin under lmk: account number must be 12 digits")
)

// EncryptPINUnderLMK encrypts a clear PIN under the LMK pair 02-03 key lmk0203
// (16 or 24 bytes), bound to the 12-digit account number.
func EncryptPINUnderLMK(lmk0203 []byte, pin, account string) (string, error) {
	if len(pin) < pinLMKMinPIN || len(pin) > pinLMKMaxPIN || !allDigits(pin) {
		return "", ErrPINUnderLMKLength
	}

	stream, check, err := pinLMKStreams(lmk0203, pin, account)
	if err != nil {
		return "", err
	}

	plain := pin + string(check)
	out := make([]byte, len(plain))

	for idx := range plain {
		out[idx] = '0' + (plain[idx]-'0'+stream[idx]-'0')%pinLMKDecimal
	}

	return string(out), nil
}

// DecryptPINUnderLMK reverses EncryptPINUnderLMK for the same account number.
func DecryptPINUnderLMK(lmk0203 []byte, enc, account string) (string, error) {
	if len(enc) < pinLMKMinPIN+1 || len(enc) > pinLMKMaxPIN+1 {
		return "", ErrPINUnderLMKLength
	}

	if !allDigits(enc) {
		return "", ErrPINUnderLMKInvalid
	}

	// The keystream depends only on the key and the account number.
	stream, _, err := pinLMKStreams(lmk0203, strings.Repeat("0", len(enc)-1), account)
	if err != nil {
		return "", err
	}

	plain := make([]byte, len(enc))
	for idx := range enc {
		plain[idx] = '0' + (enc[idx]-stream[idx]+pinLMKDecimal)%pinLMKDecimal
	}

	pin := string(plain[:len(plain)-1])

	_, check, err := pinLMKStreams(lmk0203, pin, account)
	if err != nil {
		return "", err
	}

	if check != plain[len(plain)-1] {
		return "", ErrPINUnderLMKInvalid
	}

	return pin, nil
}

// pinLMKStreams returns the decimal keystream for the account and the check digit
// for the PIN.
func pinLMKStreams(lmk0203 []byte, pin, account string) (string, byte, error) {
	if len(account) != pinLMKAccountLen || !allDigits(account) {
		return "", 0, ErrPINUnderLMKAccount
	}

	cipher, err := des.NewTripleDESCipher(PrepareTripleDESKey(lmk0203)) //nolint:gosec // variant LMK is TDES.
	if err != nil {
		return "", 0, fmt.Errorf("pin under lmk: %w", err)
	}

	accBlock, _ := hex.DecodeString("0000" + account)

	encAcc := make([]byte, des.BlockSize)
	cipher.Encrypt(encAcc, accBlock)

	field := fmt.Sprintf("%02d%s", len(pin), pin)
	field += strings.Repeat("F", pinLMKBlockHex-len(field))

	pinBlock, _ := hex.DecodeString(field)
	for idx := range pinBlock {
		pinBlock[idx] ^= accBlock[idx]
	}

	encPIN := make([]byte, des.BlockSize)
	cipher.Encrypt(encPIN, pinBlock)

	defer clear(pinBlock)
	defer clear(encPIN)

	return decimalise(encAcc), decimalise(encPIN)[0], nil
}

// decimalise maps each hex digit of b to a decimal digit (hex value mod 10).
func decimalise(b []byte) string {
	digits := strings.ToUpper(hex.EncodeToString(b))
	out := make([]byte, len(digits))

	for idx := range digits {
		value := strings.IndexByte(pinLMKHexDigits, digits[idx]) % pinLMKDecimal
		out[idx] = pinLMKDigits[value]
	}

	return string(out)
}

func allDigits(s string) bool {
	return strings.Trim(s, pinLMKDigits) == ""
}
