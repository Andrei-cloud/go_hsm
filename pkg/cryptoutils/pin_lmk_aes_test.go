package cryptoutils

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEncryptDecryptPINUnderAESLMK(t *testing.T) {
	t.Parallel()

	lmk, err := hex.DecodeString("9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A")
	require.NoError(t, err)

	account := "400000123456"

	for _, pin := range []string{"1234", "000000", "987654321012"} {
		enc, err := EncryptPINUnderAESLMK(lmk, pin, account)
		require.NoError(t, err)
		require.Len(t, enc, 33)
		require.Equal(t, byte('J'), enc[0])

		got, err := DecryptPINUnderAESLMK(lmk, enc, account)
		require.NoError(t, err)
		require.Equal(t, pin, got)
	}
}

func TestDecryptPINUnderAESLMK_Errors(t *testing.T) {
	t.Parallel()

	lmk, err := hex.DecodeString("9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A")
	require.NoError(t, err)

	account := "400000123456"

	enc, err := EncryptPINUnderAESLMK(lmk, "1234", account)
	require.NoError(t, err)

	// Wrong tag returns ErrPINUnderLMKTag (Err46).
	_, err = DecryptPINUnderAESLMK(lmk, "K"+enc[1:], account)
	require.ErrorIs(t, err, ErrPINUnderLMKTag)

	// Variant decimal PIN without 'J' tag returns ErrPINUnderLMKTag (Err46).
	_, err = DecryptPINUnderAESLMK(lmk, "12345", account)
	require.ErrorIs(t, err, ErrPINUnderLMKTag)

	// Wrong account fails integrity / account binding -> ErrPINUnderLMKInvalid (Err14).
	_, err = DecryptPINUnderAESLMK(lmk, enc, "400000123457")
	require.ErrorIs(t, err, ErrPINUnderLMKInvalid)

	// Tampered ciphertext -> ErrPINUnderLMKInvalid (Err14).
	tampered := []byte(enc)
	if tampered[len(tampered)-1] == '0' {
		tampered[len(tampered)-1] = '1'
	} else {
		tampered[len(tampered)-1] = '0'
	}

	_, err = DecryptPINUnderAESLMK(lmk, string(tampered), account)
	require.ErrorIs(t, err, ErrPINUnderLMKInvalid)

	// Short PIN length -> ErrPINUnderLMKLength (Err24).
	_, err = EncryptPINUnderAESLMK(lmk, "123", account)
	require.ErrorIs(t, err, ErrPINUnderLMKLength)

	// Bad account -> ErrPINUnderLMKAccount (Err15).
	_, err = EncryptPINUnderAESLMK(lmk, "1234", "12345")
	require.ErrorIs(t, err, ErrPINUnderLMKAccount)
}
