package hsm

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
	"github.com/stretchr/testify/require"
)

func TestHSM_KeyBlockWrapUnwrap(t *testing.T) {
	t.Parallel()

	inst, err := NewHSM(FirmwareVersion, false)
	require.NoError(t, err)

	clearKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	header := keyblocklmk.Header{
		Version:       keyblocklmk.VersionAES,
		KeyUsage:      "P0",
		Algorithm:     'T',
		ModeOfUse:     'B',
		KeyVersionNum: "00",
		Exportability: 'N',
	}

	wrapped, err := inst.WrapKeyBlock(header, nil, clearKey, DefaultKeyBlockLMKID)
	require.NoError(t, err)
	require.Equal(t, "S10096P0TB00N0001", string(wrapped[:17]))

	// Unwrap with explicit LMK ID "01".
	unwrapped, err := inst.UnwrapKeyBlock(wrapped, "01")
	require.NoError(t, err)
	require.Equal(t, "10096P0TB00N0001", string(unwrapped.RawHeader))
	require.Equal(t, "01", unwrapped.Header.LMKID())
	require.True(t, bytes.Equal(clearKey, unwrapped.ClearKey))

	// Unwrap with empty LMK ID resolves LMK from header bytes 14-15.
	unwrapped, err = inst.UnwrapKeyBlock(wrapped, "")
	require.NoError(t, err)
	require.Equal(t, "01", unwrapped.Header.LMKID())
	require.True(t, bytes.Equal(clearKey, unwrapped.ClearKey))
}

func TestHSM_KeyBlockErrors(t *testing.T) {
	t.Parallel()

	reg, err := NewDefaultLMKRegistry()
	require.NoError(t, err)
	require.NoError(t, reg.RegisterKeyBlockLMK("02", "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"))

	inst, err := NewHSMWithRegistry(FirmwareVersion, false, reg)
	require.NoError(t, err)

	clearKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	header := keyblocklmk.Header{
		Version:       keyblocklmk.VersionAES,
		KeyUsage:      "P0",
		Algorithm:     'T',
		ModeOfUse:     'B',
		KeyVersionNum: "00",
		Exportability: 'N',
	}

	// Wrapping under Variant LMK "00" -> ErrIncompatibleKeyBlockLMKID (A3).
	_, err = inst.WrapKeyBlock(header, nil, clearKey, "00")
	require.ErrorIs(t, err, ErrIncompatibleKeyBlockLMKID)

	// Wrapping under unknown LMK "99" -> ErrInvalidLMKID (13).
	_, err = inst.WrapKeyBlock(header, nil, clearKey, "99")
	require.ErrorIs(t, err, ErrInvalidLMKID)

	wrapped01, err := inst.WrapKeyBlock(header, nil, clearKey, "01")
	require.NoError(t, err)

	// Unwrapping LMK 01 block with explicit LMK 02 -> ErrIncompatibleKeyBlockLMKID (A3).
	_, err = inst.UnwrapKeyBlock(wrapped01, "02")
	require.ErrorIs(t, err, ErrIncompatibleKeyBlockLMKID)

	// Unwrapping LMK 01 block with explicit variant LMK 00 -> ErrIncompatibleKeyBlockLMKID (A3).
	_, err = inst.UnwrapKeyBlock(wrapped01, "00")
	require.ErrorIs(t, err, ErrIncompatibleKeyBlockLMKID)

	// Unwrapping LMK 01 block with unknown LMK 99 -> ErrInvalidLMKID (13).
	_, err = inst.UnwrapKeyBlock(wrapped01, "99")
	require.ErrorIs(t, err, ErrInvalidLMKID)

	// Tampered MAC -> ErrMACVerificationFailed (A4).
	tampered := append([]byte(nil), wrapped01...)
	if tampered[len(tampered)-1] == '0' {
		tampered[len(tampered)-1] = '1'
	} else {
		tampered[len(tampered)-1] = '0'
	}

	_, err = inst.UnwrapKeyBlock(tampered, "01")
	require.ErrorIs(t, err, keyblocklmk.ErrMACVerificationFailed)

	// Format error -> ErrKeyBlockFormat (83).
	_, err = inst.UnwrapKeyBlock([]byte("Sshort"), "01")
	require.ErrorIs(t, err, keyblocklmk.ErrKeyBlockFormat)
}

func TestHSM_PINUnderKeyBlockLMK(t *testing.T) {
	t.Parallel()

	inst, err := NewHSM(FirmwareVersion, false)
	require.NoError(t, err)

	enc, err := inst.EncryptPINUnderKeyBlockLMK("1234", "400000123456", "01")
	require.NoError(t, err)
	require.Len(t, enc, 33)
	require.Equal(t, byte('J'), enc[0])

	pin, err := inst.DecryptPINUnderKeyBlockLMK(enc, "400000123456", "01")
	require.NoError(t, err)
	require.Equal(t, "1234", pin)

	_, err = inst.DecryptPINUnderKeyBlockLMK("12345", "400000123456", "01")
	require.ErrorIs(t, err, cryptoutils.ErrPINUnderLMKTag)

	_, err = inst.EncryptPINUnderKeyBlockLMK("1234", "400000123456", "00")
	require.ErrorIs(t, err, ErrIncompatibleKeyBlockLMKID)
}
