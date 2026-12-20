package logic

import (
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/stretchr/testify/require"
)

func mustWrapTestKeyBlock(t *testing.T, hdr KeyBlockHeader, clearKey []byte, lmkID string) []byte {
	t.Helper()

	if hdr.Version == 0 {
		hdr.Version = thalesKeyBlockVersion1
	}

	if hdr.KeyVersionNum == "" {
		hdr.KeyVersionNum = "00"
	}

	if hdr.Exportability == 0 {
		hdr.Exportability = 'N'
	}

	if hdr.LMKID == "" {
		hdr.LMKID = lmkID
	}

	tmpl, err := buildKeyBlockTemplate(hdr, nil)
	require.NoError(t, err)

	block, err := LMKProviderInstance.WrapLMKKeyBlock(tmpl, clearKey, lmkID)
	require.NoError(t, err)

	return block
}

func TestReadLMKKey_KeyBlockAndPolicyEnforcement(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearTDES, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	badParityTDES, err := hex.DecodeString("0023456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	clearAES := make([]byte, 16) // All-zero AES key has even parity; AES must skip DES parity check.

	policy := LMKKeyPolicy{
		VariantKeyType: "001",
		AllowedUsages:  []string{"P0", "72"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BD",
		ParityErr:      errorcodes.Err10,
	}

	// Valid TDES ZPK key block followed by trailing data.
	validBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "72",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, clearTDES, "01")

	got, rest, err := readLMKKey("CC", "ZPK", append(append([]byte(nil), validBlock...), "TAIL"...), policy, "")
	require.NoError(t, err)
	require.True(t, got.IsKeyBlock)
	require.Equal(t, clearTDES, got.ClearKey)
	require.Equal(t, "01", got.Header.LMKID)
	require.Equal(t, "TAIL", string(rest))

	// Invalid key usage -> ErrA6.
	badUsage := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "M3", Algorithm: 'T', ModeOfUse: 'B'}, clearTDES, "01")
	_, _, err = readLMKKey("CC", "ZPK", badUsage, policy, "")
	require.ErrorIs(t, err, errorcodes.ErrA6)

	// Invalid algorithm -> ErrA7.
	badAlg := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "P0", Algorithm: 'A', ModeOfUse: 'B'}, clearAES, "01")
	_, _, err = readLMKKey("CC", "ZPK", badAlg, policy, "")
	require.ErrorIs(t, err, errorcodes.ErrA7)

	// AES allowed skips DES parity check.
	aesPolicy := policy
	aesPolicy.AllowedAlgs = "DTA"
	gotAES, _, err := readLMKKey("CC", "ZPK", badAlg, aesPolicy, "")
	require.NoError(t, err)
	require.Equal(t, clearAES, gotAES.ClearKey)

	// Invalid mode of use -> ErrA8.
	badMode := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'E'}, clearTDES, "01")
	_, _, err = readLMKKey("CC", "ZPK", badMode, policy, "")
	require.ErrorIs(t, err, errorcodes.ErrA8)

	// Incompatible key length for algorithm -> ErrA5 (8-byte key labeled 'T').
	badLen := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'B'}, clearTDES[:8], "01")
	_, _, err = readLMKKey("CC", "ZPK", badLen, policy, "")
	require.ErrorIs(t, err, errorcodes.ErrA5)

	// Bad DES parity -> ParityErr (Err10).
	badParity := mustWrapTestKeyBlock(
		t,
		KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'B'},
		badParityTDES,
		"01",
	)
	_, _, err = readLMKKey("CC", "ZPK", badParity, policy, "")
	require.ErrorIs(t, err, errorcodes.Err10)

	// Tampered MAC -> ErrA4.
	tampered := append([]byte(nil), validBlock...)
	if tampered[len(tampered)-1] == '0' {
		tampered[len(tampered)-1] = '1'
	} else {
		tampered[len(tampered)-1] = '0'
	}

	_, _, err = readLMKKey("CC", "ZPK", tampered, policy, "")
	require.ErrorIs(t, err, errorcodes.ErrA4)

	// Truncated S block -> Err83.
	_, _, err = readLMKKey("CC", "ZPK", validBlock[:len(validBlock)-1], policy, "")
	require.ErrorIs(t, err, errorcodes.Err83)
}

func TestValidateLMKContext(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearTDES, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	policy := LMKKeyPolicy{
		VariantKeyType: "001",
		AllowedUsages:  []string{"P0"},
		AllowedAlgs:    "DT",
		AllowedModes:   "B",
		ParityErr:      errorcodes.Err10,
	}

	kb01 := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'B'}, clearTDES, "01")
	kb02 := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'B'}, clearTDES, "02")

	uKB01, _, err := readLMKKey("CC", "src", kb01, policy, "")
	require.NoError(t, err)
	uKB02, _, err := readLMKKey("CC", "dst", kb02, policy, "")
	require.NoError(t, err)
	uVar, _, err := readLMKKey("CC", "var", []byte("U0123456789ABCDEFFEDCBA9876543210"), policy, "")
	require.NoError(t, err)

	// Mixing variant and key-block -> ErrA1.
	_, _, err = validateLMKContext("CC", "", uVar, uKB01)
	require.ErrorIs(t, err, errorcodes.ErrA1)

	// Different key-block LMK IDs -> ErrA2.
	_, _, err = validateLMKContext("CC", "", uKB01, uKB02)
	require.ErrorIs(t, err, errorcodes.ErrA2)

	// Matching key-block keys with matching %01 -> OK.
	isKB, lmkID, err := validateLMKContext("CC", "01", uKB01, uKB01)
	require.NoError(t, err)
	require.True(t, isKB)
	require.Equal(t, "01", lmkID)

	// Key-block key with mismatched %02 -> ErrA3.
	_, _, err = validateLMKContext("CC", "02", uKB01)
	require.ErrorIs(t, err, errorcodes.ErrA3)

	// Key-block key with variant %00 -> ErrA3.
	_, _, err = validateLMKContext("CC", "00", uKB01)
	require.ErrorIs(t, err, errorcodes.ErrA3)

	// Variant key with key-block %01 -> ErrA1.
	_, _, err = validateLMKContext("CC", "01", uVar)
	require.ErrorIs(t, err, errorcodes.ErrA1)

	// Any key with unknown %99 -> Err13.
	_, _, err = validateLMKContext("CC", "99", uKB01)
	require.ErrorIs(t, err, errorcodes.Err13)
}

func TestParseKeyBlockAttributes(t *testing.T) {
	t.Parallel()

	// A0 format (with 2A algorithm spec + 1 optional block).
	attrs, tail, err := parseKeyBlockAttributes("A0", []byte("#P0T2B00E010005L%01"), true)
	require.NoError(t, err)
	require.Equal(t, "P0", attrs.KeyUsage)
	require.Equal(t, byte('T'), attrs.Algorithm)
	require.Equal(t, 16, attrs.KeyByteLength)
	require.Equal(t, byte('B'), attrs.ModeOfUse)
	require.Equal(t, "00", attrs.KeyVersionNum)
	require.Equal(t, byte('E'), attrs.Exportability)
	require.Equal(t, 1, attrs.OptionalBlocks)
	require.Equal(t, "0005L", string(attrs.RawOptBlocks))
	require.Equal(t, "%01", string(tail))

	// A6/FA/HC format (without 2A algorithm spec).
	attrs, tail, err = parseKeyBlockAttributes("A6", []byte("#72B01N00"), false)
	require.NoError(t, err)
	require.Equal(t, "72", attrs.KeyUsage)
	require.Equal(t, byte('B'), attrs.ModeOfUse)
	require.Equal(t, "01", attrs.KeyVersionNum)
	require.Equal(t, byte('N'), attrs.Exportability)
	require.Equal(t, 0, attrs.OptionalBlocks)
	require.Empty(t, tail)

	// Error codes.
	_, _, err = parseKeyBlockAttributes("A0", []byte("#ZZT2B00E00"), true)
	require.ErrorIs(t, err, errorcodes.ErrA6)
	_, _, err = parseKeyBlockAttributes("A0", []byte("#P0X9B00E00"), true)
	require.ErrorIs(t, err, errorcodes.ErrA7)
	_, _, err = parseKeyBlockAttributes("A0", []byte("#P0T2Z00E00"), true)
	require.ErrorIs(t, err, errorcodes.ErrA8)
	_, _, err = parseKeyBlockAttributes("A0", []byte("#P0T2BXXE00"), true)
	require.ErrorIs(t, err, errorcodes.ErrA9)
	_, _, err = parseKeyBlockAttributes("A0", []byte("#P0T2B00Z00"), true)
	require.ErrorIs(t, err, errorcodes.ErrAA)
	_, _, err = parseKeyBlockAttributes("A0", []byte("#P0T2B00EZZ"), true)
	require.ErrorIs(t, err, errorcodes.ErrAB)
	_, _, err = parseKeyBlockAttributes("A0", []byte("#P0T2B00E0100FF"), true)
	require.ErrorIs(t, err, errorcodes.ErrAC)
}

func TestParseOptionalLMKID(t *testing.T) {
	t.Parallel()

	lmkID, rest, err := parseOptionalLMKID("CC", []byte("%01TAIL"))
	require.NoError(t, err)
	require.Equal(t, "01", lmkID)
	require.Equal(t, "TAIL", string(rest))

	lmkID, rest, err = parseOptionalLMKID("CC", []byte("NOFLAG"))
	require.NoError(t, err)
	require.Empty(t, lmkID)
	require.Equal(t, "NOFLAG", string(rest))

	_, _, err = parseOptionalLMKID("CC", []byte("%1"))
	require.ErrorIs(t, err, errorcodes.Err15)

	_, _, err = parseOptionalLMKID("CC", []byte("%AB"))
	require.ErrorIs(t, err, errorcodes.Err15)
}
