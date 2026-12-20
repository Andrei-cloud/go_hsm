package logic

import (
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/stretchr/testify/require"
)

func TestExecuteA0_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	// Mode 0: Generate double-length TDES ZPK under Key-Block LMK 01 with optional block.
	resp, err := ExecuteA0([]byte("0FFFS%01#72T2B00E010005L"))
	require.NoError(t, err)
	require.Equal(t, "A100", string(resp[:4]))

	blockBytes, rest, err := frameThalesKeyBlock("A0", resp[4:])
	require.NoError(t, err)
	require.Len(t, rest, 6) // 6H KCV

	// Verify generated S-block unwraps cleanly and matches header & KCV.
	rawHdr, clearKey, err := LMKProviderInstance.UnwrapLMKKeyBlock(blockBytes, "01")
	require.NoError(t, err)
	hdr, err := parseKeyBlockHeaderASCII(rawHdr)
	require.NoError(t, err)
	require.Equal(t, "72", hdr.KeyUsage)
	require.Equal(t, byte('T'), hdr.Algorithm)
	require.Equal(t, byte('B'), hdr.ModeOfUse)
	require.Equal(t, "00", hdr.KeyVersionNum)
	require.Equal(t, byte('E'), hdr.Exportability)
	require.Equal(t, 1, hdr.OptionalBlocks)
	require.Equal(t, "01", hdr.LMKID)
	require.Len(t, clearKey, 16)
	require.True(t, cryptoutils.CheckKeyParity(clearKey))

	wantKCV, err := cryptoutils.KeyCV(cryptoutils.Raw2B(clearKey), 6)
	require.NoError(t, err)
	require.Equal(t, string(wantKCV), string(rest))

	// Mode 0: Generate AES-256 key under Key-Block LMK 01 with '%' after '#' and AES-CMAC KCV.
	aesResp, err := ExecuteA0([]byte("0FFFS#D0A3B01N00%01"))
	require.NoError(t, err)
	require.Equal(t, "A100", string(aesResp[:4]))

	aesBlock, aesKCV, err := frameThalesKeyBlock("A0", aesResp[4:])
	require.NoError(t, err)
	require.Len(t, aesKCV, 6)

	aesRawHdr, aesClear, err := LMKProviderInstance.UnwrapLMKKeyBlock(aesBlock, "01")
	require.NoError(t, err)
	aesHdr, err := parseKeyBlockHeaderASCII(aesRawHdr)
	require.NoError(t, err)
	require.Equal(t, byte('A'), aesHdr.Algorithm)
	require.Len(t, aesClear, 32)

	wantAESKCV, err := cryptoutils.AESKeyCV(aesClear, 6)
	require.NoError(t, err)
	require.Equal(t, string(wantAESKCV), string(aesKCV))

	// Mode 1: Generate ZPK under Key-Block LMK and export under Key-Block ZMK as TR-31 ('R').
	clearZMK, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	zmkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "K0",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, clearZMK, "01")

	mode1Req := append([]byte("1FFFS;0"), zmkBlock...)
	mode1Req = append(mode1Req, []byte("R%01#P0T2B00N00")...)

	mode1Resp, err := ExecuteA0(mode1Req)
	require.NoError(t, err)
	require.Equal(t, "A100", string(mode1Resp[:4]))

	lmkOut, afterLMK, err := frameThalesKeyBlock("A0", mode1Resp[4:])
	require.NoError(t, err)
	require.Equal(t, byte('R'), afterLMK[0])

	tr31Block, kcvTail, err := readKeyBlock("A0", afterLMK)
	require.NoError(t, err)
	require.Len(t, kcvTail, 6)

	_, genKeyFromLMK, err := LMKProviderInstance.UnwrapLMKKeyBlock(lmkOut, "01")
	require.NoError(t, err)

	genKeyFromTR31, err := openKeyBlock("A0", clearZMK, tr31Block, "001")
	require.NoError(t, err)
	require.Equal(t, genKeyFromLMK, genKeyFromTR31)

	// Error paths.
	_, err = ExecuteA0([]byte("0FFFU"))
	require.ErrorIs(t, err, errorcodes.ErrA1)
	_, err = ExecuteA0([]byte("0FFFS%01"))
	require.ErrorIs(t, err, errorcodes.Err15)
	_, err = ExecuteA0([]byte("0FFFS%00#P0T2B00N00"))
	require.ErrorIs(t, err, errorcodes.ErrA3)
	_, err = ExecuteA0([]byte("1FFFS;0U0123456789ABCDEFFEDCBA9876543210X%01#P0T2B00N00"))
	require.ErrorIs(t, err, errorcodes.ErrA1)
}

func TestExecuteBU_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearTDES, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	tdesBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "P0",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, clearTDES, "01")

	// Default 16-hex KCV under key-block LMK ("FF").
	resp16, err := ExecuteBU(append([]byte("FF1"), tdesBlock...))
	require.NoError(t, err)
	require.Equal(t, "BV00", string(resp16[:4]))

	want16, err := cryptoutils.KeyCV(cryptoutils.Raw2B(clearTDES), 16)
	require.NoError(t, err)
	require.Equal(t, string(want16), string(resp16[4:]))

	// 6-hex KCV via ";01%01".
	req6 := append([]byte("FF1"), tdesBlock...)
	req6 = append(req6, []byte(";01%01")...)
	resp6, err := ExecuteBU(req6)
	require.NoError(t, err)
	require.Equal(t, "BV00"+string(want16[:6]), string(resp6))

	// AES-256 key block (all zeros — skips DES parity, computes AES-CMAC KCV).
	clearAES := make([]byte, 32)
	aesBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "D0",
		Algorithm: 'A',
		ModeOfUse: 'B',
	}, clearAES, "01")

	aesReq := append([]byte("FF5"), aesBlock...)
	aesReq = append(aesReq, []byte(";01%01")...)
	aesResp, err := ExecuteBU(aesReq)
	require.NoError(t, err)

	wantAES6, err := cryptoutils.AESKeyCV(clearAES, 6)
	require.NoError(t, err)
	require.Equal(t, "BV00"+string(wantAES6), string(aesResp))

	// Mismatched LMK ID %02 -> ErrA3.
	badLMKReq := append([]byte("FF1"), tdesBlock...)
	badLMKReq = append(badLMKReq, []byte("%02")...)
	_, err = ExecuteBU(badLMKReq)
	require.ErrorIs(t, err, errorcodes.ErrA3)

	// Bad parity TDES S-block -> Err01.
	badParityTDES, err := hex.DecodeString("0023456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)
	badParityBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "P0",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, badParityTDES, "01")
	_, err = ExecuteBU(append([]byte("FF1"), badParityBlock...))
	require.ErrorIs(t, err, errorcodes.Err01)
}

func TestExecuteHC_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearTMK, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	tmkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "51",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, clearTMK, "01")

	req := append(append([]byte(nil), tmkBlock...), []byte(";XS0%01#71B00N00")...)
	resp, err := ExecuteHC(req)
	require.NoError(t, err)
	require.Equal(t, "HD00", string(resp[:4]))
	require.Equal(t, byte('X'), resp[4])

	// 4 ("HD00") + 1 ('X') + 32H (under TMK) = 37, followed by 'S' key block under LMK.
	encUnderTMK, err := hex.DecodeString(string(resp[5:37]))
	require.NoError(t, err)

	clearUnderTMK, err := underZMK(clearTMK, encUnderTMK, false)
	require.NoError(t, err)

	lmkBlock, tail, err := frameThalesKeyBlock("HC", resp[37:])
	require.NoError(t, err)
	require.Empty(t, tail)

	rawHdr, clearUnderLMK, err := LMKProviderInstance.UnwrapLMKKeyBlock(lmkBlock, "01")
	require.NoError(t, err)
	hdr, err := parseKeyBlockHeaderASCII(rawHdr)
	require.NoError(t, err)
	require.Equal(t, "71", hdr.KeyUsage)
	require.Equal(t, clearUnderTMK, clearUnderLMK)

	// Non-TMK usage (P0) rejected with ErrA6.
	badTMK := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "P0",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, clearTMK, "01")
	_, err = ExecuteHC(badTMK)
	require.ErrorIs(t, err, errorcodes.ErrA6)
}

func TestExecuteHA_RejectsKeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearTMK, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	tmkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:  "51",
		Algorithm: 'T',
		ModeOfUse: 'B',
	}, clearTMK, "01")

	_, err = ExecuteHA(tmkBlock)
	require.ErrorIs(t, err, errorcodes.ErrA1)

	// Variant TMK with Key-Block LMK ID %01 -> ErrA1.
	_, err = ExecuteHA([]byte("U0123456789ABCDEFFEDCBA9876543210%01"))
	require.ErrorIs(t, err, errorcodes.ErrA1)

	// Variant TMK with unknown LMK ID %99 -> Err13.
	_, err = ExecuteHA([]byte("U0123456789ABCDEFFEDCBA9876543210%99"))
	require.ErrorIs(t, err, errorcodes.Err13)
}
