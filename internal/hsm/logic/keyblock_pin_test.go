package logic

import (
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
	"github.com/stretchr/testify/require"
)

func mustEncryptTestPINBlock(t *testing.T, clearKey []byte, pin, account string) string {
	t.Helper()

	format, err := pinblock.ParseThalesFormat("01")
	require.NoError(t, err)

	plainHex, err := pinblock.EncodePinBlock(pin, account, format)
	require.NoError(t, err)

	plainBin, err := hex.DecodeString(plainHex)
	require.NoError(t, err)

	enc, err := cryptPinBlock(clearKey, plainBin, true)
	require.NoError(t, err)

	return hex.EncodeToString(enc)
}

func TestExecuteCA_CC_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearSrc, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)
	clearDst, err := hex.DecodeString("FEDCBA98765432100123456789ABCDEF")
	require.NoError(t, err)

	account := "400000123456"
	srcPB := mustEncryptTestPINBlock(t, clearSrc, "1234", account)

	tpkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "71", Algorithm: 'T', ModeOfUse: 'B'}, clearSrc, "01")
	zpkSrcBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'D'}, clearSrc, "01")
	zpkDstBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'E'}, clearDst, "01")
	zpkDstLMK02 := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'E'}, clearDst, "02")
	zpkWrongMode := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'D'}, clearDst, "01")

	// CA: TPK ('S') -> ZPK ('S') with %01.
	caReq := append(append([]byte(nil), tpkBlock...), zpkDstBlock...)
	caReq = append(caReq, []byte("12"+srcPB+"0101"+account+"%01")...)
	caResp, err := ExecuteCA(caReq)
	require.NoError(t, err)
	require.Equal(t, "CB0004", string(caResp[:6]))

	// CC: ZPK ('S', D) -> ZPK ('S', E) with %01.
	ccReq := append(append([]byte(nil), zpkSrcBlock...), zpkDstBlock...)
	ccReq = append(ccReq, []byte("12"+srcPB+"0101"+account+"%01")...)
	ccResp, err := ExecuteCC(ccReq)
	require.NoError(t, err)
	require.Equal(t, "CD0004", string(ccResp[:6]))
	require.Equal(t, string(caResp[6:22]), string(ccResp[6:22]))

	// CC: Destination key with mode 'D' (decrypt-only) -> ErrA8.
	badModeReq := append(append([]byte(nil), zpkSrcBlock...), zpkWrongMode...)
	badModeReq = append(badModeReq, []byte("12"+srcPB+"0101"+account)...)
	_, err = ExecuteCC(badModeReq)
	require.ErrorIs(t, err, errorcodes.ErrA8)

	// CC: Mixing variant + key-block -> ErrA1.
	mixedReq := append([]byte("U0123456789ABCDEFFEDCBA9876543210"), zpkDstBlock...)
	mixedReq = append(mixedReq, []byte("12"+srcPB+"0101"+account)...)
	_, err = ExecuteCC(mixedReq)
	require.ErrorIs(t, err, errorcodes.ErrA1)

	// CC: Different key-block LMK IDs (01 vs 02) -> ErrA2.
	diffLMKReq := append(append([]byte(nil), zpkSrcBlock...), zpkDstLMK02...)
	diffLMKReq = append(diffLMKReq, []byte("12"+srcPB+"0101"+account)...)
	_, err = ExecuteCC(diffLMKReq)
	require.ErrorIs(t, err, errorcodes.ErrA2)

	// CC: Trailing %02 mismatches LMK 01 blocks -> ErrA3.
	wrongTailReq := append(append([]byte(nil), zpkSrcBlock...), zpkDstBlock...)
	wrongTailReq = append(wrongTailReq, []byte("12"+srcPB+"0101"+account+"%02")...)
	_, err = ExecuteCC(wrongTailReq)
	require.ErrorIs(t, err, errorcodes.ErrA3)
}

func TestExecuteDC_EC_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearPinKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)
	clearPVK, err := hex.DecodeString("0123456789ABCDEF0123456789ABCDEF")
	require.NoError(t, err)

	tpkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "71", Algorithm: 'T', ModeOfUse: 'B'}, clearPinKey, "01")
	zpkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'B'}, clearPinKey, "01")
	pvkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "V2", Algorithm: 'T', ModeOfUse: 'V'}, clearPVK, "01")
	pvkGenOnly := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "V2", Algorithm: 'T', ModeOfUse: 'G'}, clearPVK, "01")

	tail := "CB4EBC0180DFED6E01345513804937" + "1" + "2677" + "%01"

	// DC with Key-Block TPK + Key-Block V2 PVK.
	dcReq := append(append(append([]byte(nil), tpkBlock...), pvkBlock...), tail...)
	dcResp, err := ExecuteDC(dcReq)
	require.NoError(t, err)
	require.Equal(t, "DD00", string(dcResp))

	// EC with Key-Block ZPK + Key-Block V2 PVK.
	ecReq := append(append(append([]byte(nil), zpkBlock...), pvkBlock...), tail...)
	ecResp, err := ExecuteEC(ecReq)
	require.NoError(t, err)
	require.Equal(t, "ED00", string(ecResp))

	// EC rejects TPK usage ("71") -> ErrA6.
	badUsageReq := append(append(append([]byte(nil), tpkBlock...), pvkBlock...), tail...)
	_, err = ExecuteEC(badUsageReq)
	require.ErrorIs(t, err, errorcodes.ErrA6)

	// DC rejects generate-only PVK ('G') -> ErrA8.
	badModeReq := append(append(append([]byte(nil), tpkBlock...), pvkGenOnly...), tail...)
	_, err = ExecuteDC(badModeReq)
	require.ErrorIs(t, err, errorcodes.ErrA8)
}

func TestExecuteDA_EA_BK_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearPinKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)
	clearPVK, err := hex.DecodeString("0123456789ABCDEF0123456789ABCDEF")
	require.NoError(t, err)

	account := "400000123456"
	encPB := mustEncryptTestPINBlock(t, clearPinKey, "1234", account)
	decTable := "0123456789012345"
	valData := "40000012345N"

	tpkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "71", Algorithm: 'T', ModeOfUse: 'B'}, clearPinKey, "01")
	zpkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'B'}, clearPinKey, "01")
	pvkBoth := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "V1", Algorithm: 'T', ModeOfUse: 'C'}, clearPVK, "01")
	pvkVerifyOnly := mustWrapTestKeyBlock(
		t,
		KeyBlockHeader{KeyUsage: "V1", Algorithm: 'T', ModeOfUse: 'V'},
		clearPVK,
		"01",
	)

	// BK with payShield v3.4 Key-Block key type "FFF".
	bkReq := append([]byte("FFF"), zpkBlock...)
	bkReq = append(bkReq, pvkBoth...)
	bkReq = append(bkReq, []byte(encPB+"0104"+account+decTable+valData+"%01")...)
	bkResp, err := ExecuteBK(bkReq)
	require.NoError(t, err)
	require.Equal(t, "BL00", string(bkResp[:4]))

	offset := string(bkResp[4:])
	require.Len(t, offset, 12)

	// BK rejects verify-only PVK ('V') -> ErrA8.
	badBKReq := append([]byte("FFF"), zpkBlock...)
	badBKReq = append(badBKReq, pvkVerifyOnly...)
	badBKReq = append(badBKReq, []byte(encPB+"0104"+account+decTable+valData)...)
	_, err = ExecuteBK(badBKReq)
	require.ErrorIs(t, err, errorcodes.ErrA8)

	// BK rejects "FFF" with variant key -> ErrA1.
	variantBK := "FFFU0123456789ABCDEFFEDCBA9876543210U0123456789ABCDEF0123456789ABCDEF" +
		encPB + "0104" + account + decTable + valData
	_, err = ExecuteBK([]byte(variantBK))
	require.ErrorIs(t, err, errorcodes.ErrA1)

	// DA verifies the offset generated by BK using Key-Block TPK + V1 PVK.
	daReq := append(append([]byte(nil), tpkBlock...), pvkVerifyOnly...)
	daReq = append(daReq, []byte("12"+encPB+"0104"+account+decTable+valData+offset+"%01")...)
	daResp, err := ExecuteDA(daReq)
	require.NoError(t, err)
	require.Equal(t, "DB00", string(daResp))

	// EA verifies the same offset using Key-Block ZPK + V1 PVK.
	eaReq := append(append([]byte(nil), zpkBlock...), pvkBoth...)
	eaReq = append(eaReq, []byte("12"+encPB+"0104"+account+decTable+valData+offset+"%01")...)
	eaResp, err := ExecuteEA(eaReq)
	require.NoError(t, err)
	require.Equal(t, "EB00", string(eaResp))
}
