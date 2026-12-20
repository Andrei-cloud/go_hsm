package logic

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/stretchr/testify/require"
)

func TestExecuteM6M8_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearMACKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	m3Both := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "M3", Algorithm: 'T', ModeOfUse: 'C'}, clearMACKey, "01")
	m1Both := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "M1", Algorithm: 'T', ModeOfUse: 'C'}, clearMACKey, "01")
	m0Both := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "M0", Algorithm: 'T', ModeOfUse: 'C'}, clearMACKey, "01")
	m3GenOnly := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "M3", Algorithm: 'T', ModeOfUse: 'G'}, clearMACKey, "01")
	m3VerOnly := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "M3", Algorithm: 'T', ModeOfUse: 'V'}, clearMACKey, "01")

	msg := binaryMessage(macTestMessage)

	// Retail MAC (alg 3) with FFF + M3 key block + %01.
	resp, err := ExecuteM6([]byte("00131FFF" + string(m3Both) + msg + "%01"))
	require.NoError(t, err)
	require.Equal(t, "M700"+macRetail, string(resp))

	verResp, err := ExecuteM8([]byte("00131FFF" + string(m3Both) + msg + macRetail + "%01"))
	require.NoError(t, err)
	require.Equal(t, "M900", string(verResp))

	// Algorithm 1 with FFF + M1 key block.
	resp, err = ExecuteM6([]byte("00111FFF" + string(m1Both) + msg))
	require.NoError(t, err)
	require.Equal(t, "M700"+macTripleDES, string(resp))

	verResp, err = ExecuteM8([]byte("00111FFF" + string(m1Both) + msg + macTripleDES))
	require.NoError(t, err)
	require.Equal(t, "M900", string(verResp))

	// Generic M0 works for both alg 1 and alg 3.
	resp, err = ExecuteM6([]byte("00131FFF" + string(m0Both) + msg))
	require.NoError(t, err)
	require.Equal(t, "M700"+macRetail, string(resp))

	resp, err = ExecuteM6([]byte("00111FFF" + string(m0Both) + msg))
	require.NoError(t, err)
	require.Equal(t, "M700"+macTripleDES, string(resp))

	// Usage/algorithm binding: M1 rejected on alg 3, M3 rejected on alg 1.
	_, err = ExecuteM6([]byte("00131FFF" + string(m1Both) + msg))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	_, err = ExecuteM6([]byte("00111FFF" + string(m3Both) + msg))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	// Mode of use enforcement: G allowed in M6 / rejected in M8; V allowed in M8 / rejected in M6.
	resp, err = ExecuteM6([]byte("00131FFF" + string(m3GenOnly) + msg))
	require.NoError(t, err)
	require.Equal(t, "M700"+macRetail, string(resp))

	_, err = ExecuteM8([]byte("00131FFF" + string(m3GenOnly) + msg + macRetail))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	_, err = ExecuteM6([]byte("00131FFF" + string(m3VerOnly) + msg))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	verResp, err = ExecuteM8([]byte("00131FFF" + string(m3VerOnly) + msg + macRetail))
	require.NoError(t, err)
	require.Equal(t, "M900", string(verResp))

	// LMK context errors.
	_, err = ExecuteM6([]byte("00131FFF" + macTestKey + msg))
	require.ErrorIs(t, err, errorcodes.ErrA1)

	_, err = ExecuteM6([]byte("00131FFF" + string(m3Both) + msg + "%02"))
	require.ErrorIs(t, err, errorcodes.ErrA3)

	_, err = ExecuteM8([]byte("00131FFF" + string(m3Both) + msg + macRetail + "%99"))
	require.ErrorIs(t, err, errorcodes.Err13)
}

func TestExecuteA6A8_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearZMK, err := hex.DecodeString("FEDCBA98765432100123456789ABCDEF")
	require.NoError(t, err)
	clearKey, err := hex.DecodeString(exchangeKey)
	require.NoError(t, err)

	zmkBoth := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "K0", Algorithm: 'T', ModeOfUse: 'B'}, clearZMK, "01")
	zmkDec := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "52", Algorithm: 'T', ModeOfUse: 'D'}, clearZMK, "01")
	zmkEnc := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "52", Algorithm: 'T', ModeOfUse: 'E'}, clearZMK, "01")
	zmkSlot02 := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "K0", Algorithm: 'T', ModeOfUse: 'B'}, clearZMK, "02")

	keyExpE := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:      "M3",
		Algorithm:     'T',
		ModeOfUse:     'C',
		KeyVersionNum: "00",
		Exportability: 'E',
	}, clearKey, "01")
	keyExpN := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:      "M3",
		Algorithm:     'T',
		ModeOfUse:     'C',
		KeyVersionNum: "00",
		Exportability: 'N',
	}, clearKey, "01")
	keyExpS := mustWrapTestKeyBlock(t, KeyBlockHeader{
		KeyUsage:      "M3",
		Algorithm:     'T',
		ModeOfUse:     'C',
		KeyVersionNum: "00",
		Exportability: 'S',
	}, clearKey, "01")

	// Exportability 'E': TR-31 ('R') allowed, ECB ('X') rejected with Err29.
	exportedTR31, err := ExecuteA8([]byte("FFF" + string(zmkBoth) + string(keyExpE) + "R%01"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(exportedTR31), "A900RB0096M3TC00E0000"))
	require.True(t, strings.HasSuffix(string(exportedTR31), exchangeKeyKCV))

	_, err = ExecuteA8([]byte("FFF" + string(zmkBoth) + string(keyExpE) + "X%01"))
	require.ErrorIs(t, err, errorcodes.Err29)

	// Exportability 'N': both TR-31 ('R') and ECB ('X') rejected with Err29.
	_, err = ExecuteA8([]byte("FFF" + string(zmkBoth) + string(keyExpN) + "R%01"))
	require.ErrorIs(t, err, errorcodes.Err29)

	_, err = ExecuteA8([]byte("FFF" + string(zmkBoth) + string(keyExpN) + "X%01"))
	require.ErrorIs(t, err, errorcodes.Err29)

	// Exportability 'S': ECB ('X') permitted and matches OpenSSL reference vector.
	exportedECB, err := ExecuteA8([]byte("FFF" + string(zmkEnc) + string(keyExpS) + "X%01"))
	require.NoError(t, err)
	require.Equal(t, "A900X"+exchangeKeyUnderZMK+exchangeKeyKCV, string(exportedECB))

	// A6 round-trip: re-import TR-31 block under FFF + Key-Block ZMK into Key-Block LMK.
	tr31Payload := string(exportedTR31[len("A900") : len(exportedTR31)-kcvDigits])

	imported, err := ExecuteA6([]byte("FFF" + string(zmkDec) + tr31Payload + "S%01"))
	require.NoError(t, err)
	require.Equal(t, "A700", string(imported[:4]))

	kbOut, kcvTail, err := frameThalesKeyBlock("A6", imported[4:])
	require.NoError(t, err)
	require.Equal(t, exchangeKeyKCV, string(kcvTail))

	rawHdr, unwrapped, err := LMKProviderInstance.UnwrapLMKKeyBlock(kbOut, "01")
	require.NoError(t, err)
	require.Equal(t, clearKey, unwrapped)

	hdr, err := parseKeyBlockHeaderASCII(rawHdr)
	require.NoError(t, err)
	require.Equal(t, "M3", hdr.KeyUsage)
	require.Equal(t, byte('C'), hdr.ModeOfUse)
	require.Equal(t, byte('E'), hdr.Exportability)

	// A6 TR-31 with tightening '#' attributes ('E' -> 'N') succeeds; widening ('E' -> 'S') -> ErrAA.
	tightened, err := ExecuteA6([]byte("FFF" + string(zmkBoth) + tr31Payload + "S%01#M3C01N00"))
	require.NoError(t, err)
	tightBlock, _, err := frameThalesKeyBlock("A6", tightened[4:])
	require.NoError(t, err)
	tightRawHdr, _, err := LMKProviderInstance.UnwrapLMKKeyBlock(tightBlock, "01")
	require.NoError(t, err)
	tightHdr, err := parseKeyBlockHeaderASCII(tightRawHdr)
	require.NoError(t, err)
	require.Equal(t, byte('N'), tightHdr.Exportability)
	require.Equal(t, "01", tightHdr.KeyVersionNum)

	_, err = ExecuteA6([]byte("FFF" + string(zmkBoth) + tr31Payload + "S%01#M3C00S00"))
	require.ErrorIs(t, err, errorcodes.ErrAA)

	_, err = ExecuteA6([]byte("FFF" + string(zmkBoth) + tr31Payload + "S%01#P0B00N00"))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	// A6 importing ECB key under Key-Block ZMK requires '#' attributes.
	importedECB, err := ExecuteA6([]byte("FFF" + string(zmkBoth) + "X" + exchangeKeyUnderZMK + "S%01#72B00E00"))
	require.NoError(t, err)
	require.Equal(t, "A700", string(importedECB[:4]))

	ecbKB, ecbKCV, err := frameThalesKeyBlock("A6", importedECB[4:])
	require.NoError(t, err)
	require.Equal(t, exchangeKeyKCV, string(ecbKCV))

	ecbRawHdr, ecbClear, err := LMKProviderInstance.UnwrapLMKKeyBlock(ecbKB, "01")
	require.NoError(t, err)
	require.Equal(t, clearKey, ecbClear)

	ecbHdr, err := parseKeyBlockHeaderASCII(ecbRawHdr)
	require.NoError(t, err)
	require.Equal(t, "72", ecbHdr.KeyUsage)

	_, err = ExecuteA6([]byte("FFF" + string(zmkBoth) + "X" + exchangeKeyUnderZMK + "S%01"))
	require.ErrorIs(t, err, errorcodes.Err15)

	// A6 parity warning ('A701') with Key-Block output.
	badParityResp, err := ExecuteA6(
		[]byte("FFF" + string(zmkBoth) + "X" + "E02E4FD4DC850651E5B298D235934CCB" + "S#72B00N00"),
	)
	require.NoError(t, err)
	require.Equal(t, "A701", string(badParityResp[:4]))

	// Mode of use and LMK context errors.
	_, err = ExecuteA8([]byte("FFF" + string(zmkDec) + string(keyExpS) + "X"))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	_, err = ExecuteA6([]byte("FFF" + string(zmkEnc) + tr31Payload + "S"))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	_, err = ExecuteA8([]byte("FFF" + string(zmkSlot02) + string(keyExpS) + "X"))
	require.ErrorIs(t, err, errorcodes.ErrA2)

	_, err = ExecuteA8([]byte("008" + exchangeZMK + string(keyExpS) + "X"))
	require.ErrorIs(t, err, errorcodes.ErrA1)

	_, err = ExecuteA6([]byte("FFF" + exchangeZMK + "X" + exchangeKeyUnderZMK + "S#72B00N00"))
	require.ErrorIs(t, err, errorcodes.ErrA1)
}

func TestExecuteFA_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearZMK, err := hex.DecodeString("FEDCBA98765432100123456789ABCDEF")
	require.NoError(t, err)
	clearZPK, err := hex.DecodeString(exchangeKey)
	require.NoError(t, err)

	zmkBoth := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "52", Algorithm: 'T', ModeOfUse: 'B'}, clearZMK, "01")
	zmkEnc := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "52", Algorithm: 'T', ModeOfUse: 'E'}, clearZMK, "01")

	// ECB ZPK -> default Key-Block LMK ZPK header (72 / T / B / 00 / N) + 6H KCV.
	resp, err := ExecuteFA([]byte(string(zmkBoth) + "X" + exchangeKeyUnderZMK))
	require.NoError(t, err)
	require.Equal(t, "FB00", string(resp[:4]))

	kbOut, kcvTail, err := frameThalesKeyBlock("FA", resp[4:])
	require.NoError(t, err)
	require.Equal(t, exchangeKeyKCV, string(kcvTail))

	rawHdr, unwrapped, err := LMKProviderInstance.UnwrapLMKKeyBlock(kbOut, "01")
	require.NoError(t, err)
	require.Equal(t, clearZPK, unwrapped)

	hdr, err := parseKeyBlockHeaderASCII(rawHdr)
	require.NoError(t, err)
	require.Equal(t, "72", hdr.KeyUsage)
	require.Equal(t, byte('B'), hdr.ModeOfUse)
	require.Equal(t, byte('N'), hdr.Exportability)

	// Custom ';' + 16H KCV + '%01' + '#P0B01E00'.
	respLong, err := ExecuteFA([]byte(string(zmkBoth) + "X" + exchangeKeyUnderZMK + ";S0%01#P0B01E00"))
	require.NoError(t, err)
	kbLong, kcvLong, err := frameThalesKeyBlock("FA", respLong[4:])
	require.NoError(t, err)
	require.Len(t, kcvLong, 16)

	rawHdrLong, _, err := LMKProviderInstance.UnwrapLMKKeyBlock(kbLong, "01")
	require.NoError(t, err)
	hdrLong, err := parseKeyBlockHeaderASCII(rawHdrLong)
	require.NoError(t, err)
	require.Equal(t, "P0", hdrLong.KeyUsage)
	require.Equal(t, "01", hdrLong.KeyVersionNum)
	require.Equal(t, byte('E'), hdrLong.Exportability)

	// TR-31 ZPK ('P0', 'E') under Key-Block ZMK.
	tr31ZPK, err := sealKeyBlockWithHeader("FA", clearZMK, clearZPK, KeyBlockHeader{
		KeyUsage:      "P0",
		Algorithm:     'T',
		ModeOfUse:     'B',
		KeyVersionNum: "00",
		Exportability: 'E',
	})
	require.NoError(t, err)

	respTR31, err := ExecuteFA([]byte(string(zmkBoth) + "R" + tr31ZPK + "%01"))
	require.NoError(t, err)
	kbTR31, kcvTR31, err := frameThalesKeyBlock("FA", respTR31[4:])
	require.NoError(t, err)
	require.Equal(t, exchangeKeyKCV, string(kcvTR31))

	rawHdrTR31, clearTR31, err := LMKProviderInstance.UnwrapLMKKeyBlock(kbTR31, "01")
	require.NoError(t, err)
	require.Equal(t, clearZPK, clearTR31)

	hdrTR31, err := parseKeyBlockHeaderASCII(rawHdrTR31)
	require.NoError(t, err)
	require.Equal(t, "P0", hdrTR31.KeyUsage)
	require.Equal(t, byte('E'), hdrTR31.Exportability)

	// Error cases: non-ZPK TR-31 -> ErrA6, non-ZPK '#' -> ErrA6, encrypt-only ZMK -> ErrA8, wrong LMK -> ErrA3.
	tr31MAC, err := sealKeyBlock("FA", clearZMK, clearZPK, "008")
	require.NoError(t, err)

	_, err = ExecuteFA([]byte(string(zmkBoth) + "R" + tr31MAC))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	_, err = ExecuteFA([]byte(string(zmkBoth) + "X" + exchangeKeyUnderZMK + "#M3C00N00"))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	_, err = ExecuteFA([]byte(string(zmkEnc) + "X" + exchangeKeyUnderZMK))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	_, err = ExecuteFA([]byte(string(zmkBoth) + "X" + exchangeKeyUnderZMK + "%02"))
	require.ErrorIs(t, err, errorcodes.ErrA3)
}

func TestExecuteCWCY_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearCVK, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)
	singleDES, err := hex.DecodeString("0123456789ABCDEF")
	require.NoError(t, err)

	cvkBoth := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "C0", Algorithm: 'T', ModeOfUse: 'C'}, clearCVK, "01")
	cvkVisa := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "13", Algorithm: 'T', ModeOfUse: 'C'}, clearCVK, "01")
	cvkGenOnly := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "C0", Algorithm: 'T', ModeOfUse: 'G'}, clearCVK, "01")
	cvkVerOnly := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "C0", Algorithm: 'T', ModeOfUse: 'V'}, clearCVK, "01")
	cvkWrongUsage := mustWrapTestKeyBlock(
		t,
		KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'B'},
		clearCVK,
		"01",
	)
	cvkSingle := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "C0", Algorithm: 'D', ModeOfUse: 'C'}, singleDES, "01")

	// CW generate + CY verify round-trip with %01.
	cwResp, err := ExecuteCW([]byte(string(cvkBoth) + "4111111111111111;2412123%01"))
	require.NoError(t, err)
	require.Equal(t, "CX00424", string(cwResp))

	cyResp, err := ExecuteCY([]byte(string(cvkVisa) + "424" + "4111111111111111;2412123%01"))
	require.NoError(t, err)
	require.Equal(t, "CZ00", string(cyResp))

	_, err = ExecuteCY([]byte(string(cvkVisa) + "999" + "4111111111111111;2412123%01"))
	require.ErrorIs(t, err, errorcodes.Err01)

	// Mode of use enforcement.
	cwGenResp, err := ExecuteCW([]byte(string(cvkGenOnly) + "4111111111111111;2412123"))
	require.NoError(t, err)
	require.Equal(t, "CX00424", string(cwGenResp))

	_, err = ExecuteCY([]byte(string(cvkGenOnly) + "424" + "4111111111111111;2412123"))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	_, err = ExecuteCW([]byte(string(cvkVerOnly) + "4111111111111111;2412123"))
	require.ErrorIs(t, err, errorcodes.ErrA8)

	cyVerResp, err := ExecuteCY([]byte(string(cvkVerOnly) + "424" + "4111111111111111;2412123"))
	require.NoError(t, err)
	require.Equal(t, "CZ00", string(cyVerResp))

	// Usage, length, and LMK context errors.
	_, err = ExecuteCW([]byte(string(cvkWrongUsage) + "4111111111111111;2412123"))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	_, err = ExecuteCW([]byte(string(cvkSingle) + "4111111111111111;2412123"))
	require.ErrorIs(t, err, errorcodes.ErrA5)

	_, err = ExecuteCW([]byte(string(cvkBoth) + "4111111111111111;2412123%02"))
	require.ErrorIs(t, err, errorcodes.ErrA3)

	_, err = ExecuteCY([]byte("U0123456789ABCDEFFEDCBA9876543210" + "424" + "4111111111111111;2412123%01"))
	require.ErrorIs(t, err, errorcodes.ErrA1)
}

func TestExecuteKQ_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearMKAC, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)
	singleDES, err := hex.DecodeString("0123456789ABCDEF")
	require.NoError(t, err)

	mkacBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "E0", Algorithm: 'T', ModeOfUse: 'X'}, clearMKAC, "01")
	wrongUsage := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "P0", Algorithm: 'T', ModeOfUse: 'B'}, clearMKAC, "01")
	singleBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "E0", Algorithm: 'D', ModeOfUse: 'X'}, singleDES, "01")

	panPsn, err := hex.DecodeString("1111111111111100")
	require.NoError(t, err)
	atc, err := hex.DecodeString("005E")
	require.NoError(t, err)
	unpredictableNum, err := hex.DecodeString("52BF4585")
	require.NoError(t, err)
	txnData, err := hex.DecodeString("0000000123000000000000000784800004800008402505220052BF45851800005E06011203")
	require.NoError(t, err)
	visaARQC, err := hex.DecodeString("076C5766F738E9A6")
	require.NoError(t, err)
	arc, err := hex.DecodeString("3030")
	require.NoError(t, err)

	buildKQ := func(modeScheme string, key, arqc, optARC []byte, suffix string) []byte {
		req := append([]byte(modeScheme), key...)
		req = append(req, panPsn...)
		req = append(req, atc...)
		req = append(req, unpredictableNum...)
		req = append(req, []byte("25")...)
		req = append(req, txnData...)
		req = append(req, ';')
		req = append(req, arqc...)
		req = append(req, optARC...)
		req = append(req, []byte(suffix)...)

		return req
	}

	// Visa CVN 10 Mode 0 + %01.
	resp0, err := ExecuteKQ(buildKQ("00", mkacBlock, visaARQC, nil, "%01"))
	require.NoError(t, err)
	require.Equal(t, "KR00", string(resp0))

	// Visa CVN 10 Mode 1 (verify ARQC + generate ARPC) + %01.
	resp1, err := ExecuteKQ(buildKQ("10", mkacBlock, visaARQC, arc, "%01"))
	require.NoError(t, err)
	require.Equal(t, "KR00", string(resp1[:4]))
	require.Len(t, resp1, 20)

	// Mastercard M/Chip (Scheme 1) Mode 1 with Key-Block MK-AC.
	mchipARQC, err := cryptoutils.GenerateARQCMChip(
		clearMKAC,
		txnData,
		atc,
		unpredictableNum,
		"11111111111111",
		"00",
	)
	require.NoError(t, err)

	respMChip, err := ExecuteKQ(buildKQ("11", mkacBlock, mchipARQC, arc, "%01"))
	require.NoError(t, err)
	require.Equal(t, "KR00", string(respMChip[:4]))
	require.Len(t, respMChip, 20)

	// Error cases.
	_, err = ExecuteKQ(buildKQ("00", wrongUsage, visaARQC, nil, ""))
	require.ErrorIs(t, err, errorcodes.ErrA6)

	_, err = ExecuteKQ(buildKQ("00", singleBlock, visaARQC, nil, ""))
	require.ErrorIs(t, err, errorcodes.ErrA5)

	_, err = ExecuteKQ(buildKQ("00", mkacBlock, visaARQC, nil, "%02"))
	require.ErrorIs(t, err, errorcodes.ErrA3)

	_, err = ExecuteKQ(buildKQ("00", []byte("U0123456789ABCDEFFEDCBA9876543210"), visaARQC, nil, "%01"))
	require.ErrorIs(t, err, errorcodes.ErrA1)
}
