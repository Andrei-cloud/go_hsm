package logic

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildKQRequest assembles a KQ request for the given scheme/mode. For modes 1
// and 2 the caller appends the 2-byte ARC as arpcTail (ARPC method 1); mode 0
// passes a nil tail.
func buildKQRequest(mode, scheme byte, mkacHex string, panPsn, atc, unData, data, arqc, arpcTail []byte) []byte {
	req := make([]byte, 0, 2+len(mkacHex)+len(panPsn)+len(atc)+len(unData)+2+len(data)+1+len(arqc)+len(arpcTail))
	req = append(req, '0'+mode, '0'+scheme)
	req = append(req, []byte(mkacHex)...)
	req = append(req, panPsn...)
	req = append(req, atc...)
	req = append(req, unData...)
	req = append(req, []byte(fmt.Sprintf("%02X", len(data)))...)
	req = append(req, data...)
	req = append(req, ';')
	req = append(req, arqc...)
	req = append(req, arpcTail...)

	return req
}

// TestExecuteKQMChip drives ExecuteKQ for the Mastercard M/Chip scheme (scheme
// 1). M/Chip shares the Visa CVN 10 algorithm in go_hsm (Option A UDK, no
// session key, ARPC method 1 with a 2-byte ARC), so the expected ARQC/ARPC are
// produced by the same cryptoutils functions ExecuteKQ calls, with the PAN/PSN
// derived exactly as KQ derives them. This is a self-consistent round trip,
// which is exactly what the sandbox needs: the ARQC the terminal sends is made
// by the same generator, and go_hsm is the only authority that verifies it.
func TestExecuteKQMChip(t *testing.T) {
	t.Parallel()

	require.NoError(t, SetupTestLMKProvider())

	mkacHex := "0123456789ABCDEFFEDCBA9876543210" // clear under the test LMK.
	mkac, _ := hex.DecodeString(mkacHex)
	// 8-byte PAN/PSN: 7 BCD PAN bytes + 1 PSN byte, as Way4's adapter sends it.
	panPsn, _ := hex.DecodeString("4143290017934401")
	atc, _ := hex.DecodeString("0001")
	unData, _ := hex.DecodeString("12345678")
	// A 40-byte CDOL1 block, the layout captured from the live Way4 TS.
	data, _ := hex.DecodeString(
		"000000001000000000000000036800000000000368261212001234567839000001a0000322000080",
	)
	arc, _ := hex.DecodeString("3030") // "00"

	// KQ derives PAN from the first 7 bytes and PSN from the 8th.
	pan := hex.EncodeToString(panPsn[:7])
	psn := hex.EncodeToString(panPsn[7:8])

	arqc, err := cryptoutils.GenerateARQC10(mkac, data, pan, psn)
	require.NoError(t, err)
	wantARPC, err := cryptoutils.GenerateARPC10(mkac, arqc, arc, pan, psn)
	require.NoError(t, err)

	// Mode 0: verification only.
	resp, err := ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, atc, unData, data, arqc, nil))
	require.NoError(t, err)
	assert.Equal(t, "KR00", string(resp))

	// Mode 2: ARPC generation (8-byte ARPC -> 16 hex chars).
	resp, err = ExecuteKQ(buildKQRequest(2, 1, mkacHex, panPsn, atc, unData, data, arqc, arc))
	require.NoError(t, err)
	assert.Equal(t, "KR00"+hex.EncodeToString(wantARPC), string(resp))

	// Mode 1: verify + ARPC together.
	resp, err = ExecuteKQ(buildKQRequest(1, 1, mkacHex, panPsn, atc, unData, data, arqc, arc))
	require.NoError(t, err)
	assert.Equal(t, "KR00"+hex.EncodeToString(wantARPC), string(resp))

	// Scheme 1 (M/Chip) must produce exactly the same result as scheme 0
	// (Visa CVN 10) for identical inputs, confirming the shared algorithm.
	respVisa, err := ExecuteKQ(buildKQRequest(1, 0, mkacHex, panPsn, atc, unData, data, arqc, arc))
	require.NoError(t, err)
	assert.Equal(t, string(respVisa), string(resp))

	// A wrong ARQC must fail verification with code 01.
	bad := make([]byte, len(arqc))
	copy(bad, arqc)
	bad[0] ^= 0xFF
	_, err = ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, atc, unData, data, bad, nil))
	require.Error(t, err)

	// An unsupported scheme digit is rejected (scheme 2 and above).
	_, err = ExecuteKQ(buildKQRequest(0, 2, mkacHex, panPsn, atc, unData, data, make([]byte, 8), nil))
	require.Error(t, err)
}
