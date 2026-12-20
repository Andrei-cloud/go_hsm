package logic

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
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

// TestExecuteKQMChip verifies ExecuteKQ for Mastercard M/Chip (Scheme ID '1',
// CVN 0x10/0x11) using independent vectors verified against
// paymentcardtools.com/arqc-calculators/mchip (Option A UDK + Mastercard
// Proprietary SKD for ARQC, Option A UDK Method 1 for ARPC).
func TestExecuteKQMChip(t *testing.T) {
	t.Parallel()

	require.NoError(t, SetupTestLMKProvider())

	const mkacHex = "0123456789ABCDEFFEDCBA9876543210" // clear under the test LMK (odd parity).

	// 8-byte PAN/PSN: 7 BCD PAN bytes + 1 PSN byte, as Way4's adapter sends it.
	panPsn, err := hex.DecodeString("4143290017934401")
	require.NoError(t, err)

	arc, err := hex.DecodeString("3030") // "00"
	require.NoError(t, err)

	vectors := []struct {
		name     string
		atcHex   string
		unHex    string
		dataHex  string
		arqcHex  string
		arpcHex  string
		visaARQC string
	}{
		{
			name:     "Way4 CDOL1 vector 1 (ATC=0001, UN=12345678)",
			atcHex:   "0001",
			unHex:    "12345678",
			dataHex:  "000000001000000000000000036800000000000368261212001234567839000001a0000322000080",
			arqcHex:  "A2B9E055CBFC3383",
			arpcHex:  "CDE085CD4B438325",
			visaARQC: "977E2F5C873B6713",
		},
		{
			name:    "Way4 CDOL1 vector 2 (ATC=0042, UN=DEADBEEF)",
			atcHex:  "0042",
			unHex:   "DEADBEEF",
			dataHex: "00000000100000000000000003680000000000036826121200deadbeef39000042a0000322000080",
			arqcHex: "BCB90A0904D6B364",
			arpcHex: "309C7E4DDFF80CC1",
		},
	}

	for _, vec := range vectors {
		t.Run(vec.name, func(t *testing.T) {
			t.Parallel()

			atc, err := hex.DecodeString(vec.atcHex)
			require.NoError(t, err)

			unData, err := hex.DecodeString(vec.unHex)
			require.NoError(t, err)

			data, err := hex.DecodeString(vec.dataHex)
			require.NoError(t, err)

			arqc, err := hex.DecodeString(vec.arqcHex)
			require.NoError(t, err)

			wantARPC := strings.ToLower(vec.arpcHex)

			// Mode 0: verification only.
			resp, err := ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, atc, unData, data, arqc, nil))
			require.NoError(t, err)
			assert.Equal(t, "KR00", string(resp))

			// Mode 2: ARPC generation (8-byte ARPC -> 16 hex chars).
			resp, err = ExecuteKQ(buildKQRequest(2, 1, mkacHex, panPsn, atc, unData, data, arqc, arc))
			require.NoError(t, err)
			assert.Equal(t, "KR00"+wantARPC, string(resp))

			// Mode 1: verify + ARPC together.
			resp, err = ExecuteKQ(buildKQRequest(1, 1, mkacHex, panPsn, atc, unData, data, arqc, arc))
			require.NoError(t, err)
			assert.Equal(t, "KR00"+wantARPC, string(resp))

			// Scheme 1 ARQC must not verify under Scheme 0 (Visa CVN 10 static UDK).
			_, err = ExecuteKQ(buildKQRequest(0, 0, mkacHex, panPsn, atc, unData, data, arqc, nil))
			require.ErrorIs(t, err, errorcodes.Err01)

			// Changing ATC breaks Scheme 1 verification (session key depends on ATC).
			altATC := []byte{atc[0], atc[1] ^ 0x01}
			_, err = ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, altATC, unData, data, arqc, nil))
			require.ErrorIs(t, err, errorcodes.Err01)

			// Changing UN breaks Scheme 1 verification (session key depends on UN).
			altUN := []byte{unData[0] ^ 0x01, unData[1], unData[2], unData[3]}
			_, err = ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, atc, altUN, data, arqc, nil))
			require.ErrorIs(t, err, errorcodes.Err01)

			if vec.visaARQC != "" {
				visaARQC, err := hex.DecodeString(vec.visaARQC)
				require.NoError(t, err)

				// Static-UDK ARQC verifies under Scheme 0 regardless of ATC or UN,
				// but fails under Scheme 1.
				resp, err = ExecuteKQ(buildKQRequest(0, 0, mkacHex, panPsn, atc, unData, data, visaARQC, nil))
				require.NoError(t, err)
				assert.Equal(t, "KR00", string(resp))

				resp, err = ExecuteKQ(buildKQRequest(0, 0, mkacHex, panPsn, altATC, altUN, data, visaARQC, nil))
				require.NoError(t, err)
				assert.Equal(t, "KR00", string(resp))

				_, err = ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, atc, unData, data, visaARQC, nil))
				require.ErrorIs(t, err, errorcodes.Err01)
			}
		})
	}

	atc, _ := hex.DecodeString("0001")
	unData, _ := hex.DecodeString("12345678")
	data, _ := hex.DecodeString("000000001000000000000000036800000000000368261212001234567839000001a0000322000080")
	arqc, _ := hex.DecodeString("A2B9E055CBFC3383")

	// A wrong ARQC must fail verification with code 01.
	badARQC := make([]byte, len(arqc))
	copy(badARQC, arqc)
	badARQC[0] ^= 0xFF
	_, err = ExecuteKQ(buildKQRequest(0, 1, mkacHex, panPsn, atc, unData, data, badARQC, nil))
	require.ErrorIs(t, err, errorcodes.Err01)

	// An MK-AC with invalid DES parity must fail with code 10 (MK-AC parity error).
	badParityMKAC := strings.Repeat("00", 16)
	_, err = ExecuteKQ(buildKQRequest(0, 1, badParityMKAC, panPsn, atc, unData, data, arqc, nil))
	require.ErrorIs(t, err, errorcodes.Err10)

	// An unsupported scheme digit is rejected with code 68 (scheme 2 and above).
	_, err = ExecuteKQ(buildKQRequest(0, 2, mkacHex, panPsn, atc, unData, data, make([]byte, 8), nil))
	require.ErrorIs(t, err, errorcodes.Err68)
}
