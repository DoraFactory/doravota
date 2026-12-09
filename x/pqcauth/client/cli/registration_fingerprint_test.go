package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegistrationFingerprints(t *testing.T) {
	signing, recovery := []byte("signing"), []byte("recovery")
	sig, rec := sha256.Sum256(signing), sha256.Sum256(recovery)
	s, r := hex.EncodeToString(sig[:]), hex.EncodeToString(rec[:])
	for _, tc := range []struct {
		name    string
		flags   map[string]string
		wantErr string
	}{
		{"display", nil, ""},
		{"match", map[string]string{"signing": s, "recovery": strings.ToUpper(r)}, ""},
		{"swapped", map[string]string{"signing": r}, "signing"},
		{"wrong recovery", map[string]string{"signing": s, "recovery": s}, "recovery"},
		{"empty expected", map[string]string{"recovery": ""}, "64-character"},
		{"short", map[string]string{"signing": "abcd"}, "64-character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := registerKeyCommand()
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			for role, val := range tc.flags {
				require.NoError(t, cmd.Flags().Set("expect-"+role+"-key-sha256", val))
			}
			err := checkRegistrationFingerprints(cmd, signing, recovery)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
				require.Contains(t, stderr.String(), s)
				require.Contains(t, stderr.String(), r)
			}
			require.Empty(t, stdout.String())
		})
	}
}
