package relayconn

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseCertFingerprint(t *testing.T) {
	der := []byte("certificate")
	sum := sha256.Sum256(der)
	hexFP := CertFingerprint(der)
	var colons []string
	for i := 0; i < len(hexFP); i += 2 {
		colons = append(colons, strings.ToUpper(hexFP[i:i+2]))
	}

	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{name: "hex", in: hexFP},
		{name: "openssl", in: strings.Join(colons, ":")},
		{name: "spaces", in: " " + strings.ToUpper(hexFP) + "\n"},
		{name: "empty", in: "", wantErr: true},
		{name: "short", in: hexFP[:62], wantErr: true},
		{name: "long", in: hexFP + "00", wantErr: true},
		{name: "not hex", in: "zz" + hexFP[2:], wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			fp, err := ParseCertFingerprint(tc.in)
			if tc.wantErr {
				a.ErrorIs(err, ErrInvalidCertFingerprint)
				return
			}
			a.NoError(err)
			a.Equal(sum[:], fp)
		})
	}

}
