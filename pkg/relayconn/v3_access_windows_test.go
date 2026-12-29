//go:build kamune_v3_integration

package relayconn

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func secureKeyFile(t *testing.T, path string) {
	t.Helper()
	a := require.New(t)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	a.NoError(err)
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + sid + ")")
	a.NoError(err)
	dacl, _, err := sd.DACL()
	a.NoError(err)
	a.NoError(windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}
