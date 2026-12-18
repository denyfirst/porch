package announce

import (
	"encoding/json"
	"strings"
	"testing"
)

// An SSH identification line names its software from the list, says whether
// a version came with it, and keeps no part of the version.
func TestAnSSHIdentificationKeepsTheNameAndNotTheVersion(t *testing.T) {
	cases := []struct {
		software, comments string
		name               string
		versioned          bool
	}{
		{"OpenSSH_9.6p1", "Ubuntu-3ubuntu13.5", "OpenSSH", true},
		{"OpenSSH_for_Windows_9.5", "", "OpenSSH", true},
		{"dropbear_2022.83", "", "Dropbear", true},
		{"dropbear", "", "Dropbear", false},
		{"ROSSSH", "", "MikroTik RouterOS", false},
		{"Go", "", "Go", false},
		{"Erlang/5.1.4", "", "Erlang/OTP", true},
		{"SSHD-CORE-2.9.2", "", "Apache MINA SSHD", true},
		{"OpenSSH", "Debian-5+deb12u3", "OpenSSH", true},
		{"Goanywhere_1.0", "", "", false},
		{"MyOwnServer_1.0", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		got := FromSSHIdentification(c.software, c.comments)
		if c.name == "" {
			if len(got) != 0 {
				t.Errorf("%q named %+v, which is not on the list", c.software, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Name != c.name || got[0].Where != Identification || got[0].Versioned != c.versioned {
			t.Errorf("%q %q: got %+v, want %s, versioned %v", c.software, c.comments, got, c.name, c.versioned)
			continue
		}
		body, _ := json.Marshal(got)
		for _, part := range []string{"9.6", "3ubuntu", "2022", "deb12"} {
			if strings.Contains(string(body), part) {
				t.Errorf("%q kept %q of its version: %s", c.software, part, body)
			}
		}
	}
}
