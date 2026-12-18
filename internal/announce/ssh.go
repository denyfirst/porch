package announce

import (
	"regexp"
	"strings"
)

// Identification is the Where of an SSH server's identification line.
const Identification = "identification"

// sshServers are the SSH servers an identification line is read for, and the
// names a report gives them. The line's software field is free text, as a
// mail greeting is, so a name is kept only from this list (RFC 4253 §4.2).
var sshServers = []struct {
	pattern, name string
}{
	{`openssh`, "OpenSSH"},
	{`dropbear`, "Dropbear"},
	{`libssh`, "libssh"},
	{`cisco`, "Cisco"},
	{`rosssh`, "MikroTik RouterOS"},
	{`erlang`, "Erlang/OTP"},
	{`go`, "Go"},
	{`paramiko`, "Paramiko"},
	{`asyncssh`, "AsyncSSH"},
	{`twisted`, "Twisted Conch"},
	{`sshd-core`, "Apache MINA SSHD"},
	{`apache-sshd`, "Apache MINA SSHD"},
	{`flowssh`, "Bitvise"},
	{`weonlydo`, "WeOnlyDo"},
	{`huawei`, "Huawei"},
	{`comware`, "H3C Comware"},
	{`sun_ssh`, "Sun SSH"},
	{`mod_sftp`, "ProFTPD mod_sftp"},
	{`serv-u`, "Serv-U"},
}

// sshPatterns are sshServers compiled: the name at the start of the software
// field, and then the field's end or something that is not a letter, so that
// "Go" does not name a server whose software is called "Goanywhere".
var sshPatterns = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(sshServers))
	for i, s := range sshServers {
		out[i] = regexp.MustCompile(`(?i)^` + regexp.QuoteMeta(s.pattern) + `(?:$|[^a-z])`)
	}
	return out
}()

// FromSSHIdentification reads the software and comment fields of an SSH
// identification line: "OpenSSH_9.6p1" and "Ubuntu-3ubuntu13.5" in
// "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5".
//
// A version came with the name where a digit follows it in the software
// field, or the comment carries one: a distribution's package number is the
// operator's patch level as surely as the upstream version is.
func FromSSHIdentification(software, comments string) []Software {
	for i, re := range sshPatterns {
		if !re.MatchString(software) {
			continue
		}
		rest := software[len(sshServers[i].pattern):]
		return []Software{{
			Name:      sshServers[i].name,
			Where:     Identification,
			Versioned: hasDigit(rest) || hasDigit(strings.TrimSpace(comments)),
		}}
	}
	return nil
}
