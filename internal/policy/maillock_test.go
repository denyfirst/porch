package policy

import (
	"strings"
	"testing"
)

// unused is a domain that publishes nothing about mail, every question
// answered.
func unused() MailFacts { return MailFacts{MXRead: true} }

// The three records are offered only where nothing published says the domain
// uses mail and every question that could say so was answered. Published on a
// domain that sends mail they refuse all of it, so a doubt offers nothing.
func TestTheLockIsOfferedOnlyWhereNothingSaysTheDomainUsesMail(t *testing.T) {
	with := func(change func(*MailFacts)) MailFacts {
		f := unused()
		change(&f)
		return f
	}
	for _, c := range []struct {
		name  string
		facts MailFacts
		want  bool
	}{
		{"nothing published", unused(), true},
		{"a null MX", with(func(f *MailFacts) { f.NullMX = true }), true},
		{"an SPF record that lets nobody send", with(func(f *MailFacts) { f.SPFRecords, f.SPFNobody, f.SPFAll = 1, true, "-" }), true},
		{"a signing key that was revoked", with(func(f *MailFacts) { f.DKIMKeys = []DKIMKey{{Selector: "s", Found: true, Revoked: true}} }), true},
		{"a selector with no key", with(func(f *MailFacts) { f.DKIMKeys = []DKIMKey{{Selector: "s"}} }), true},

		{"a server that takes its mail", with(func(f *MailFacts) { f.MXHosts = []string{"mx.example.net"} }), false},
		{"an SPF record that lets a server send", with(func(f *MailFacts) { f.SPFRecords, f.SPFAll = 1, "-" }), false},
		{"two SPF records", with(func(f *MailFacts) { f.SPFRecords = 2 }), false},
		{"a signing key", with(func(f *MailFacts) { f.DKIMKeys = []DKIMKey{{Selector: "s", Found: true}} }), false},
		{"the MX not asked", MailFacts{}, false},
		{"the MX not answered", with(func(f *MailFacts) { f.MXReason = "timeout" }), false},
		{"SPF not answered", with(func(f *MailFacts) { f.SPFReason = "timeout" }), false},
		{"DMARC not answered", with(func(f *MailFacts) { f.DMARCReason = "timeout" }), false},
	} {
		if got := LockForNoMail(c.facts); (got != nil) != c.want {
			t.Errorf("%s: offered %t, want %t", c.name, got != nil, c.want)
		}
	}
}

// Each record says whether it is there, and the lock is closed only when all
// three are. DMARC counts where the policy a receiver applies is reject, from
// the name itself or from above it, and not at quarantine or none.
func TestTheLockSaysWhichRecordsAreThere(t *testing.T) {
	full := MailFacts{MXRead: true, NullMX: true, SPFRecords: 1, SPFNobody: true, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject", DMARCPercent: 100}
	state := func(f MailFacts) string {
		lock := LockForNoMail(f)
		if lock == nil || len(lock.Records) != 3 {
			t.Fatalf("no lock of three records for %+v", f)
		}
		var out []string
		for _, r := range lock.Records {
			if r.Says == "" || !strings.Contains(r.Example.Text, "{domain}") {
				t.Errorf("%s says %q and shows %q", r.Kind, r.Says, r.Example.Text)
			}
			if r.Published {
				out = append(out, r.Kind)
			}
		}
		if lock.Locked != (len(out) == 3) || strings.HasPrefix(lock.Line, "Locked:") != lock.Locked {
			t.Errorf("with %v there it reads %t: %s", out, lock.Locked, lock.Line)
		}
		if !lock.Locked && !strings.Contains(lock.Line, "If it does send mail, do not") {
			t.Errorf("the line does not warn a domain that sends mail: %s", lock.Line)
		}
		return strings.Join(out, ",")
	}
	quarantine, none, above := full, full, full
	quarantine.DMARCPolicy = "quarantine"
	none.DMARCPolicy = "none"
	above.DMARCFrom = "example.org"
	for _, c := range []struct {
		facts MailFacts
		want  string
	}{
		{unused(), ""}, {full, "Null MX,SPF,DMARC"}, {quarantine, "Null MX,SPF"}, {none, "Null MX,SPF"}, {above, "Null MX,SPF,DMARC"},
	} {
		if got := state(c.facts); got != c.want {
			t.Errorf("%q there, want %q", got, c.want)
		}
	}
	if got := LockForNoMail(full).Records[2].Says; strings.Contains(got, "The record at") {
		t.Errorf("the name's own record is said to be somebody else's: %q", got)
	}
	unset := unused()
	unset.DMARCFrom = "example.org"
	if got := LockForNoMail(unset).Records[2].Says; strings.Contains(got, "example.org") {
		t.Errorf("a record that does not say so is said to: %q", got)
	}
	if got := LockForNoMail(above).Records[2].Says; !strings.Contains(got, "The record at example.org says so for this name.") {
		t.Errorf("a record above the name is not named: %q", got)
	}
}

// The records are the ones the documents name, whole: a null MX is preference
// 0 and a single dot (RFC 7505, 3), and the lines are the zone's own form.
func TestTheLocksRecordsAreTheDocumentsOwn(t *testing.T) {
	want := []string{
		"{domain}.  3600  IN  MX  0 .",
		`{domain}.  3600  IN  TXT  "v=spf1 -all"`,
		`_dmarc.{domain}.  3600  IN  TXT  "v=DMARC1; p=reject"`,
	}
	for i, r := range LockForNoMail(unused()).Records {
		if r.Example.Text != want[i] {
			t.Errorf("record %d is %q, want %q", i, r.Example.Text, want[i])
		}
	}
}
