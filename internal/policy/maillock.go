package policy

// The lock for a domain that sends no mail.
//
// A name nobody sends mail from is as good for phishing as one that is used
// every day, and better in one way: nobody is reading its mail to notice. It
// is closed by three records, each a sentence of its own: it takes no mail
// (RFC 7505), no server sends for it (RFC 7208), and mail that says otherwise
// is to be refused (RFC 9989).
//
// Whether a domain sends mail is not something DNS says, so the report does
// not say it either. It says what is published points neither way, and that
// these are the records if that is right. Nothing is offered where a record
// names a server that takes or sends mail, where a signing key was found, or
// where any of the three questions was not answered: records that refuse all
// mail, published on a domain that sends some, lose it (R4).

// MailLockLabel is the title both faces draw it under.
const MailLockLabel = "If this domain sends no mail"

// MailLock is the three records, and which are there already.
type MailLock struct {
	// Locked is all three being there.
	Locked bool `json:"locked"`

	// Line says where the domain stands, in the words both faces print.
	Line string `json:"line"`

	Records []LockRecord `json:"records"`
}

// LockRecord is one of the three.
type LockRecord struct {
	// Published is the domain saying this already, Kind the kind of record
	// that says it, and Says what it says or would.
	Published bool   `json:"published"`
	Kind      string `json:"kind"`
	Says      string `json:"says"`

	// Example is the record to publish, with {domain} for the domain, as a
	// finding's fix has it.
	Example Example `json:"example"`
}

// LockForNoMail is the lock, or nil where what is published says the domain
// uses mail, or where that was not established.
func LockForNoMail(f MailFacts) *MailLock {
	switch {
	case !f.MXRead, f.MXReason != "", f.SPFReason != "", f.DMARCReason != "":
		return nil
	case !f.NullMX && len(f.MXHosts) > 0:
		return nil
	case f.SPFRecords > 0 && !f.SPFNobody:
		return nil
	}
	for _, k := range f.DKIMKeys {
		if k.Found && !k.Revoked {
			return nil
		}
	}

	refused := f.DMARCRecords == 1 && f.AppliedDMARCPolicy() == "reject"
	dmarc := "Mail that says it is from here is to be refused."
	if refused && f.DMARCFrom != "" {
		dmarc += " The record at " + f.DMARCFrom + " says so for this name."
	}
	out := &MailLock{Records: []LockRecord{
		{f.NullMX, "Null MX", "No server takes mail for it.",
			Example{"DNS record", "{domain}.  3600  IN  MX  0 ."}},
		{f.SPFNobody, "SPF", "No server sends mail for it.",
			Example{"DNS record", "{domain}.  3600  IN  TXT  \"v=spf1 -all\""}},
		{refused, "DMARC", dmarc,
			Example{"DNS record", "_dmarc.{domain}.  3600  IN  TXT  \"v=DMARC1; p=reject\""}},
	}}
	missing := 0
	for _, r := range out.Records {
		if !r.Published {
			missing++
		}
	}
	switch missing {
	case 0:
		out.Locked = true
		out.Line = "Locked: this domain says it takes no mail and sends none, and asks for the rest to be refused."
	case 3:
		out.Line = "Nothing published names a server that takes mail for this domain or sends it. If it uses none, " +
			"publish these three records, and a receiver that follows them takes no mail in its name. " +
			"If it does send mail, do not: they refuse all of it."
	default:
		out.Line = "Nothing published names a server that takes mail for this domain or sends it. If it uses none, " +
			"publish what is missing here. If it does send mail, do not: these records refuse all of it."
	}
	return out
}
