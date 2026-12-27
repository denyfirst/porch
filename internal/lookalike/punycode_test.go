package lookalike

import "testing"

// The samples of RFC 3492, section 7.1, that are lower case, and three names
// known from use.
func TestALabelIsEncodedAsTheStandardEncodesIt(t *testing.T) {
	for in, want := range map[string]string{
		"ليهمابتكلموشعربي؟":            "egbpdaj6bu4bxfgehfvwxn",
		"他们为什么不说中文":                    "ihqwcrb4cv8a8dqg056pqjye",
		"他們爲什麽不說中文":                    "ihqwctvzc91f659drss3x8bo0yb",
		"למההםפשוטלאמדבריםעברית":       "4dbcagdahymbxekheh6e0a7fei0b",
		"почемужеонинеговорятпорусски": "b1abfaaepdrnnbgefbadotcwatmq2g4l",
		"3年b組金八先生":                     "3b-ww4c5e180e575a65lsy2b",
		"bücher":                       "bcher-kva",
		"münchen":                      "mnchen-3ya",
		"аррӏе":                        "80ak6aa92e",
	} {
		if got := punycode(in); got != want {
			t.Errorf("%s is encoded %s, want %s", in, got, want)
		}
	}
}
