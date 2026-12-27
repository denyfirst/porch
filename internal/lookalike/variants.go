package lookalike

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// variant is one name worth asking about, and how it is made from the domain.
type variant struct {
	// name is what DNS is asked, and shown what a reader sees where the two
	// differ: an internationalised name is asked for as xn--…
	name, shown string

	// how is what was done to the domain, in words both faces print.
	how string
}

// maxVariants bounds what one domain costs a resolver. The longest label
// makes more; those past it are counted and said (R4).
const maxVariants = 600

// secondLevels are the labels under which a two-letter registry registers
// names, so that example.co.uk is read as example under co.uk and not as co
// under uk. A short list and not the public suffix list, which is a
// dependency: a domain read wrongly here is looked for under the wrong
// ending, and the report names the domain it looked for.
var secondLevels = []string{
	"ac", "biz", "co", "com", "edu", "gen", "go", "gob", "gouv", "gov", "govt", "info", "ltd",
	"mil", "ne", "net", "nom", "or", "org", "plc", "pol", "sch", "web",
}

// registered is the domain a name is under, as its label and its ending.
func registered(name string) (label, ending string, ok bool) {
	labels := strings.Split(name, ".")
	n := len(labels)
	if n < 2 {
		return "", "", false
	}
	from := n - 2
	if n > 2 && len(labels[n-1]) == 2 && slices.Contains(secondLevels, labels[n-2]) {
		from = n - 3
	}
	return labels[from], strings.Join(labels[from+1:], "."), true
}

// endings are the ones a name is looked for under beside its own: the largest
// general ones, and those that lists of phishing name most.
var endings = []string{
	"com", "net", "org", "info", "biz", "io", "co", "app", "dev", "ai", "me", "cc", "tv", "eu", "us",
	"xyz", "top", "shop", "store", "online", "site", "website", "live", "vip", "pro", "club", "icu",
	"cfd", "sbs", "click", "link", "support", "help",
}

// words are what is put beside a name to make it read as a part of it.
var words = []string{
	"login", "signin", "secure", "account", "support", "help", "pay", "payment", "mail", "verify",
	"online", "portal", "official", "app",
}

// alike are the letters and digits that pass for each other in most typefaces.
var alike = []struct{ from, to string }{
	{"o", "0"}, {"0", "o"}, {"l", "1"}, {"1", "l"}, {"l", "i"}, {"i", "l"}, {"i", "1"}, {"1", "i"},
	{"m", "rn"}, {"rn", "m"}, {"m", "nn"}, {"nn", "m"}, {"w", "vv"}, {"vv", "w"}, {"d", "cl"}, {"cl", "d"},
	{"g", "q"}, {"q", "g"}, {"g", "9"}, {"9", "g"}, {"e", "3"}, {"3", "e"}, {"a", "4"}, {"4", "a"},
	{"s", "5"}, {"5", "s"}, {"b", "8"}, {"8", "b"}, {"z", "2"}, {"2", "z"}, {"u", "v"}, {"v", "u"},
	{"t", "7"}, {"7", "t"}, {"n", "r"}, {"h", "b"}, {"i", "j"}, {"j", "i"},
}

// marked are Latin letters with a mark small enough to miss.
var marked = map[rune]string{
	'a': "ạàáä", 'b': "ḅ", 'c': "çćċ", 'd': "ḍđ", 'e': "ẹèéė", 'g': "ġğ", 'h': "ḥ", 'i': "ıịìí",
	'k': "ḳķ", 'l': "ḷł", 'm': "ṃ", 'n': "ṇńņ", 'o': "ọòóö", 'r': "ṛ", 's': "ṣşś", 't': "ṭţ",
	'u': "ụùúü", 'w': "ẉ", 'y': "ỵý", 'z': "ẓż",
}

// cyrillic are the Cyrillic letters drawn as Latin ones are. A name is made of
// them only whole: registries refuse a name that mixes two alphabets.
var cyrillic = map[rune]rune{
	'a': 'а', 'c': 'с', 'd': 'ԁ', 'e': 'е', 'h': 'һ', 'i': 'і', 'j': 'ј', 'l': 'ӏ', 'o': 'о', 'p': 'р',
	'q': 'ԛ', 's': 'ѕ', 'w': 'ԝ', 'x': 'х', 'y': 'у',
}

// beside are the keys next to each letter and digit on a QWERTY keyboard.
var beside = map[byte]string{
	'q': "wa", 'w': "qes", 'e': "wrd", 'r': "etf", 't': "ryg", 'y': "tuh", 'u': "yij", 'i': "uok",
	'o': "ipl", 'p': "ol", 'a': "qsz", 's': "adwx", 'd': "sfec", 'f': "dgrv", 'g': "fhtb", 'h': "gjyn",
	'j': "hkum", 'k': "jli", 'l': "kop", 'z': "ax", 'x': "zcs", 'c': "xvd", 'v': "cbf", 'b': "vng",
	'n': "bmh", 'm': "nj", '1': "2", '2': "13", '3': "24", '4': "35", '5': "46", '6': "57", '7': "68",
	'8': "79", '9': "80", '0': "9",
}

// variants are the names worth asking about for one domain, in a fixed order,
// each once, and how many more there would have been.
func variants(label, ending string) (out []variant, more int) {
	seen := map[string]bool{label + "." + ending: true}
	add := func(one, ending, how string) {
		ascii, ok := toASCII(one)
		if !ok {
			return
		}
		name := ascii + "." + ending
		if seen[name] || len(name) > 253 {
			return
		}
		seen[name] = true
		if len(out) >= maxVariants {
			more++
			return
		}
		out = append(out, variant{name: name, shown: one + "." + ending, how: how})
	}

	// An internationalised domain is written here as xn--…, and the rules
	// below are about the letters a reader sees. Its other endings are asked
	// about and nothing else, and the report says so.
	if !strings.HasPrefix(label, "xn--") {
		for _, a := range alike {
			for i := 0; i+len(a.from) <= len(label); i++ {
				if label[i:i+len(a.from)] == a.from {
					add(label[:i]+a.to+label[i+len(a.from):], ending, a.to+" for "+a.from)
				}
			}
		}
		if whole, ok := inCyrillic(label); ok {
			add(whole, ending, "every letter from another alphabet")
		}
		for i, r := range label {
			for _, m := range marked[r] {
				add(label[:i]+string(m)+label[i+1:], ending, string(m)+" for "+string(r))
			}
		}
		for i := range label {
			add(label[:i]+label[i+1:], ending, "one letter left out")
		}
		for i := 0; i+1 < len(label); i++ {
			add(label[:i]+label[i+1:i+2]+label[i:i+1]+label[i+2:], ending, "two letters changed places")
		}
		for i := range label {
			add(label[:i+1]+label[i:], ending, "one letter twice")
		}
		for i := range label {
			for _, k := range []byte(beside[label[i]]) {
				add(label[:i]+string(k)+label[i+1:], ending, string(k)+" typed for "+label[i:i+1])
			}
		}
		for i := 1; i < len(label); i++ {
			add(label[:i]+"-"+label[i:], ending, "a hyphen put in")
		}
		if strings.Contains(label, "-") {
			add(strings.ReplaceAll(label, "-", ""), ending, "the hyphen left out")
		}
		add("www"+label, ending, "the dot after www left out")
		add("www-"+label, ending, "a hyphen for the dot after www")
		for _, w := range words {
			add(label+"-"+w, ending, "with "+w)
			add(label+w, ending, "with "+w)
			add(w+"-"+label, ending, "with "+w)
		}
	}
	for _, e := range others(ending) {
		add(label, e, "another ending")
	}
	return out, more
}

// others are the endings to look under beside the domain's own: the list, and
// for a country's, the same country's other one.
func others(ending string) []string {
	out := slices.Clone(endings)
	if second, country, ok := strings.Cut(ending, "."); ok {
		out = append(out, country)
		if second != "com" {
			out = append(out, "com."+country)
		}
	} else if len(ending) == 2 {
		out = append(out, "com."+ending, "co."+ending)
	}
	return out
}

// inCyrillic is the label with every letter in Cyrillic, where each has one
// that is drawn alike.
func inCyrillic(label string) (string, bool) {
	var out strings.Builder
	letters := false
	for _, r := range label {
		switch c, ok := cyrillic[r]; {
		case ok:
			out.WriteRune(c)
			letters = true
		case r >= '0' && r <= '9' || r == '-':
			out.WriteRune(r)
		default:
			return "", false
		}
	}
	return out.String(), letters
}

// toASCII is a label as DNS carries it, and whether it can be one: letters,
// digits and inner hyphens, or the same with other letters in it, encoded
// (RFC 5891, RFC 3492).
func toASCII(label string) (string, bool) {
	if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		return "", false
	}
	plain := true
	for _, r := range label {
		if r >= utf8.RuneSelf {
			plain = false
		}
	}
	// Two hyphens in the third and fourth place are kept for encodings, and a
	// registry refuses a name that has them for anything else.
	if len(label) >= 4 && label[2:4] == "--" && !strings.HasPrefix(label, "xn--") {
		return "", false
	}
	if !plain {
		label = "xn--" + punycode(label)
	}
	return label, len(label) <= 63
}
