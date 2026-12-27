package lookalike

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// punycode writes a label with letters outside ASCII in ASCII alone (RFC 3492,
// section 6.3). Written out here because the standard library keeps its own
// to itself, and only the encoding is needed. The labels are at most a few
// dozen letters, so none of the numbers can overflow.
func punycode(label string) string {
	const base, tmin, tmax, skew, damp, bias0, n0 = 36, 1, 26, 38, 700, 72, 128
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d) // #nosec G115 -- below 36
		}
		return byte('0' + d - 26) // #nosec G115 -- below 36
	}
	adapt := func(delta, points int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / points
		k := 0
		for ; delta > (base-tmin)*tmax/2; k += base {
			delta /= base - tmin
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}

	runes := []rune(label)
	var out strings.Builder
	for _, r := range runes {
		if r < utf8.RuneSelf {
			out.WriteRune(r)
		}
	}
	basic := out.Len()
	if basic > 0 {
		out.WriteByte('-')
	}

	n, delta, bias, handled := rune(n0), 0, bias0, basic
	for handled < len(runes) {
		next := slices.MinFunc(runes, func(a, b rune) int {
			// The smallest that is still to be written.
			switch {
			case a < n && b < n:
				return 0
			case a < n:
				return 1
			case b < n:
				return -1
			}
			return int(a - b)
		})
		delta += int(next-n) * (handled + 1)
		n = next
		for _, r := range runes {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out.WriteByte(digit(t + (q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out.WriteByte(digit(q))
			bias = adapt(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return out.String()
}
