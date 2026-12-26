package serviceaddr

import "strings"

// Preserve routed bytes exactly. Percent escapes represent individual
// bytes. Do not decode the path into text or clean repeated slashes.
func validPath(path string) bool {
	if path == "" || path[0] != '/' || path == "/" || path == "/ws" {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
		for i := 0; i < len(segment); i++ {
			if unreserved(segment[i]) {
				continue
			}
			if segment[i] != '%' || i+2 >= len(segment) {
				return false
			}
			high, low := hexDigit(segment[i+1]), hexDigit(segment[i+2])
			if high > 15 || low > 15 {
				return false
			}
			c := high<<4 | low
			if unreserved(c) || c == '/' || c == '\\' {
				return false
			}
			i += 2
		}
	}
	return true
}

func hexDigit(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0xff
	}
}

func unreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '.' ||
		c == '_' || c == '~'
}
