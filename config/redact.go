package config

import "strings"

// RedactMySQLDSN parses a MySQL DSN in pure Go and masks the password and secret parameters.
// It splits on the last '@' before the network address (@tcp(...), @unix(...), @/) so
// passwords containing '@' are handled uniformly.
func RedactMySQLDSN(rawDSN string) (string, bool) {
	if rawDSN == "" {
		return "", false
	}

	idx := findMySQLNetworkAddressPrefix(rawDSN)
	if idx == -1 {
		return rawDSN, false
	}

	userinfo := rawDSN[:idx]
	rest := redactDSNQueryParams(rawDSN[idx:])
	if colonIdx := strings.Index(userinfo, ":"); colonIdx != -1 {
		return userinfo[:colonIdx] + ":REDACTED" + rest, true
	}
	if userinfo == "" {
		return rawDSN, false
	}
	return userinfo + rest, true
}

func redactDSNQueryParams(rest string) string {
	qIdx := strings.Index(rest, "?")
	if qIdx == -1 {
		return dsnSecretRegex.ReplaceAllString(rest, "${1}${2}REDACTED")
	}

	base := rest[:qIdx+1]
	rawQuery := rest[qIdx+1:]

	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		subparts := strings.Split(part, ";")
		for j, sub := range subparts {
			if k, _, ok := strings.Cut(sub, "="); ok {
				if isSecretParam(k) {
					subparts[j] = k + "=REDACTED"
				}
			}
		}
		parts[i] = strings.Join(subparts, ";")
	}

	return base + strings.Join(parts, "&")
}

func findMySQLNetworkAddressPrefix(s string) int {
	searchStr := s
	if qIdx := strings.LastIndex(s, "?"); qIdx != -1 {
		if slashIdx := strings.LastIndex(s[:qIdx], "/"); slashIdx != -1 {
			searchStr = s[:qIdx]
		}
	}
	candidates := []string{"@tcp(", "@unix(", "@/"}
	maxIdx := -1
	for _, prefix := range candidates {
		if idx := strings.LastIndex(searchStr, prefix); idx > maxIdx {
			maxIdx = idx
		}
	}
	return maxIdx
}
