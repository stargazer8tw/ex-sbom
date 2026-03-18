// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package license

import (
	"strings"
	"sync"

	"buf.build/go/spdx"
)

var (
	once        sync.Once
	idLookup    map[string]string // lowercase ID -> canonical ID
	nameLookup  map[string]string // lowercase Name -> canonical ID
	prefixNames []prefixEntry     // for prefix match
)

type prefixEntry struct {
	lowerName string
	id        string
}

// extraLicenses covers licenses not yet in the bundled SPDX list (v3.23).
var extraLicenses = map[string]string{
	"unrar":               "UnRAR",
	"unrar restriction":   "UnRAR",
	"Unicode/ICU License": "ICU",
}

func init() {
	once.Do(buildLookups)
}

func buildLookups() {
	licenses := spdx.AllLicenses()
	idLookup = make(map[string]string, len(licenses))
	nameLookup = make(map[string]string, len(licenses))

	for _, l := range licenses {
		idLookup[strings.ToLower(l.ID)] = l.ID
		nameLookup[strings.ToLower(l.Name)] = l.ID

		if !l.Deprecated {
			prefixNames = append(prefixNames, prefixEntry{
				lowerName: strings.ToLower(l.Name),
				id:        l.ID,
			})
		}
	}
}

// Normalize returns the SPDX short ID for a license string.
// It matches against SPDX IDs, full license names, and partial name prefixes (case-insensitive).
// If no match is found, the original string is returned unchanged.
func Normalize(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return trimmed
	}

	lower := strings.ToLower(trimmed)

	if id, ok := idLookup[lower]; ok {
		return id
	}

	if id, ok := nameLookup[lower]; ok {
		return id
	}

	if id, ok := extraLicenses[lower]; ok {
		return id
	}

	// Prefix match: find active licenses whose full name starts with the input
	// e.g. "GNU Lesser General Public License" matches "GNU Lesser General Public License v3.0 only"
	var bestID string
	bestLen := int(^uint(0) >> 1) // max int

	for _, entry := range prefixNames {
		if strings.HasPrefix(entry.lowerName, lower) && len(entry.lowerName) < bestLen {
			bestID = entry.id
			bestLen = len(entry.lowerName)
		}
	}

	if bestID != "" {
		return bestID
	}

	return trimmed
}
