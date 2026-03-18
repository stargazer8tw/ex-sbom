// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package topology

import (
	ssbom "ex-sbom/internal/service/sbom"
	"ex-sbom/util/license"
	"ex-sbom/util/msg"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

type (
	levelInfo struct {
		Level                 int                    `json:"level"`
		Components            []string               `json:"components"`
		ComponentsWithVuln    []string               `json:"components_with_vuln"`
		ComponentsWithVulnDep []string               `json:"components_with_vuln_dep"`
		TotalComponents       int                    `json:"total_components"`
		TotalVulns            int                    `json:"total_vulns"`
		Licenses              map[string][]string    `json:"licenses"`
	}
)

func toLevelListResp(bom ssbom.FormattedSBOM) []levelInfo {
	var levels []levelInfo
	for level, components := range bom.DependencyLevel {
		var totalVulns int
		var componentsWithVuln []string
		var componentsWithVulnDep []string
		licenseMap := make(map[string][]string)

		for _, component := range components {
			info, ok := bom.ComponentInfo[component]
			if ok {
				totalVulns += info.VulnNumber

				if info.VulnNumber > 0 {
					componentsWithVuln = append(componentsWithVuln, component)
				}

				if info.ContainsVulnDep {
					componentsWithVulnDep = append(componentsWithVulnDep, component)
				}

				if info.Licences != "" {
					// Unescape HTML entities and split by comma
					unescaped := html.UnescapeString(info.Licences)
					for l := range strings.SplitSeq(unescaped, ",") {
						normalized := license.Normalize(l)
						if normalized != "" {
							licenseMap[normalized] = append(licenseMap[normalized], component)
						}
					}
				}
			}
		}

		levels = append(levels, levelInfo{
			Level:                 level,
			Components:            components,
			ComponentsWithVuln:    componentsWithVuln,
			ComponentsWithVulnDep: componentsWithVulnDep,
			TotalComponents:       len(components),
			TotalVulns:            totalVulns,
			Licenses:              licenseMap,
		})
	}

	return levels
}

func GetComponentListByLevel(c *gin.Context) {
	name := c.Query("name")
	if len(name) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: fmt.Sprintf(msg.ErrMissingParam, "name")})
		return
	}

	bom, err := ssbom.GetSBOM(name)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrSBOMNotFound})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		msg.RespMsg:  "ok",
		msg.RespData: toLevelListResp(bom),
	})
}
