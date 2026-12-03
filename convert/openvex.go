package convert

import (
	"slices"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/openvex/go-vex/pkg/vex"
)

var statuses = []schemas.Status{schemas.StatusNotAffected, schemas.StatusAffected, schemas.StatusFixed, schemas.StatusUnderInvestigation}

func OpenVEX(doc *vex.VEX) []schemas.PathPatternVEXStatement {
	var statements []schemas.PathPatternVEXStatement
	for _, statement := range doc.Statements {
		vulnerability := vulnerabilityName(string(statement.Vulnerability.Name))
		if vulnerability == "" {
			vulnerability = vulnerabilityName(statement.Vulnerability.ID)
		}
		status := schemas.Status(statement.Status)
		if vulnerability == "" || !slices.Contains(statuses, status) {
			continue
		}
		timestamp := firstTime(statement.LastUpdated, statement.Timestamp, doc.LastUpdated, doc.Timestamp)

		for _, product := range statement.Products {
			productPurl := componentPurl(product.Component)
			if productPurl == "" {
				continue
			}
			patterns := []schemas.PathPattern{pathPattern(productPurl, "")}
			if len(product.Subcomponents) > 0 {
				patterns = patterns[:0]
				for _, subcomponent := range product.Subcomponents {
					if purl := componentPurl(subcomponent.Component); purl != "" {
						patterns = append(patterns, pathPattern(productPurl, purl))
					}
				}
			}
			for _, pattern := range patterns {
				statements = append(statements, schemas.PathPatternVEXStatement{
					Vulnerability:   vulnerability,
					PathPattern:     pattern,
					Status:          status,
					Justification:   justification(status, string(statement.Justification)),
					ImpactStatement: nonEmpty(statement.ImpactStatement),
					ActionStatement: nonEmpty(statement.ActionStatement),
					Timestamp:       timestamp,
				})
			}
		}
	}
	return statements
}

func componentPurl(component vex.Component) string {
	if purl := component.Identifiers[vex.PURL]; purl != "" {
		return purl
	}
	if len(component.ID) > 4 && component.ID[:4] == "pkg:" {
		return component.ID
	}
	return ""
}
