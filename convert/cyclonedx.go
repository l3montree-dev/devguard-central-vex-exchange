package convert

import (
	"encoding/json"
	"strconv"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

var cycloneDXStatuses = map[cdx.ImpactAnalysisState]schemas.Status{
	cdx.IASNotAffected:          schemas.StatusNotAffected,
	cdx.IASFalsePositive:        schemas.StatusNotAffected,
	cdx.IASExploitable:          schemas.StatusAffected,
	cdx.IASResolved:             schemas.StatusFixed,
	cdx.IASResolvedWithPedigree: schemas.StatusFixed,
	cdx.IASInTriage:             schemas.StatusUnderInvestigation,
}

// CycloneDX justifications that have no VEX counterpart are kept in the impact statement only
var cycloneDXJustifications = map[cdx.ImpactAnalysisJustification]schemas.Justification{
	cdx.IAJCodeNotPresent:               schemas.JustificationVulnerableCodeNotPresent,
	cdx.IAJCodeNotReachable:             schemas.JustificationVulnerableCodeNotInExecutePath,
	cdx.IAJRequiresDependency:           schemas.JustificationComponentNotPresent,
	cdx.IAJProtectedByCompiler:          schemas.JustificationInlineMitigationsAlreadyExist,
	cdx.IAJProtectedAtRuntime:           schemas.JustificationInlineMitigationsAlreadyExist,
	cdx.IAJProtectedAtPerimeter:         schemas.JustificationInlineMitigationsAlreadyExist,
	cdx.IAJProtectedByMitigatingControl: schemas.JustificationInlineMitigationsAlreadyExist,
}

// the metadata component is the product, the affected components the components of it
func CycloneDX(bom *cdx.BOM) []schemas.VEXStatement {
	if bom == nil || bom.Vulnerabilities == nil {
		return nil
	}

	product := ""
	var documentTimestamp *string
	if bom.Metadata != nil {
		if bom.Metadata.Component != nil {
			product = bom.Metadata.Component.PackageURL
		}
		documentTimestamp = &bom.Metadata.Timestamp
	}
	purls := make(map[string]string)
	if bom.Components != nil {
		for _, component := range *bom.Components {
			if component.PackageURL != "" {
				purls[component.BOMRef] = component.PackageURL
			}
		}
	}

	var statements []schemas.VEXStatement
	for _, vulnerability := range *bom.Vulnerabilities {
		name := vulnerabilityName(vulnerability.ID)
		if name == "" && vulnerability.Source != nil {
			name = vulnerabilityName(vulnerability.Source.URL)
		}
		if name == "" || vulnerability.Analysis == nil || vulnerability.Affects == nil {
			continue
		}
		status, ok := cycloneDXStatuses[vulnerability.Analysis.State]
		if !ok {
			continue
		}
		confidence, ok := devGuardConfidence(vulnerability)
		if !ok {
			continue
		}
		var label string
		if justification, ok := cycloneDXJustifications[vulnerability.Analysis.Justification]; ok {
			label = string(justification)
		}
		timestamp := firstTime(parseTime(vulnerability.Analysis.LastUpdated), parseTime(vulnerability.Updated), parseTime(vulnerability.Published))
		if timestamp == nil && documentTimestamp != nil {
			timestamp = parseTime(*documentTimestamp)
		}

		for _, affects := range *vulnerability.Affects {
			// the ref points to a component or is the purl itself
			component := purls[affects.Ref]
			if component == "" {
				component = affects.Ref
			}
			if len(component) < 4 || component[:4] != "pkg:" {
				continue
			}
			patterns := devGuardVulnerabilityPaths(vulnerability, product)
			if len(patterns) == 0 {
				pattern := schemas.PathPattern{pathElement(component)}
				if product != "" && product != component {
					pattern = pathPattern(product, component)
				}
				patterns = []schemas.PathPattern{pattern}
			}

			for _, pattern := range patterns {
				statement := schemas.VEXStatement{
					Vulnerability:   new(name),
					PathPattern:     pattern,
					Status:          status,
					Justification:   justification(status, label),
					ImpactStatement: nonEmpty(vulnerability.Analysis.Detail),
					Timestamp:       timestamp,
					Confidence:      confidence,
				}
				if status == schemas.StatusAffected {
					statement.ImpactStatement = nil
					statement.ActionStatement = nonEmpty(vulnerability.Analysis.Detail)
				}
				statements = append(statements, statement)
			}
		}
	}
	return statements
}

// the metadata component is the product, a product without purl is named, e.g. the artifact of a DevGuard export
func cycloneDXProducts(bom *cdx.BOM) []string {
	if bom.Metadata == nil || bom.Metadata.Component == nil {
		return nil
	}
	product := bom.Metadata.Component
	switch {
	case product.PackageURL != "":
		return []string{string(pathElement(product.PackageURL))}
	case product.Name != "" && product.Version != "":
		return []string{product.Name + "@" + product.Version}
	case product.Name != "":
		return []string{product.Name}
	default:
		return nil
	}
}

// DevGuard states the dependency paths it decided a vulnerability on, a BOM only names the vulnerable component. A path
// starts below the product, which is the artifact, so the product anchors the pattern at the root of the path.
func devGuardVulnerabilityPaths(vulnerability cdx.Vulnerability, product string) []schemas.PathPattern {
	if vulnerability.Properties == nil {
		return nil
	}
	var patterns []schemas.PathPattern
	for _, property := range *vulnerability.Properties {
		if property.Name != "devguard:vulnerabilityPath" {
			continue
		}
		var path []string
		if json.Unmarshal([]byte(property.Value), &path) != nil || len(path) == 0 {
			continue
		}
		var pattern schemas.PathPattern
		if product != "" {
			pattern = append(pattern, pathElement(product))
		}
		for _, element := range path {
			pattern = append(pattern, pathElement(element))
		}
		patterns = append(patterns, pattern)
	}
	return patterns
}

// false for an invalid confidence - dropping it would make the statement authoritative
func devGuardConfidence(vulnerability cdx.Vulnerability) (*float64, bool) {
	if vulnerability.Properties == nil {
		return nil, true
	}
	for _, property := range *vulnerability.Properties {
		if property.Name != "devguard:confidence" {
			continue
		}
		confidence, err := strconv.ParseFloat(property.Value, 64)
		if err != nil || confidence < 0 || confidence > 1 {
			return nil, false
		}
		return &confidence, true
	}
	return nil, true
}
