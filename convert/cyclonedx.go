package convert

import (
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
func CycloneDX(bom *cdx.BOM) []schemas.PathPatternVEXStatement {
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

	var statements []schemas.PathPatternVEXStatement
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
			pattern := schemas.PathPattern{pathElement(component)}
			if product != "" && product != component {
				pattern = pathPattern(product, component)
			}

			statement := schemas.PathPatternVEXStatement{
				Vulnerability:   name,
				PathPattern:     pattern,
				Status:          status,
				Justification:   justification(status, label),
				ImpactStatement: nonEmpty(vulnerability.Analysis.Detail),
				Timestamp:       timestamp,
			}
			if status == schemas.StatusAffected {
				statement.ImpactStatement = nil
				statement.ActionStatement = nonEmpty(vulnerability.Analysis.Detail)
			}
			statements = append(statements, statement)
		}
	}
	return statements
}
