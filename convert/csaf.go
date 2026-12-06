package convert

import (
	"slices"
	"strings"

	gocsaf "github.com/gocsaf/csaf/v3/csaf"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

const devGuardCSAFGenerator = "DevGuard CSAF Generator"

// a product that is a component of another product, declared by a chain of relationships, becomes
// [root product, *, component]
func CSAF(advisory *gocsaf.Advisory) []schemas.VEXStatement {
	if advisory == nil || advisory.ProductTree == nil {
		return nil
	}

	purls := make(map[string]string)
	addProduct := func(product *gocsaf.FullProductName) {
		if product == nil || product.ProductID == nil {
			return
		}
		id := string(*product.ProductID)
		if product.ProductIdentificationHelper != nil && product.ProductIdentificationHelper.PURL != nil {
			purls[id] = string(*product.ProductIdentificationHelper.PURL)
		} else if strings.HasPrefix(id, "pkg:") {
			// base products may use their purl as their product id
			purls[id] = id
		}
	}
	if advisory.ProductTree.FullProductNames != nil {
		for _, product := range *advisory.ProductTree.FullProductNames {
			addProduct(product)
		}
	}
	var walk func(branches gocsaf.Branches)
	walk = func(branches gocsaf.Branches) {
		for _, branch := range branches {
			if branch != nil {
				addProduct(branch.Product)
				walk(branch.Branches)
			}
		}
	}
	walk(advisory.ProductTree.Branches)

	// combined product id -> component and the product it is a component of
	parents := make(map[string][2]string)
	if advisory.ProductTree.RelationShips != nil {
		for _, relationship := range *advisory.ProductTree.RelationShips {
			if relationship == nil || relationship.FullProductName == nil || relationship.FullProductName.ProductID == nil || relationship.ProductReference == nil || relationship.RelatesToProductReference == nil {
				continue
			}
			parents[string(*relationship.FullProductName.ProductID)] = [2]string{string(*relationship.ProductReference), string(*relationship.RelatesToProductReference)}
			addProduct(relationship.FullProductName)
		}
	}
	// the components from the root product to the product, the depth limit stops cyclic relationships
	chain := func(productID string) []string {
		relationship, ok := parents[productID]
		if !ok {
			return []string{purls[productID]}
		}
		components := []string{purls[relationship[0]]}
		root := relationship[1]
		for range 32 {
			next, ok := parents[root]
			if !ok {
				break
			}
			components = append(components, purls[next[0]])
			root = next[1]
		}
		components = append(components, purls[root])
		slices.Reverse(components)
		return components
	}
	// DevGuard exports the dependency path of a vuln as chain of relationships, so it is matched exactly. Other sources
	// declare a component of a product, which applies on every path from the product to the component.
	exactPaths := advisory.Document != nil && advisory.Document.Tracking != nil && advisory.Document.Tracking.Generator != nil &&
		advisory.Document.Tracking.Generator.Engine != nil && advisory.Document.Tracking.Generator.Engine.Name != nil &&
		*advisory.Document.Tracking.Generator.Engine.Name == devGuardCSAFGenerator
	patternOf := func(productID string) schemas.PathPattern {
		components := chain(productID)
		root, component := components[0], components[len(components)-1]
		switch {
		case root == "":
			return nil
		case len(components) == 1:
			return pathPattern(root, "")
		case !exactPaths:
			return pathPattern(root, component)
		case slices.Contains(components, ""):
			return nil
		}
		pattern := make(schemas.PathPattern, len(components))
		for i, component := range components {
			pattern[i] = pathElement(component)
		}
		return pattern
	}

	var timestamp *string
	if advisory.Document != nil && advisory.Document.Tracking != nil {
		timestamp = advisory.Document.Tracking.CurrentReleaseDate
	}

	var statements []schemas.VEXStatement
	for _, vulnerability := range advisory.Vulnerabilities {
		if vulnerability == nil || vulnerability.ProductStatus == nil {
			continue
		}
		name := ""
		if vulnerability.CVE != nil {
			name = vulnerabilityName(string(*vulnerability.CVE))
		}
		for _, id := range vulnerability.IDs {
			if name == "" && id != nil && id.Text != nil {
				name = vulnerabilityName(*id.Text)
			}
		}
		if name == "" {
			continue
		}

		flags := make(map[string]string)
		for _, flag := range vulnerability.Flags {
			if flag != nil && flag.Label != nil {
				forProducts(flag.ProductIds, func(id string) { flags[id] = string(*flag.Label) })
			}
		}
		impacts := make(map[string]string)
		for _, threat := range vulnerability.Threats {
			if threat != nil && threat.Category != nil && *threat.Category == gocsaf.CSAFThreatCategoryImpact && threat.Details != nil {
				forProducts(threat.ProductIds, func(id string) { impacts[id] = *threat.Details })
			}
		}
		actions := make(map[string]string)
		for _, remediation := range vulnerability.Remediations {
			if remediation != nil && remediation.Details != nil {
				forProducts(remediation.ProductIds, func(id string) { actions[id] = *remediation.Details })
			}
		}
		description := ""
		for _, note := range vulnerability.Notes {
			if description == "" && note != nil && note.NoteCategory != nil && *note.NoteCategory == gocsaf.CSAFNoteCategoryDescription && note.Text != nil {
				description = *note.Text
			}
		}

		for status, products := range map[schemas.Status]*gocsaf.Products{
			schemas.StatusNotAffected:        vulnerability.ProductStatus.KnownNotAffected,
			schemas.StatusAffected:           vulnerability.ProductStatus.KnownAffected,
			schemas.StatusFixed:              vulnerability.ProductStatus.Fixed,
			schemas.StatusUnderInvestigation: vulnerability.ProductStatus.UnderInvestigation,
		} {
			forProducts(products, func(productID string) {
				pattern := patternOf(productID)
				if pattern == nil {
					return
				}
				impact, label := impacts[productID], flags[productID]
				// some sources, like rancher, repeat the justification label as impact
				if slices.Contains(justifications, schemas.Justification(impact)) {
					if label == "" {
						label = impact
					}
					impact = ""
				}
				if impact == "" && status == schemas.StatusNotAffected && label == "" {
					impact = description
				}
				statement := schemas.VEXStatement{
					Vulnerability:   new(name),
					PathPattern:     pattern,
					Status:          status,
					Justification:   justification(status, label),
					ImpactStatement: nonEmpty(impact),
					ActionStatement: nonEmpty(actions[productID]),
				}
				if timestamp != nil {
					statement.Timestamp = parseTime(*timestamp)
				}
				statements = append(statements, statement)
			})
		}
	}
	return statements
}

func forProducts(products *gocsaf.Products, do func(id string)) {
	if products == nil {
		return
	}
	for _, id := range *products {
		if id != nil {
			do(string(*id))
		}
	}
}
