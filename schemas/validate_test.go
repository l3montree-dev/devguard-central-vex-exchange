package schemas

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestValidateVEXStatement_EitherPathPatternOrCEL(t *testing.T) {
	statement := func(modify func(*VEXStatement)) VEXStatement {
		statement := VEXStatement{Status: StatusAffected, ActionStatement: new("upgrade"), ImportTime: time.Now()}
		modify(&statement)
		return statement
	}
	pathPattern := func(statement *VEXStatement) {
		statement.Vulnerability = new("CVE-2026-1001")
		statement.PathPattern = PathPattern{"pkg:npm/lib@1.0.0"}
	}
	cel := func(statement *VEXStatement) {
		statement.CELExpression = new(`vuln.depth > 1`)
	}

	assert.NoError(t, ValidateVEXStatement(statement(pathPattern)))
	assert.NoError(t, ValidateVEXStatement(statement(cel)))
	assert.Error(t, ValidateVEXStatement(statement(func(*VEXStatement) {})), "neither")
	assert.Error(t, ValidateVEXStatement(statement(func(s *VEXStatement) { pathPattern(s); cel(s) })), "both")
	assert.Error(t, ValidateVEXStatement(statement(func(s *VEXStatement) { cel(s); s.Vulnerability = new("CVE-2026-1001") })), "the vulnerability belongs to a path pattern")
	assert.Error(t, ValidateVEXStatement(statement(func(s *VEXStatement) { s.PathPattern = PathPattern{"pkg:npm/lib@1.0.0"} })), "a path pattern needs its vulnerability")
}

func TestValidateVEXStatement_PathElement(t *testing.T) {
	cases := []struct {
		element PathElement
		valid   bool
	}{
		{"*", true},
		{"pkg:npm/lib@1.5.0", true},
		{"pkg:npm/lib@>=1.0.0,<2.0.0", true},
		{"pkg:npm/@tufjs/models@3.0.1", true},
		{"pkg:npm/%40tufjs/models@3.0.1", true},
		{"pkg:golang/golang.org/x/net@v0.48.0", true},
		{"pkg:oci/rancher-agent@>=2.9.0,<2.10.0?repository_url=index.docker.io/rancher/rancher-agent", true},
		{"pkg:npm/lib", false},
		{"pkg:npm/@tufjs/models", false},
		{"pkg:npm/lib@", false},
		{"pkg:npm/my lib@1.0.0", false},
	}

	for _, tc := range cases {
		t.Run(string(tc.element), func(t *testing.T) {
			statement := VEXStatement{Status: StatusAffected, ActionStatement: new("upgrade"), ImportTime: time.Now(), Vulnerability: new("CVE-2026-1001"), PathPattern: PathPattern{tc.element}}
			err := ValidateVEXStatement(statement)
			if tc.valid {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}
