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
