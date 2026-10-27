// Copyright 2026 refaeishikho
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vexRule

import (
	"fmt"
	"sort"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
)

func normalizeCELExpression(celExpression string) (string, error) {
	env, err := cel.NewEnv(cel.EnableMacroCallTracking())
	if err != nil {
		panic(fmt.Sprintf("could not create CEL environment: %v", err))
	}
	parsed, issues := env.Parse(celExpression)
	if issues != nil && issues.Err() != nil {
		return "", fmt.Errorf("invalid CEL expression: %w", issues.Err())
	}

	nativeAST := parsed.NativeRep()
	sourceInfo := nativeAST.SourceInfo()

	roots := []ast.Expr{nativeAST.Expr()}
	for _, macroCall := range sourceInfo.MacroCalls() {
		roots = append(roots, macroCall)
	}

	normalizer := &commutativeNormalizer{
		factory:    ast.NewExprFactory(),
		sourceInfo: sourceInfo,
		nextID:     maxExprID(roots) + 1,
	}
	for _, root := range roots {
		if err := normalizer.normalize(root); err != nil {
			return "", err
		}
	}

	return cel.AstToString(parsed)
}

type commutativeNormalizer struct {
	factory    ast.ExprFactory
	sourceInfo *ast.SourceInfo
	// nextID is used for the newly created call nodes, so they do not collide with existing IDs
	nextID int64
}

func (normalizer *commutativeNormalizer) normalize(root ast.Expr) error {
	var err error
	ast.PostOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
		if err != nil || e.Kind() != ast.CallKind {
			return
		}
		function := e.AsCall().FunctionName()
		if function != operators.LogicalAnd && function != operators.LogicalOr {
			return
		}

		operands := flattenOperands(e, function)
		keys := make(map[ast.Expr]string, len(operands))
		for _, operand := range operands {
			key, unparseErr := cel.ExprToString(operand, normalizer.sourceInfo)
			if unparseErr != nil {
				err = fmt.Errorf("could not print CEL expression: %w", unparseErr)
				return
			}
			keys[operand] = key
		}
		sort.SliceStable(operands, func(i, j int) bool {
			return keys[operands[i]] < keys[operands[j]]
		})

		e.SetKindCase(normalizer.chain(function, operands))
	}))
	return err
}

func (normalizer *commutativeNormalizer) chain(function string, operands []ast.Expr) ast.Expr {
	result := operands[0]
	for _, operand := range operands[1:] {
		result = normalizer.factory.NewCall(normalizer.nextID, function, result, operand)
		normalizer.nextID++
	}
	return result
}

func flattenOperands(e ast.Expr, function string) []ast.Expr {
	if e.Kind() != ast.CallKind || e.AsCall().FunctionName() != function {
		return []ast.Expr{e}
	}
	var operands []ast.Expr
	for _, arg := range e.AsCall().Args() {
		operands = append(operands, flattenOperands(arg, function)...)
	}
	return operands
}

func maxExprID(roots []ast.Expr) int64 {
	var maxID int64
	for _, root := range roots {
		ast.PreOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
			maxID = max(maxID, e.ID())
		}))
	}
	return maxID
}
