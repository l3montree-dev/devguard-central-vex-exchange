package schemas

// VEXSubmission is the request body an instance submits its statements with. Every submission replaces the
// previous statements of the instance. The exchange sets the import_time of every statement itself, so
// instances leave it empty.
type VEXSubmission struct {
	PathPatternStatements []PathPatternVEXStatement `json:"path_pattern_statements"`
	CELStatements         []CELVEXStatement         `json:"cel_statements"`
}
