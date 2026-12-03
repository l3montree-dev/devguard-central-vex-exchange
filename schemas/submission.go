package schemas

// VEXSubmission is the request body an instance submits its statements with. Every submission replaces the
// previous statements of the instance. The exchange sets the import_time of every statement itself, so
// instances leave it empty.
type VEXSubmission struct {
	PathPatternStatements []PathPatternVEXStatement `json:"path_pattern_statements"`
	CELStatements         []CELVEXStatement         `json:"cel_statements"`
}

// DatasetQuery asks for the statements of upstream datasets about the given purls. A purl matches the
// statements about the same package in every version, the instance checks the version constraints of the path
// pattern itself.
type DatasetQuery struct {
	Purls []string `json:"purls"`
	// Datasets limits the query to these datasets, every dataset is queried if it is empty
	Datasets []string `json:"datasets,omitempty"`
}

// DatasetStatement is a statement of an upstream dataset with the id the exchange stores it under. Statements
// with the same vulnerability and path pattern have the same id.
type DatasetStatement struct {
	ID        string                  `json:"id"`
	Statement PathPatternVEXStatement `json:"statement"`
}

// DatasetStatementPage is one page of the statements of a dataset, ordered by id. The next page starts after
// NextCursor, there are no more statements if it is empty.
type DatasetStatementPage struct {
	Statements []DatasetStatement `json:"statements"`
	NextCursor string             `json:"next_cursor,omitempty"`
}
