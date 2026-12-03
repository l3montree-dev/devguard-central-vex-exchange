package schemas

import "time"

// every submission replaces the previous statements of the instance. The exchange sets the import_time itself.
type VEXSubmission struct {
	PathPatternStatements []PathPatternVEXStatement `json:"path_pattern_statements"`
	CELStatements         []CELVEXStatement         `json:"cel_statements"`
}

// a purl matches the statements about the same package in every version, the instance checks the version
// constraints of the path pattern itself
type DatasetQuery struct {
	Purls []string `json:"purls"`
	// every dataset if empty
	Datasets []string `json:"datasets,omitempty"`
}

// statements with the same vulnerability and path pattern have the same id
type DatasetStatement struct {
	ID        string                  `json:"id"`
	Statement PathPatternVEXStatement `json:"statement"`
}

// NextCursor is empty on the last page
type DatasetStatementPage struct {
	Statements []DatasetStatement `json:"statements"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

// Timestamp is nil if no statement of the dataset has a timestamp
type DatasetTimestamp struct {
	Timestamp *time.Time `json:"timestamp"`
}
