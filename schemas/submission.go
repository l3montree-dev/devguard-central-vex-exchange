package schemas

import "time"

// every submission replaces the previous statements of the instance. The exchange sets the import_time itself.
type VEXSubmission struct {
	PathPatternStatements []PathPatternVEXStatement `json:"path_pattern_statements"`
	CELStatements         []CELVEXStatement         `json:"cel_statements"`
}

// statements with the same vulnerability and path pattern have the same id
type DatasetStatement struct {
	ID        string                  `json:"id"`
	Statement PathPatternVEXStatement `json:"statement"`
}

type DatasetList struct {
	Datasets []string `json:"datasets"`
}

// Timestamp is nil if no statement of the dataset has a timestamp
type DatasetTimestamp struct {
	Timestamp *time.Time `json:"timestamp"`
}
