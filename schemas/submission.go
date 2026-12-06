package schemas

import "time"

// every submission replaces the previous statements of the instance. The exchange sets the import_time itself.
type VEXSubmission struct {
	Statements []VEXStatement `json:"statements"`
}

// statements with the same vulnerability and path pattern, or the same CEL expression, have the same id
type DatasetStatement struct {
	ID        string                  `json:"id"`
	Statement VEXStatement `json:"statement"`
}

type DatasetList struct {
	Datasets []string `json:"datasets"`
}

// Timestamp is nil if no statement of the dataset has a timestamp
type DatasetTimestamp struct {
	Timestamp *time.Time `json:"timestamp"`
}

func (statement VEXStatement) IsPathPattern() bool {
	return statement.PathPattern != nil
}
