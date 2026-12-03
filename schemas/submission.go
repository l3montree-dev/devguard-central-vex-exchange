package schemas

import "time"

// every submission replaces the previous statements of the instance. The exchange sets the import_time itself.
type VEXSubmission struct {
	PathPatternStatements []PathPatternVEXStatement `json:"path_pattern_statements"`
	CELStatements         []CELVEXStatement         `json:"cel_statements"`
}

// a path pattern matches if its last purl is one of the purls in any version, the instance checks the version
// constraints itself, or belongs to one of the ecosystems
type Query struct {
	Purls      []string `json:"purls,omitempty"`
	Ecosystems []string `json:"ecosystems,omitempty"`
	// next_cursor of the previous page
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type DatasetQuery struct {
	Query
	// every dataset if empty
	Datasets []string `json:"datasets,omitempty"`
}

// CEL recommendations cannot be matched by purl, all of them are on the first page
type RecommendationPage struct {
	Recommendations []VEXRecommendation `json:"recommendations"`
	NextCursor      string              `json:"next_cursor,omitempty"`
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
