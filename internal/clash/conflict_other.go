//go:build !windows

package clash

type ConflictReport struct {
	Processes     []string `json:"processes"`
	TUNInterfaces []string `json:"tunInterfaces"`
	HasClash      bool     `json:"hasClash"`
	HasConflict   bool     `json:"hasConflict"`
}

func DetectConflicts() ConflictReport {
	return ConflictReport{}
}
