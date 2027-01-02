package ui

// Paths are the values of the names in the routes, for the tests in package ui_test.
func Paths() map[string][]string {
	paths := map[string][]string{
		"of.Path": {parcelForm.Path, approvalForm.Path}, "pausedPath": {pausedPath}, "parcelsPath": {parcelsPath}, "sourcesPath": {sourcesPath}, "statisticsPath": {statisticsPath},
		"u.assets": {"/assets/"},
	}
	for _, t := range queueTabs() {
		paths["t.Path"] = append(paths["t.Path"], t.Path)
	}
	return paths
}
