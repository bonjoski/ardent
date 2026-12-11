package version

// Version is the canonical semantic version of ardent.
// Overridden at build time via -ldflags "-X github.com/bonjoski/ardent/pkg/version.Version=..."
var Version = "0.1.1"
