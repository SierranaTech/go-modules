// Package brand holds the Sierrana Technical Consulting logo files, so each
// app serves the same artwork without keeping a copy. The STC icon and the
// Sierrana Tech wordmark are separate assets: don't combine them into one logo.
//
// Light and dark name the background the artwork is for, not its own colour.
package brand

import "embed"

// File names in FS. Each also exists as a .png.
const (
	IconDark      = "icon-stc-dark.svg"
	IconLight     = "icon-stc-light.svg"
	WordmarkDark  = "wordmark-sierrana-tech-dark.svg"
	WordmarkLight = "wordmark-sierrana-tech-light.svg"
)

// FS holds every logo file at its root. Serve it with http.FileServerFS.
//
//go:embed *.png *.svg
var FS embed.FS
