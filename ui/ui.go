// Package ui holds the built pages.
package ui

import "embed"

// Files is what `pnpm build` wrote: index.html, and assets named after their content.
//
//go:embed all:dist
var Files embed.FS
