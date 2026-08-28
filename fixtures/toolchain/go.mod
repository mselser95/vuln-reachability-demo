module example.com/vrdemo/toolchain

// Same lower-bound reasoning as the other two fixtures: this module is built
// under golang:1.26.0 AND golang:1.26.6, so it must declare the older one.
go 1.26.0

// No `require` block at all. That is the point of this fixture: it has NO
// third-party dependencies, so every vulnerability govulncheck can possibly
// report against it comes from the Go standard library -- which is to say,
// from the toolchain, not from this tree.
