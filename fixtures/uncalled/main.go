// Shape (b): the same vulnerable dependency, present and linked, never called.
//
// This file and fixtures/called/main.go are the SAME program with one
// function swapped. Same module path, byte-identical go.mod and go.sum, same
// import, same struct, same toolchain, same scanner, same vulnerability
// database. The only difference in the whole tree is the line marked below.
package main

import (
	"fmt"

	yaml "gopkg.in/yaml.v2"
)

type cfg struct {
	Name string `yaml:"name"`
}

func main() {
	var c cfg
	c.Name = "unreachable"
	// yaml.Marshal is the ENCODE side. It is not on the affected-symbol list
	// of any of the three advisories against v2.2.2, and no path from it
	// reaches one. The vulnerable code is compiled into this binary and
	// recorded in its build info; nothing in this program calls it.
	//
	// It is not stubbed, mocked, or hidden behind a build tag. It is an
	// ordinary, honest use of a library, which is exactly why this case is
	// the common one rather than the contrived one.
	b, err := yaml.Marshal(c)
	if err != nil {
		panic(err)
	}
	fmt.Print(string(b))
}
