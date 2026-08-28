// Shape (a): the vulnerable symbol IS called.
//
// This file and fixtures/uncalled/main.go are the SAME program with one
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
	// yaml.Unmarshal is on the affected-symbol list of all three advisories
	// against gopkg.in/yaml.v2@v2.2.2. govulncheck's call-graph analysis
	// reaches it from main, so it reports the advisories as CALLED.
	err := yaml.Unmarshal([]byte("name: reachable\n"), &c)
	if err != nil {
		panic(err)
	}
	fmt.Println(c.Name)
}
