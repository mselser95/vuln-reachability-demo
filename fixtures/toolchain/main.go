// The toolchain-dependence fixture. Zero third-party dependencies.
//
// os.ReadDir is an affected symbol of GO-2026-4602 ("FileInfo can escape from
// a Root in os"), whose fixed versions are go1.25.8 and go1.26.1. So this
// exact file, unchanged, is a CALLED vulnerability under go1.26.0 and clean
// under go1.26.6.
//
// The source did not change. The dependency did not change. The scanner did
// not change. The vulnerability database did not change. The verdict changed.
package main

import (
	"fmt"
	"os"
)

func main() {
	entries, err := os.ReadDir(".")
	if err != nil {
		panic(err)
	}
	fmt.Println(len(entries))
}
