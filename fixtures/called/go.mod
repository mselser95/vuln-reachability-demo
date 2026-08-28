module example.com/vrdemo/fixture

// Pinned to the OLDEST toolchain this demo runs, deliberately. If this said
// `go 1.26.6`, the golang:1.26.0 container in step 8 would refuse to build the
// module at all (or, with GOTOOLCHAIN=auto, silently DOWNLOAD 1.26.6 and run
// that instead) -- and step 8 would then compare 1.26.6 against 1.26.6 while
// printing two different image names. The whole toolchain-dependence claim
// rests on this line being the lower bound.
go 1.26.0

// gopkg.in/yaml.v2 v2.2.2 is genuinely vulnerable: three advisories in the Go
// vulnerability database name it (GO-2020-0036, GO-2021-0061, GO-2022-0956),
// and all three list decode-side symbols. Do not "helpfully" bump this: the
// entire demo is the comparison between a tree that calls those symbols and a
// byte-identical tree that does not.
require gopkg.in/yaml.v2 v2.2.2
