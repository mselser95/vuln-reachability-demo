# Reachability is not inventory — a demo you can run

This directory demonstrates a property of **tooling semantics**: **"govulncheck
is green" and "this tree has no known-vulnerable dependencies" are DIFFERENT
CLAIMS.** Reachability analysis reports only what it can prove is *called*, so
a vulnerable dependency that is present but never called reports clean — while
an SBOM scan of the identical tree reports the CVE. Neither tool is wrong.
Believing either one answers the other's question is.

And the number itself is not stable: the same source, scanned by the same
scanner against the same database under two Go toolchains, produced a gate
`FAIL` under one and a gate `PASS` under the other.

Everything runs on a laptop in throwaway containers. Nothing touches a real
environment, nothing listens on a port, and every docker resource is `vrd-`
prefixed so it cannot collide with anything else on the machine.

---

## This is tooling semantics. There is no paper, and this demo does not invent one.

Say it plainly, because the other demos in this batch are backed by published
results and this one is not:

**There is no research paper behind this demo.** What it demonstrates is the
documented behaviour of two categories of tool, and the consequence of reading
one as if it were the other. The sources are the tools' and formats' own
specifications:

- **The Go vulnerability database and `govulncheck`.** `govulncheck`'s
  documented model is *symbol-level reachability*: it builds a call graph and
  reports a vulnerability when a path from your code reaches an affected
  symbol. Vulnerabilities in modules you require but do not call are reported
  separately, and **not** as findings.
  <https://go.dev/doc/security/vuln/> · <https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck>
  The demo prints the tool's own `scan_level=symbol` from its JSON `config`
  message, so the semantics are read out of the run rather than asserted here.
- **CycloneDX** (ECMA-424 / OWASP) and **SPDX** (ISO/IEC 5962:2021). An SBOM is
  an *inventory* of components in an artifact. It has no notion of a call
  graph, and it is not trying to have one. <https://cyclonedx.org/specification/overview/>
  · <https://spdx.dev/>
- **`syft` / `grype`** (Anchore). `grype` matches SBOM components against
  advisory data at module/package granularity. On this run it says so itself,
  on stderr, and the demo keeps that line rather than silencing it:
  `go binary packages were found but none carry function symbols; go
  vulnerability matching falls back to module granularity`.

The claim is not novel and does not need to be. It needs to be **executable**,
because the failure it causes is the one where a green check is read as an
answer to a question it never asked.

---

## The measured precedent this demo exists to generalise

This is not hypothetical, and the evidence is the user's own. From
`production-skills/_shared/probes/verify-standard.sh`, section 14, recorded
2026-08-23 against `clcsolutions/okx-marketdata` — **the same tree, three
consecutive Go toolchain patch versions**:

| Toolchain | `govulncheck` called vulnerabilities |
|---|---|
| go1.26.0 | **22** |
| go1.26.5 | **6** |
| go1.26.6 | **0** |

Two readers of that surface both drew a wrong conclusion from it, in opposite
directions: one reported "6" (whatever their laptop had installed), and one
concluded "false alarm" (having run the newest). Neither number was wrong.
Neither was an answer, because neither was quoted with the toolchain beside it.

The number that matters is the one produced by the toolchain **CI installs** —
which is why the probe's `vuln-scan` row prints a toolchain note and flags a
mismatch with what `go.mod` pins. That guard fires on this very demo's run, and
step 9 points at it.

**A vulnerability count is a property of the toolchain and the database, not
only of the code. Never quote one without naming both beside it.**

Step 8 makes that concrete on a fixture small enough to read: 21 non-empty
lines of Go with no dependencies at all, `1` called under go1.26.0 and `0`
under go1.26.6.

---

## Run it

```bash
./run-demo.sh      # ~1 minute warm, ~4 cold (image pulls + vuln DB); exits 0
./teardown.sh      # removes everything it created, then verifies
```

The script is idempotent: it rewrites its own evidence files each run and
leaves nothing behind that a second run would trip over.

**How reproducible, measured rather than claimed.** The committed evidence was
written by a run in this repo; a fresh `git clone` of the same commit was then
run in a temp directory, and `git status` in the clone reported **one** modified
file out of nine — `05-sbom-uncalled.cyclonedx.json`, differing only in its
`serialNumber` (a fresh UUID per document, as CycloneDX requires) and its
`timestamp`. Everything else was byte-identical, the compiled binary's
`sha256:5d5b3b26…` included, which is `-trimpath` doing its job. The numbers in
the table below are therefore not one lucky run.

**And the directions that matter — a demo that cannot fail proves nothing:**

```bash
VRD_BREAK=patched-fixture  ./run-demo.sh   # exits 1 at step 6
VRD_BREAK=govulncheck-only ./run-demo.sh   # exits 1 at step 9
```

| Switch | What it does | Why it must exist |
|---|---|---|
| `patched-fixture` | Points shape (b) at a **copy** of the fixture with the dependency moved to the fixed version (`v2.2.8`). Everything downstream is unchanged. | If the SBOM scan finds nothing, the fixture **is not actually vulnerable** — the run then shows two clean scans and narrates a lesson over the top of them. That must be a failure, not a story. The failure message prints the inventory that came back clean, so you can see it was `v2.2.8`. |
| `govulncheck-only` | Runs the reduced gate — only the `vuln-scan` row — against shape (b), shows it **green**, and exits non-zero. | This is the gate as `tier-policy.yaml` defines it today. Its green is *true*. The demo exits non-zero naming, from its own measurements, the four things that green does not cover. |

Neither switch edits a tracked file; the break writes to `build/`. A break
switch that dirties the repo makes the next run a measurement of the last run's
damage.

---

## What you should see, and what each line proves

| Step | What it prints | What that proves |
|---|---|---|
| 1/10 | `osv-scanner is NOT installed on this machine` + `SUBSTITUTE: syft + grype` | The mechanism this demo would have preferred is **absent here, and it says so in its own output** rather than simulating it. `osv-scanner` reads the same OSV database `govulncheck` does, so a difference between them could not be blamed on different advisory sources; `grype` aggregates GHSA, so the identifier spaces have to be aligned by hand. The cost of the substitution is printed, not hidden. |
| 2/10 | `go.mod (a) 2947…` = `go.mod (b) 2947…`, same for `go.sum` | The two shapes declare a **byte-identical dependency set**, asserted with `cmp` and not with prose. Without this the comparison in steps 3–4 would be between two different dependency sets and would say nothing about reachability. |
| 2/10 | `changed code lines: 5` and a diff containing `yaml.Unmarshal` → `yaml.Marshal` | The whole difference between the trees is *which function of the same library is called*. Comments are stripped before diffing — claiming "one line differs" while showing a diff full of prose is a claim contradicted by its own evidence. |
| 3/10 | `main.go:24:23: fixture.main calls yaml.Unmarshal` ×3, `affected by 3 vulnerabilities` | The dependency is **genuinely vulnerable** and `govulncheck` finds it when it is reached. This is the control: it establishes that there is something there to be missed. |
| 4/10 | `Your code is affected by 0 vulnerabilities.` `This scan also found 3 vulnerabilities in packages you import … but your code doesn't appear to call these` | **The finding.** Same dependency, same version, same scanner, same instant — clean. And the tool is being *honest*: it says in the next sentence that three are there. The summary line is what a gate greps; the caveat is what a gate discards. |
| 4/10 | `govulncheck exit code: 0` | Not a judgment call about how to read the text. The **process exit status** — the thing CI actually branches on — is success. |
| 5/10 | `gopkg.in/yaml.v2 v2.2.2 (library)` in the SBOM of `/out/uncalled-bin` | The vulnerable module is in the **compiled artifact's own build info**, not merely in a `go.mod` someone could claim would be stripped. This is a statement about the thing that ships. |
| 5/10 | `stdlib go1.26.6 (library)` | The SBOM records the **toolchain** as a component. The inventory already knows what step 8 is about. |
| 6/10 | 3 rows of `gopkg.in/yaml.v2 v2.2.2 … GHSA-…` with `aliases=CVE-2019-11254 / CVE-2022-3064 / CVE-2021-4235` | The SBOM scan of the tree `govulncheck` called clean reports **three CVEs**. Printed with aliases so the GO- and GHSA- identifier spaces can be compared by a reader. |
| 6/10 | grype's own stderr: `falls back to module granularity` | Kept rather than silenced. It is the tool **stating its own granularity**, which is the entire subject of the demo. |
| 7/10 | `(b) uncalled │ 0 CALLED -> gate GREEN │ 3 match(es) -> gate RED` | **One tree, one moment, two tools, opposite verdicts, neither wrong.** Each verdict is printed beside the scanner version, database timestamp and toolchain that produced it. |
| 8/10 | `go1.26.0 … 1 called … FAIL (exit 1)` beside `go1.26.6 … 0 called … PASS (exit 0)`, over one `sha256` | **The count is a property of the toolchain.** Same bytes, same `govulncheck v1.7.0`, same database timestamp — and the *gate's verdict* flips, not merely a number. |
| 8/10 | `called under go1.26.0: GO-2026-4602` / `called under go1.26.6: (none)` | The difference is attributable to a **named advisory** (`os.ReadDir`, fixed in go1.26.1), not to noise. If the advisory is ever withdrawn, the assertion fails loudly rather than degrading into a comparison of two zeroes. |
| 9/10 | `PASS\|probe-fidelity\|both classifier lines are byte-identical to …verify-standard.sh` | The rows in this step are the **real gate's** classifier, checked against the live probe rather than claimed to match it. On a machine without the probe it prints `NOT-CHECKED` and says so — it does not pass by default. |
| 9/10 | `gate A … exit 0` / `gate B … exit 1` | The **static gate** result: `vuln_scan` alone is green on this tree and correct to be; paired with an SBOM row it is red and also correct. The pair is not redundancy — the second row answers a question the first never asked. |
| 9/10 | `ran under go1.26.6, but go.mod pins go1.26.0` inside a **PASS** row | The framework's own toolchain guard firing, on this run. It is a **warning inside a passing row**, so it does not move the exit code — and a reader who takes the exit code and discards the text loses exactly the caveat that mattered. |

---

## The mechanism, and why it is honest

Three fixtures, all built and scanned inside pinned containers, all mounted
**read-only** so nothing can write into the tree it is scanning.

| Fixture | Contents | Role |
|---|---|---|
| `fixtures/called/` | `gopkg.in/yaml.v2 v2.2.2`, calls `yaml.Unmarshal` | Shape (a). An affected symbol of all three advisories. |
| `fixtures/uncalled/` | **byte-identical** `go.mod`/`go.sum`, calls `yaml.Marshal` | Shape (b). The encode side is on no advisory's symbol list and no path from it reaches one. |
| `fixtures/toolchain/` | no dependencies at all, calls `os.ReadDir` | The toolchain-dependence fixture. `os.ReadDir` is an affected symbol of `GO-2026-4602`, fixed in go1.26.1. |

Nothing is stubbed, mocked, or hidden behind a build tag. `yaml.Marshal` is an
ordinary, honest use of a YAML library — which is exactly why shape (b) is the
**common** case rather than the contrived one. Most dependencies in most
programs are used for a fraction of their surface.

`GOTOOLCHAIN=local` is set in every container. That is not tidiness: with Go's
default `auto`, a `go` directive newer than the container's toolchain makes the
container silently **download** the newer toolchain and use it — so
`golang:1.26.0` would happily run go1.26.6, step 8 would compare a version
against itself, and it would print two different image names while doing it.

Every pin has a reason recorded beside it in `run-demo.sh`. `GO_OLD` must be
≤ the `go` directive in the fixtures or nothing builds; `GO_NEW` must be ≥
go1.26.1 or step 8's difference disappears; `GOVULNCHECK_VER` is `v1.7.0`
because the production-skills probe was calibrated against **that version's
exact output strings**, and `scripts/vuln-scan-row.sh` reuses them verbatim.

---

## How this becomes a production-skills gate

**Dimension cashed: §9 Security** (`_shared/dimensions.md`), whose inventory
line reads *"dependency vulnerability scanning, SBOM"* — two entries, listed
separately, and this demo is the argument for why they are two.

**Tier-policy key** (`_shared/tier-policy.yaml`, in `defaults` and therefore
inherited by tiers 0, 1 and 2 alike):

```yaml
supply_chain: { secret_scan: all_triggers, vuln_scan: required, sbom: required,
                artifact_provenance: required, secretless_presubmit: required }
```

`vuln_scan: required` is **BLOCKING**. This demo defines what that gate does
and does not cover:

| Sub-claim | Where the demo cashes it |
|---|---|
| `vuln_scan` is satisfied by `govulncheck` | Step 9, gate A. `scripts/vuln-scan-row.sh` is the probe's own classifier, checked byte-for-byte against the live `verify-standard.sh` by `scripts/probe-fidelity.sh`. |
| A green `vuln_scan` **does not** mean "no known-vulnerable dependency" | Steps 4 + 6, on one tree at one instant: `0 called` and `3 CVEs`. |
| Therefore `sbom: required` must be **scanned**, not merely produced | Step 9, gate B. Today the probe's `sbom` row checks that an SBOM job exists and that its artifact ordering is sound; it does not require the SBOM to be *matched against advisories*. `scripts/sbom-scan-row.sh` is what that row would need to become. |
| A count without its toolchain is not a measurement | Step 8, and the probe's own `toolchain_note()` firing inside a PASS row in step 9. |

**The concrete proposal this demo makes:** `supply_chain.vuln_scan` should
become a pair rather than a single tool, along the lines of

```yaml
supply_chain:
  vuln_scan:
    reachability: required          # govulncheck — what is CALLED
    inventory:    required          # SBOM matched against advisories — what is PRESENT
    toolchain_recorded: required    # the count is meaningless without it
```

…with `inventory` findings routed to the **waiver registry** (owner + expiry)
rather than to a redefinition of the gate. A present-but-uncalled vulnerability
is a real, dated liability: today it is not reached, and the next commit that
adds one call makes it reached without any dependency changing. "We do not call
it" is a legitimate reason to defer, and an illegitimate reason to stop
counting.

**Travel: [A] — per repo.** Both rows read repo-local facts: this module's
dependency set, this artifact's SBOM, this repo's `go.mod` toolchain pin, and
this repo's waivers for present-but-uncalled advisories. There is no
once-per-org half. (The advisory *databases* are shared infrastructure, but
nobody installs them per repo either — they are consulted, not deployed.)

---

## Files

**Run these**

| File | What it is |
|---|---|
| `run-demo.sh` | The whole demonstration, start to finish |
| `teardown.sh` | Removes the volumes, the images **this run pulled**, and the scratch dir — then verifies |

**Real captured evidence** — written by an actual run, kept so the numbers can
be read without running anything. `run-demo.sh` refreshes them.

| File | What it is |
|---|---|
| `01-inventory.txt` | Pins, host, and the honest statement of what is absent and what was substituted |
| `02-fixture-identity.txt` | The two shapes' manifest hashes and the comment-stripped code diff |
| `03-govulncheck-called.txt` | Shape (a): 3 called, with call sites and exit code 3 |
| `04-govulncheck-uncalled.txt` | Shape (b): 0 called, exit code 0, and the sentence that follows it |
| `05-sbom-uncalled.cyclonedx.json` | The CycloneDX SBOM of shape (b)'s compiled binary |
| `06-grype-uncalled.txt` | The advisories in that SBOM, with CVE aliases and grype's own granularity warning |
| `07-verdicts.txt` | The two verdicts side by side, each labelled with what produced it |
| `08-toolchain-dependence.txt` | One `sha256`, two toolchains, two gate verdicts |
| `09-gate-rows.txt` | Fidelity check, gate A, gate B |

**The gate**

| File | What it is |
|---|---|
| `scripts/vuln-scan-row.sh` | The probe's `vuln-scan` classifier. Verbatim where it matters; the adaptation is documented in the file. |
| `scripts/sbom-scan-row.sh` | The row that does not exist upstream yet, and which this demo argues for. |
| `scripts/probe-fidelity.sh` | Checks the copy against the live probe. Exits `2` and says `NOT-CHECKED` on a machine without it, rather than passing by default. |

**The fixtures**

| File | What it is |
|---|---|
| `fixtures/called/` | Shape (a) |
| `fixtures/uncalled/` | Shape (b) — identical manifests, one function swapped |
| `fixtures/toolchain/` | Zero dependencies, one stdlib call, two verdicts |

---

## Five things this demo cost to learn

Each is a comment in the code, because none of them announces itself and every
one of them fails in the direction of a green demo that proves nothing.

- **`GOTOOLCHAIN=auto` would have silently defeated step 8.** A `go` directive
  newer than the container's toolchain makes Go *download and run the newer
  one*. `golang:1.26.0` would have executed go1.26.6, the step would have
  compared a version against itself and reported "no difference", and it would
  have printed two different image names the whole time. The fixtures'
  `go 1.26.0` directive is a **lower bound** for the same reason.
- **A shared `govulncheck` binary makes the toolchain comparison meaningless.**
  Installed once into a shared `GOBIN`, it is compiled by whichever container
  ran first, and step 8 then compares one toolchain *as analysed by another*.
  `GOBIN` is per-toolchain here, and that is load-bearing.
- **`govulncheck` exits `3` when it finds something.** Treating a non-zero exit
  as a run failure would have aborted step 3 — the step that establishes there
  is anything to find. The exit code is part of the verdict, not a signal about
  the process. The check is on the **artifact** (`jq -es 'length > 0'`), never
  on the status.
- **`printf` pads by bytes, and an em-dash is three of them.** Two verdict
  tables lost their alignment by exactly two columns per em-dash — in the one
  place a reader is trying to compare two numbers side by side. The padded
  columns are ASCII now.
- **Claiming "one line differs" while showing a diff full of prose is a claim
  contradicted by its own evidence.** The first version diffed `main.go`
  directly and displayed thirty lines of differing comments under a heading
  saying the files were the same. Step 2 strips comments before diffing and
  prints the changed-line **count** it actually measured.

---

## What this demo does **not** prove

Worth stating plainly, because a demo that only shows its own thesis invites
the wrong conclusion.

- **It does not prove `govulncheck` is unreliable.** The opposite. Every
  verdict it gave here was correct and correctly scoped, and it *volunteered*
  the caveat — "3 vulnerabilities in packages you import … but your code
  doesn't appear to call these" — in the sentence right after the one a gate
  greps. The defect demonstrated is in the reader, and in a gate that keeps the
  exit code and throws away the text.
- **It does not demonstrate the reflection / cgo / `go:linkname` blind spot.**
  A static call graph cannot see a call it cannot resolve; `govulncheck`
  documents this, the demo *states* it, and the demo does not *exercise* it.
  That is a different experiment and this run does not get to claim it.
- **It does not prove SBOM scanning is safe to gate on as-is.** Module-granular
  matching produces false positives — grype says so on its own stderr in step
  6 — and a blocking gate that fires on unreachable advisories is precisely how
  a team learns to widen a gate until it is gone. That is the argument for
  routing inventory findings to a **dated waiver** rather than to a hard stop,
  and this demo does not implement the waiver path.
- **It does not compare `govulncheck` against `osv-scanner`.** That was the
  tighter experiment — same OSV database, so a difference could only be the
  analysis — and `osv-scanner` is not available in this environment. The
  substitute (`syft` + `grype`) draws on GHSA, so the identifier spaces are
  aligned by hand in step 6's output and in this README, not mechanically.
  A reader who wants that experiment should run it.
- **It does not prove the 22 / 6 / 0 measurement.** That number is quoted from
  the production-skills probe's own recorded comment against a private repo.
  This demo reproduces the *phenomenon* on a public fixture (1 → 0), not that
  specific measurement.
- **It says nothing about whether any of these advisories is exploitable here.**
  Reachability is not exploitability, and neither tool claims otherwise. A
  called vulnerability may be unreachable with attacker-controlled input; an
  uncalled one may become called next commit. Both tools answer questions about
  *code shape*, and neither answers a question about *risk*.
