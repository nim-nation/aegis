import std/[syncio, assertions]
import aegis

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

check(allow("ok").isAllow, "allow")
check(allow("ok").permits, "allow permits")
check(deny("no").isDeny, "deny")
check(not deny("no").permits, "deny does not permit")
check(abstain("?").isAbstain, "abstain")
check(not abstain("?").permits, "abstain never permits")
check(abstain("?").finalized.isDeny, "abstain finalizes to deny")
check(deny("x").finalized.isDeny, "deny stays deny")
check(allow("x").finalized.isAllow, "allow stays allow")
check(combine(abstain("a"), allow("b")).isAllow, "second allow wins")
check(combine(deny("a"), allow("b")).isDeny, "first deny wins")
check(combine(abstain("a"), abstain("b")).isAbstain, "both abstain")
check(combine(allow("a"), deny("b")).isAllow, "first allow wins")

echo "ok: " & $checks & " checks"