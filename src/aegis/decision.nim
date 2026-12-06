## aegis/decision — an authorization answer, not a bool.
##
## Three values are the point: "allow", "deny" and "abstain". A chain of
## checks can abstain without being mistaken for a denial, and the final
## enforcer turns an unresolved abstain into deny. Fail closed.

type
  DecisionKind* = enum
    dkAllow, dkDeny, dkAbstain

  Decision* = object
    kind*: DecisionKind
    reason*: string
    hideAsNotFound*: bool

proc allow*(reason = ""): Decision =
  Decision(kind: dkAllow, reason: reason)

proc deny*(reason = ""; hideAsNotFound = false): Decision =
  Decision(kind: dkDeny, reason: reason, hideAsNotFound: hideAsNotFound)

proc abstain*(reason = ""): Decision =
  Decision(kind: dkAbstain, reason: reason)

proc isAllow*(d: Decision): bool = d.kind == dkAllow
proc isDeny*(d: Decision): bool = d.kind == dkDeny
proc isAbstain*(d: Decision): bool = d.kind == dkAbstain

proc permits*(d: Decision): bool =
  ## Only an explicit allow permits. Abstain never does.
  d.kind == dkAllow

proc finalized*(d: Decision): Decision =
  ## Resolve an abstain to deny. The reason is kept for the audit trail.
  if d.kind == dkAbstain:
    result = Decision(kind: dkDeny, reason:
      (if d.reason.len > 0: "unresolved: " & d.reason else: "unresolved"),
      hideAsNotFound: d.hideAsNotFound)
  else:
    result = d

proc combine*(first, second: Decision): Decision =
  ## First definitive decision wins; abstain defers. This is how a chain of
  ## checks composes without order-dependent surprises.
  if first.kind != dkAbstain: result = first
  elif second.kind != dkAbstain: result = second
  elif first.reason.len == 0: result = abstain(second.reason)
  elif second.reason.len == 0: result = abstain(first.reason)
  else: result = abstain(first.reason & "; " & second.reason)