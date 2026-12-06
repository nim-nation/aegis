## aegis/grant_source — the persistence port for role membership.
##
## Like helm's SessionStore, this is a plain proc field: an adapter can be a
## closure over a connection. aegis never imports SQL.

import std/result

type
  GrantSourceErrorKind* = enum
    gseUnavailable, gseInternal

  GrantSourceError* = object
    kind*: GrantSourceErrorKind
    detail*: string

  GrantSource* = ref object
    ## `rolesFor` returns the subject's roles in a scope: global grants plus
    ## the ones for that scope. An empty sequence is a valid answer.
    rolesFor*: proc (subject, scope: string):
      Result[seq[string], GrantSourceError] {.closure.}

proc grantSourceError*(kind: GrantSourceErrorKind; detail = ""): GrantSourceError =
  GrantSourceError(kind: kind, detail: detail)