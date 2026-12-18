// Identifiers in goauth's public API use github.com/google/uuid's UUID
// type.
//
// The type is intentionally kept for v1: db.Store signatures take and
// return uuid.UUID (db/store.go:15 and throughout), and
// handler.UserIDFromContext and handler.SessionIDFromContext return it
// (handler/middleware.go:73,84). It appears 376 times in non-test Go code
// at HEAD (`git grep -o -- 'uuid\.UUID' HEAD -- '*.go' ':!*_test.go' ':!uuid.go' |
// wc -l`; an earlier scope estimate was 282), and all four modules declare
// github.com/google/uuid v1.6.0 directly (go.mod:6, db/gorm/go.mod:9,
// db/mongo/go.mod:6, tests/go.mod:8).
//
// UUID is a [16]byte comparable value, so it works with == and != and as
// a map key, and the gorm and mongo adapters already encode it to JSON
// and SQL.
//
// uuid.Nil is the unset sentinel: middleware rejects it
// (handler/middleware.go:75,86), as do service guards
// (user/service.go:50,64,166). Values are generated with uuid.New()
// (auth/service.go:129, session/session.go:108) and parsed from
// untrusted strings with uuid.Parse (oauth/service.go:234,1824,
// handler/passkey.go:268).
//
// Plain string was rejected: it erases the typed distinction between
// identifier fields (User.ID uuid.UUID, db/models.go:12) and ordinary
// strings (User.Email string, db/models.go:13), turns Nil checks into
// empty-string checks with different parser semantics (parsers reject ""
// but accept the Nil-formatted "00000000-0000-0000-0000-000000000000"),
// and adds a parse or validation error path at every boundary.
//
// A local newtype was rejected: it would force go-auth to own New, Parse,
// String, JSON, and SQL (Value/Scan) surface in a security library, and
// it would still touch the 234+ non-adapter sites. Its only gain would
// be hiding a dependency that all four modules already declare
// directly.
//
// Callers must treat a required identifier equal to uuid.Nil as unset
// and reject it (the handler/middleware.go:75,86 pattern). Identifiers
// parsed from untrusted input must pass uuid.Parse error handling and
// then the uuid.Nil check.
//
// Replacing uuid.UUID in public signatures after v1 is a breaking API
// change; no alias or wrapper is provided to ease it.
package goauth
