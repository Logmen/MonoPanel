package store

import (
	"database/sql/driver"
	"fmt"
	"sync"

	"modernc.org/sqlite"

	"monopanel/internal/auth"
)

// registerFunctions gives SQLite the two functions of the panel the
// migrations use on rows that are there: the hash a token and a session id
// are stored as (mp_sha256) and the network an address counts as
// (mp_network). Nothing in the schema refers to them, so the database still
// opens with any sqlite3.
var registerFunctions = sync.OnceValue(func() error {
	for name, fn := range map[string]func(string) string{"mp_sha256": auth.HashToken, "mp_network": auth.Network} {
		if err := sqlite.RegisterDeterministicScalarFunction(name, 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			switch v := args[0].(type) {
			case string:
				return fn(v), nil
			case []byte:
				return fn(string(v)), nil
			case nil:
				return nil, nil
			default:
				return nil, fmt.Errorf("%s: %T is not text", name, v)
			}
		}); err != nil {
			return fmt.Errorf("sqlite function %s: %w", name, err)
		}
	}
	return nil
})
