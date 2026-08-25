// Package store defines the persistence abstraction for fail2ban's per-IP
// ban bookkeeping, so the ban-tracking logic in pkg/fail2ban can run against
// either an in-memory map or a shared external store without knowing which.
package store

import (
	"time"

	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
)

// UpdateFunc computes the next state for a key from its current state. If
// write is false, the Store must not persist anything for this call.
type UpdateFunc func(cur ipchecking.IPViewed, found bool) (next ipchecking.IPViewed, write bool)

// Store is the backing store for fail2ban's per-IP ban bookkeeping. Update
// must be atomic with respect to concurrent callers for the same key.
type Store interface {
	// Get is a read-only fetch, used for diagnostics and tests.
	Get(key string) (value ipchecking.IPViewed, found bool, err error)

	// Update fetches the current value for key (if any), calls fn to decide
	// the next value, and persists it with the given ttl if fn asked to
	// write. It returns the resulting value (the newly written value, or the
	// untouched current value if fn declined to write) and whether a write
	// happened.
	Update(key string, ttl time.Duration, fn UpdateFunc) (result ipchecking.IPViewed, wrote bool, err error)

	Close() error
}
