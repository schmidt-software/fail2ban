// Package memory provides an in-memory implementation of store.Store,
// mirroring fail2ban's original mutex-guarded map behavior.
package memory

import (
	"sync"
	"time"

	"github.com/tomMoulard/fail2ban/pkg/fail2ban/store"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
)

// Store is an in-memory, mutex-guarded implementation of store.Store. Entries
// never expire: the ttl argument to Update is accepted for interface
// compatibility but ignored, matching the original in-memory behavior.
type Store struct {
	mu   sync.Mutex
	data map[string]ipchecking.IPViewed
}

// New creates an empty in-memory Store.
func New() *Store {
	return &Store{data: make(map[string]ipchecking.IPViewed)}
}

// NewSeeded creates an in-memory Store pre-populated with state. Intended for tests.
func NewSeeded(state map[string]ipchecking.IPViewed) *Store {
	if state == nil {
		state = make(map[string]ipchecking.IPViewed)
	}

	return &Store{data: state}
}

// Get returns the current value for key, if any.
func (s *Store) Get(key string) (ipchecking.IPViewed, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, found := s.data[key]

	return v, found, nil
}

// Update performs an in-process, mutex-guarded read-modify-write.
func (s *Store) Update(key string, _ time.Duration, fn store.UpdateFunc) (ipchecking.IPViewed, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, found := s.data[key]

	next, write := fn(cur, found)
	if !write {
		return cur, false, nil
	}

	s.data[key] = next

	return next, true, nil
}

// Close is a no-op for the in-memory store.
func (s *Store) Close() error {
	return nil
}

// Len reports the number of tracked keys. Test/diagnostic use only.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.data)
}

// Seed replaces the store's entire contents. Test/diagnostic use only.
func (s *Store) Seed(state map[string]ipchecking.IPViewed) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if state == nil {
		state = make(map[string]ipchecking.IPViewed)
	}

	s.data = state
}
