// Package redisstore provides a Redis-backed implementation of
// store.Store, using a hand-rolled minimal RESP2 client (stdlib only) so
// the plugin keeps no third-party dependencies — required because it runs
// interpreted by Traefik's Yaegi Go interpreter, not as a compiled binary.
package redisstore

import (
	"fmt"
	"hash/fnv"
	"sync"
	"time"

	"github.com/tomMoulard/fail2ban/pkg/fail2ban/store"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
)

const (
	defaultDialTimeout = 2 * time.Second
	defaultTimeout     = 200 * time.Millisecond
	defaultListName    = "default"
	shardCount         = 256
	keyPrefix          = "fail2ban:"
)

// Config configures a Redis-backed Store.
type Config struct {
	// Address is the "host:port" of the Redis (or Redis-protocol-compatible)
	// server.
	Address string
	// Password is sent via AUTH on connect, if non-empty.
	Password string
	// DB is the database index selected via SELECT on connect, if non-zero.
	DB int
	// ListName namespaces keys so multiple middleware instances/routes can
	// share (same ListName) or isolate (different ListName) ban state.
	// Defaults to "default" if empty.
	ListName string
	// Timeout bounds both the initial dial and every subsequent command's
	// round trip. Defaults to 200ms if zero.
	Timeout time.Duration
}

// Store is a Redis-backed implementation of store.Store. Per-key updates
// are additionally guarded by an in-process sharded mutex, so concurrent
// requests within a single plugin instance never race on the same key —
// only requests handled by independent Traefik/plugin instances sharing the
// same Redis keyspace can race, an accepted tradeoff for keeping this store
// simple (no Lua, no transactions).
type Store struct {
	client   *client
	listName string
	shards   [shardCount]sync.Mutex
}

// New creates a Redis-backed Store and verifies connectivity with a PING,
// so a misconfigured address/credentials fail loudly at construction time
// rather than silently on the first request.
func New(cfg Config) (*Store, error) {
	dialTimeout := defaultDialTimeout
	timeout := cfg.Timeout

	if timeout <= 0 {
		timeout = defaultTimeout
	}

	listName := cfg.ListName
	if listName == "" {
		listName = defaultListName
	}

	c := newClient(cfg.Address, cfg.Password, cfg.DB, dialTimeout, timeout)

	if err := c.ping(); err != nil {
		return nil, fmt.Errorf("redisstore: initial connectivity check to %q failed: %w", cfg.Address, err)
	}

	return &Store{client: c, listName: listName}, nil
}

func (s *Store) key(k string) string {
	return keyPrefix + s.listName + ":" + k
}

func (s *Store) shardFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))

	return &s.shards[h.Sum32()%shardCount]
}

// Get returns the current value for key, if any. A stored value that fails
// to decode (e.g. written by something else) is treated as not found rather
// than as an error, so the caller self-heals by treating the IP as fresh.
func (s *Store) Get(key string) (ipchecking.IPViewed, bool, error) {
	raw, found, err := s.client.get(s.key(key))
	if err != nil {
		return ipchecking.IPViewed{}, false, err
	}

	if !found {
		return ipchecking.IPViewed{}, false, nil
	}

	v, err := ipchecking.DecodeIPViewed(raw)
	if err != nil {
		return ipchecking.IPViewed{}, false, nil
	}

	return v, true, nil
}

// Update performs a read-modify-write against Redis: GET the current
// value, call fn to decide the next value, and SET it back with the given
// TTL if fn asked to write. A per-key shard mutex serializes this sequence
// against other Update calls in this process.
func (s *Store) Update(key string, ttl time.Duration, fn store.UpdateFunc) (ipchecking.IPViewed, bool, error) {
	mu := s.shardFor(key)
	mu.Lock()
	defer mu.Unlock()

	cur, found, err := s.Get(key)
	if err != nil {
		return ipchecking.IPViewed{}, false, err
	}

	next, write := fn(cur, found)
	if !write {
		return cur, false, nil
	}

	if err := s.client.setEX(s.key(key), next.Encode(), ttl); err != nil {
		return ipchecking.IPViewed{}, false, err
	}

	return next, true, nil
}

// Close releases the underlying connection.
func (s *Store) Close() error {
	return s.client.close()
}
