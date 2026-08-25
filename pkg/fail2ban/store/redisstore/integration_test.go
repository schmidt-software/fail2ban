//go:build redis_integration

package redisstore

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
)

// redisTestAddr returns the address of a real, reachable Redis server for
// integration testing, skipping the test if REDIS_TEST_ADDR is not set (so
// `go test -tags redis_integration ./...` without a live Redis just skips
// rather than failing). See Makefile's test-redis target.
func redisTestAddr(t *testing.T) string {
	t.Helper()

	addr := os.Getenv("REDIS_TEST_ADDR")
	if addr == "" {
		t.Skip("REDIS_TEST_ADDR not set, skipping redis integration test")
	}

	return addr
}

func TestIntegrationPingAndGetSet(t *testing.T) {
	t.Parallel()

	s, err := New(Config{Address: redisTestAddr(t), ListName: "integration-basic", Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	_, found, err := s.Get("198.51.100.1")
	require.NoError(t, err)
	assert.False(t, found)

	now := time.Now().Truncate(time.Millisecond)

	result, wrote, err := s.Update("198.51.100.1", time.Minute, func(_ ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool) {
		assert.False(t, found)

		return ipchecking.IPViewed{Viewed: now, Count: 1, Denied: true}, true
	})
	require.NoError(t, err)
	assert.True(t, wrote)
	assert.True(t, result.Denied)

	got, found, err := s.Get("198.51.100.1")
	require.NoError(t, err)
	require.True(t, found)
	assert.True(t, now.Equal(got.Viewed))
	assert.Equal(t, 1, got.Count)
	assert.True(t, got.Denied)
}

func TestIntegrationTTLExpiresEntry(t *testing.T) {
	t.Parallel()

	s, err := New(Config{Address: redisTestAddr(t), ListName: "integration-ttl", Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	_, _, err = s.Update("198.51.100.2", time.Second, func(_ ipchecking.IPViewed, _ bool) (ipchecking.IPViewed, bool) {
		return ipchecking.IPViewed{Viewed: time.Now(), Count: 1}, true
	})
	require.NoError(t, err)

	_, found, err := s.Get("198.51.100.2")
	require.NoError(t, err)
	assert.True(t, found)

	time.Sleep(2 * time.Second)

	_, found, err = s.Get("198.51.100.2")
	require.NoError(t, err)
	assert.False(t, found, "entry should have expired via Redis TTL")
}

func TestIntegrationAuth(t *testing.T) {
	t.Parallel()

	addr := redisTestAddr(t)

	password := os.Getenv("REDIS_TEST_PASSWORD")
	if password == "" {
		t.Skip("REDIS_TEST_PASSWORD not set, skipping auth integration test")
	}

	s, err := New(Config{Address: addr, Password: password, ListName: "integration-auth", Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.client.ping())
}

func TestIntegrationFailOpenOnNetworkPartition(t *testing.T) {
	t.Parallel()

	s, err := New(Config{Address: redisTestAddr(t), ListName: "integration-partition", Timeout: 200 * time.Millisecond})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	// Simulate Redis becoming unreachable at runtime: point the client at
	// an address nothing listens on and confirm the error surfaces, which
	// is the contract Fail2Ban relies on to fail open.
	require.NoError(t, s.client.close())
	s.client.addr = "127.0.0.1:1"

	_, _, err = s.Get("198.51.100.3")
	require.Error(t, err)
}
