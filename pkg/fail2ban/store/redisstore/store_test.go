package redisstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
)

func TestStoreNewFailsOnUnreachableAddress(t *testing.T) {
	t.Parallel()

	_, err := New(Config{Address: "127.0.0.1:1", Timeout: 100 * time.Millisecond})
	require.Error(t, err)
}

func TestStoreGetUpdate(t *testing.T) {
	t.Parallel()

	addr := newFakeRedis().listen(t)

	s, err := New(Config{Address: addr, ListName: "mylist", Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	_, found, err := s.Get("1.2.3.4")
	require.NoError(t, err)
	assert.False(t, found)

	now := time.Now().Truncate(time.Millisecond)

	result, wrote, err := s.Update("1.2.3.4", time.Minute, func(cur ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool) {
		assert.False(t, found)
		assert.Equal(t, ipchecking.IPViewed{}, cur)

		return ipchecking.IPViewed{Viewed: now, Count: 1}, true
	})
	require.NoError(t, err)
	assert.True(t, wrote)
	assert.Equal(t, ipchecking.IPViewed{Viewed: now, Count: 1}, result)

	got, found, err := s.Get("1.2.3.4")
	require.NoError(t, err)
	require.True(t, found)
	assert.True(t, now.Equal(got.Viewed))
	assert.Equal(t, 1, got.Count)
	assert.False(t, got.Denied)
}

func TestStoreUpdateNoWrite(t *testing.T) {
	t.Parallel()

	fr := newFakeRedis()
	addr := fr.listen(t)

	s, err := New(Config{Address: addr, Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	_, wrote, err := s.Update("1.2.3.4", time.Minute, func(_ ipchecking.IPViewed, _ bool) (ipchecking.IPViewed, bool) {
		return ipchecking.IPViewed{}, false
	})
	require.NoError(t, err)
	assert.False(t, wrote)

	fr.mu.Lock()
	_, exists := fr.data[keyPrefix+"default:1.2.3.4"]
	fr.mu.Unlock()
	assert.False(t, exists, "Update with write=false must not issue a SET")
}

func TestStoreListNamesAreIsolated(t *testing.T) {
	t.Parallel()

	addr := newFakeRedis().listen(t)

	s1, err := New(Config{Address: addr, ListName: "a", Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s1.Close() })

	_, _, err = s1.Update("1.2.3.4", time.Minute, func(_ ipchecking.IPViewed, _ bool) (ipchecking.IPViewed, bool) {
		return ipchecking.IPViewed{Count: 1, Denied: true}, true
	})
	require.NoError(t, err)

	s2, err := New(Config{Address: addr, ListName: "b", Timeout: time.Second})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s2.Close() })

	_, found, err := s2.Get("1.2.3.4")
	require.NoError(t, err)
	assert.False(t, found, "different list names must not see each other's state")
}

func TestStoreGetSurfacesConnectionError(t *testing.T) {
	t.Parallel()

	addr := newFakeRedis().listen(t)

	s, err := New(Config{Address: addr, Timeout: 100 * time.Millisecond})
	require.NoError(t, err)

	t.Cleanup(func() { _ = s.Close() })

	// Simulate Redis becoming unreachable at runtime: drop the connection
	// and repoint the client at an address nothing listens on.
	require.NoError(t, s.client.close())
	s.client.addr = "127.0.0.1:1"

	_, _, err = s.Get("1.2.3.4")
	require.Error(t, err, "callers (Fail2Ban) rely on this error to fail open")
}
