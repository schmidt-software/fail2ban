package memory_test

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban/store/memory"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
)

func TestStoreGetMissing(t *testing.T) {
	t.Parallel()

	s := memory.New()

	_, found, err := s.Get("1.2.3.4")
	require.NoError(t, err)
	assert.False(t, found)
}

func TestStoreUpdateWritesAndReturnsResult(t *testing.T) {
	t.Parallel()

	s := memory.New()

	result, wrote, err := s.Update("1.2.3.4", time.Minute, func(cur ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool) {
		assert.False(t, found)
		assert.Equal(t, ipchecking.IPViewed{}, cur)

		return ipchecking.IPViewed{Count: 1}, true
	})
	require.NoError(t, err)
	assert.True(t, wrote)
	assert.Equal(t, ipchecking.IPViewed{Count: 1}, result)

	got, found, err := s.Get("1.2.3.4")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, ipchecking.IPViewed{Count: 1}, got)
}

func TestStoreUpdateNoWriteLeavesStateUntouched(t *testing.T) {
	t.Parallel()

	s := memory.NewSeeded(map[string]ipchecking.IPViewed{
		"1.2.3.4": {Count: 42},
	})

	result, wrote, err := s.Update("1.2.3.4", time.Minute, func(_ ipchecking.IPViewed, _ bool) (ipchecking.IPViewed, bool) {
		return ipchecking.IPViewed{}, false
	})
	require.NoError(t, err)
	assert.False(t, wrote)
	assert.Equal(t, ipchecking.IPViewed{Count: 42}, result)

	got, found, err := s.Get("1.2.3.4")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, ipchecking.IPViewed{Count: 42}, got)
}

func TestStoreSeedAndLen(t *testing.T) {
	t.Parallel()

	s := memory.New()
	assert.Equal(t, 0, s.Len())

	s.Seed(map[string]ipchecking.IPViewed{
		"1.2.3.4": {Count: 1},
		"5.6.7.8": {Count: 2},
	})
	assert.Equal(t, 2, s.Len())

	s.Seed(nil)
	assert.Equal(t, 0, s.Len())
}

func TestStoreClose(t *testing.T) {
	t.Parallel()

	require.NoError(t, memory.New().Close())
}

// TestStoreUpdateConcurrentSameKeyHasNoLostUpdates hammers Update on the
// same key from many goroutines and checks the final count matches the
// number of increments exactly, proving Update is atomic with respect to
// concurrent callers for the same key (mirrors the original mutex-guarded
// map's guarantee).
func TestStoreUpdateConcurrentSameKeyHasNoLostUpdates(t *testing.T) {
	t.Parallel()

	s := memory.New()

	const goroutines = 50

	const incrementsPerGoroutine = 20

	var wg sync.WaitGroup

	for range goroutines {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for range incrementsPerGoroutine {
				_, _, err := s.Update("1.2.3.4", time.Minute, func(cur ipchecking.IPViewed, _ bool) (ipchecking.IPViewed, bool) {
					return ipchecking.IPViewed{Count: cur.Count + 1}, true
				})
				assert.NoError(t, err)
			}
		}()
	}

	wg.Wait()

	got, found, err := s.Get("1.2.3.4")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, goroutines*incrementsPerGoroutine, got.Count)
}
