// Package fail2ban provides a fail2ban implementation.
package fail2ban

import (
	"time"

	"github.com/tomMoulard/fail2ban/pkg/fail2ban/store"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban/store/memory"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
	"github.com/tomMoulard/fail2ban/pkg/logger"
	"github.com/tomMoulard/fail2ban/pkg/rules"
	utime "github.com/tomMoulard/fail2ban/pkg/utils/time"
)

// ttlMargin is added on top of Bantime+Findtime when computing how long a
// store entry may be kept around, as a safety margin against clock skew
// between the plugin and an external store.
const ttlMargin = 30 * time.Second

// Fail2Ban is a fail2ban implementation.
type Fail2Ban struct {
	rules     rules.RulesTransformed
	store     store.Store
	allowList ipchecking.NetIPs
	ttl       time.Duration
}

// New creates a new Fail2Ban backed by an in-memory store.
func New(rules rules.RulesTransformed, allowList ipchecking.NetIPs) *Fail2Ban {
	return NewWithStore(rules, allowList, memory.New())
}

// NewWithStore creates a new Fail2Ban backed by the given store.
func NewWithStore(r rules.RulesTransformed, allowList ipchecking.NetIPs, s store.Store) *Fail2Ban {
	return &Fail2Ban{
		rules:     r,
		store:     s,
		allowList: allowList,
		ttl:       r.Bantime + r.Findtime + ttlMargin,
	}
}

// decideShouldAllow mirrors ShouldAllow's algorithm as a pure function of
// the current state, so it can be tested and reasoned about independently
// of any store.
func decideShouldAllow(now time.Time, r rules.RulesTransformed, cur ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool) {
	if !found {
		return ipchecking.IPViewed{Viewed: now, Count: 1}, true
	}

	if cur.Denied {
		if now.Before(cur.Viewed.Add(r.Bantime)) {
			return ipchecking.IPViewed{Viewed: cur.Viewed, Count: cur.Count + 1, Denied: true}, false
		}

		return ipchecking.IPViewed{Viewed: now, Count: 1, Denied: false}, true
	}

	if now.Before(cur.Viewed.Add(r.Findtime)) {
		if cur.Count+1 >= r.MaxRetry {
			return ipchecking.IPViewed{Viewed: now, Count: cur.Count + 1, Denied: true}, false
		}

		return ipchecking.IPViewed{Viewed: cur.Viewed, Count: cur.Count + 1, Denied: false}, true
	}

	return ipchecking.IPViewed{Viewed: now, Count: 1, Denied: false}, true
}

// decideIsNotBanned mirrors IsNotBanned's algorithm as a pure function of the
// current state. The returned write flag is false for the "not denied"
// branch, matching the original behavior of not touching the map on that path.
func decideIsNotBanned(now time.Time, r rules.RulesTransformed, cur ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool, bool) {
	if !found {
		return ipchecking.IPViewed{Viewed: now, Count: 0}, true, true
	}

	if cur.Denied {
		if now.Before(cur.Viewed.Add(r.Bantime)) {
			return ipchecking.IPViewed{Viewed: cur.Viewed, Count: cur.Count + 1, Denied: true}, true, false
		}

		return ipchecking.IPViewed{Viewed: now, Count: 1, Denied: false}, true, true
	}

	return ipchecking.IPViewed{}, false, true
}

// ShouldAllow check if the request should be allowed.
// Called when a request was DENIED - increments the denied counter.
func (u *Fail2Ban) ShouldAllow(remoteIP string) bool {
	if u.allowList != nil && u.allowList.Contains(remoteIP) {
		return true
	}

	now := utime.Now()

	var allowed bool

	_, _, err := u.store.Update(remoteIP, u.ttl, func(cur ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool) {
		next, ok := decideShouldAllow(now, u.rules, cur, found)
		allowed = ok

		return next, true
	})
	if err != nil {
		logger.Error("Plugin: FailToBan: store error in ShouldAllow, failing open", logger.WithErr(err.Error()))

		return true
	}

	return allowed
}

// IsNotBanned Non-incrementing check to see if an IP is already banned.
func (u *Fail2Ban) IsNotBanned(remoteIP string) bool {
	if u.allowList != nil && u.allowList.Contains(remoteIP) {
		return true
	}

	now := utime.Now()

	var notBanned bool

	_, _, err := u.store.Update(remoteIP, u.ttl, func(cur ipchecking.IPViewed, found bool) (ipchecking.IPViewed, bool) {
		next, write, ok := decideIsNotBanned(now, u.rules, cur, found)
		notBanned = ok

		return next, write
	})
	if err != nil {
		logger.Error("Plugin: FailToBan: store error in IsNotBanned, failing open", logger.WithErr(err.Error()))

		return true
	}

	return notBanned
}

// Ban unconditionally marks remoteIP as denied. Used by URL-based deny
// rules, which bypass the counting logic of ShouldAllow/IsNotBanned.
func (u *Fail2Ban) Ban(remoteIP string) {
	now := utime.Now()

	_, _, err := u.store.Update(remoteIP, u.ttl, func(cur ipchecking.IPViewed, _ bool) (ipchecking.IPViewed, bool) {
		return ipchecking.IPViewed{Viewed: now, Count: cur.Count + 1, Denied: true}, true
	})
	if err != nil {
		logger.Error("Plugin: FailToBan: store error in Ban, failing open", logger.WithErr(err.Error()))
	}
}

// Get returns the currently recorded state for remoteIP, if any. Intended
// for diagnostics and tests.
func (u *Fail2Ban) Get(remoteIP string) (ipchecking.IPViewed, bool) {
	v, found, err := u.store.Get(remoteIP)
	if err != nil {
		return ipchecking.IPViewed{}, false
	}

	return v, found
}

// Seed replaces the store's tracked state. Test/diagnostic use only; only
// has an effect on stores that support it (currently the in-memory store).
func (u *Fail2Ban) Seed(state map[string]ipchecking.IPViewed) {
	if s, ok := u.store.(interface {
		Seed(state map[string]ipchecking.IPViewed)
	}); ok {
		s.Seed(state)
	}
}

// Len reports the number of tracked IPs. Test/diagnostic use only; returns
// -1 for stores that don't support it.
func (u *Fail2Ban) Len() int {
	if l, ok := u.store.(interface{ Len() int }); ok {
		return l.Len()
	}

	return -1
}
