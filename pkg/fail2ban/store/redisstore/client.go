package redisstore

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// client is a minimal RESP2 client speaking only the subset of the Redis
// protocol needed by Store: PING, an optional AUTH/SELECT handshake, GET and
// SET ... EX .... It intentionally holds a single connection (no pooling)
// and serializes all round trips through mu, since RESP is strictly
// request/response per connection.
type client struct {
	mu          sync.Mutex
	conn        net.Conn
	r           *bufio.Reader
	addr        string
	password    string
	db          int
	dialTimeout time.Duration
	timeout     time.Duration
}

func newClient(addr, password string, db int, dialTimeout, timeout time.Duration) *client {
	return &client{
		addr:        addr,
		password:    password,
		db:          db,
		dialTimeout: dialTimeout,
		timeout:     timeout,
	}
}

// do sends a command and returns its parsed reply. On any connection,
// write, or protocol error the underlying connection is closed so the next
// call redials (and re-runs the handshake) from scratch.
func (c *client) do(args ...string) (reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureConnLocked(); err != nil {
		return reply{}, err
	}

	rep, err := c.sendLocked(args...)
	if err != nil {
		c.closeLocked()

		return reply{}, err
	}

	if rep.Type == replyError {
		return reply{}, fmt.Errorf("redisstore: server error: %s", rep.Str)
	}

	return rep, nil
}

func (c *client) ensureConnLocked() error {
	if c.conn != nil {
		return nil
	}

	conn, err := net.DialTimeout("tcp", c.addr, c.dialTimeout)
	if err != nil {
		return fmt.Errorf("redisstore: failed to connect to %s: %w", c.addr, err)
	}

	c.conn = conn
	c.r = bufio.NewReader(conn)

	if err := c.handshakeLocked(); err != nil {
		c.closeLocked()

		return err
	}

	return nil
}

func (c *client) handshakeLocked() error {
	if c.password != "" {
		rep, err := c.sendLocked("AUTH", c.password)
		if err != nil {
			return fmt.Errorf("redisstore: AUTH failed: %w", err)
		}

		if rep.Type == replyError {
			return fmt.Errorf("redisstore: AUTH failed: %s", rep.Str)
		}
	}

	if c.db != 0 {
		rep, err := c.sendLocked("SELECT", strconv.Itoa(c.db))
		if err != nil {
			return fmt.Errorf("redisstore: SELECT failed: %w", err)
		}

		if rep.Type == replyError {
			return fmt.Errorf("redisstore: SELECT failed: %s", rep.Str)
		}
	}

	return nil
}

// sendLocked writes one command and reads back one reply. Caller must hold mu.
func (c *client) sendLocked(args ...string) (reply, error) {
	if c.timeout > 0 {
		if err := c.conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
			return reply{}, fmt.Errorf("redisstore: failed to set deadline: %w", err)
		}
	}

	if _, err := c.conn.Write(encodeCommand(args...)); err != nil {
		return reply{}, fmt.Errorf("redisstore: write failed: %w", err)
	}

	rep, err := readReply(c.r)
	if err != nil {
		return reply{}, fmt.Errorf("redisstore: read failed: %w", err)
	}

	return rep, nil
}

func (c *client) closeLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.r = nil
	}
}

func (c *client) ping() error {
	_, err := c.do("PING")

	return err
}

// get returns the value at key. found is false when the key doesn't exist.
func (c *client) get(key string) (string, bool, error) {
	rep, err := c.do("GET", key)
	if err != nil {
		return "", false, err
	}

	if rep.Nil {
		return "", false, nil
	}

	return rep.Str, true, nil
}

// setEX sets key to value with a TTL in whole seconds, rounded up, minimum 1.
func (c *client) setEX(key, value string, ttl time.Duration) error {
	seconds := int64((ttl + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}

	_, err := c.do("SET", key, value, "EX", strconv.FormatInt(seconds, 10))

	return err
}

func (c *client) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closeLocked()

	return nil
}
