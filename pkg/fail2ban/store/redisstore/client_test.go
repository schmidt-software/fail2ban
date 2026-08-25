package redisstore

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRedis is a minimal, in-process RESP2 server used to test client/Store
// behavior without a real Redis instance. It supports just enough of PING,
// AUTH, SELECT, GET, and SET ... EX ... to exercise the client.
type fakeRedis struct {
	mu           sync.Mutex
	data         map[string]string
	wantPassword string
	closeAfterN  int // if > 0, close the connection after N commands
}

func newFakeRedis() *fakeRedis {
	return &fakeRedis{data: make(map[string]string)}
}

func (f *fakeRedis) listen(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go f.serve(conn)
		}
	}()

	return ln.Addr().String()
}

func (f *fakeRedis) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	r := bufio.NewReader(conn)
	n := 0

	for {
		args, err := readRequest(r)
		if err != nil {
			return
		}

		n++

		if f.closeAfterN > 0 && n > f.closeAfterN {
			return
		}

		if _, err := conn.Write(f.handle(args)); err != nil {
			return
		}
	}
}

func (f *fakeRedis) handle(args []string) []byte {
	if len(args) == 0 {
		return []byte("-ERR empty command\r\n")
	}

	switch strings.ToUpper(args[0]) {
	case "PING":
		return []byte("+PONG\r\n")
	case "AUTH":
		if len(args) != 2 || args[1] != f.wantPassword {
			return []byte("-ERR invalid password\r\n")
		}

		return []byte("+OK\r\n")
	case "SELECT":
		return []byte("+OK\r\n")
	case "GET":
		f.mu.Lock()
		defer f.mu.Unlock()

		v, ok := f.data[args[1]]
		if !ok {
			return []byte("$-1\r\n")
		}

		return []byte(fmt.Sprintf("$%d\r\n%s\r\n", len(v), v))
	case "SET":
		f.mu.Lock()
		defer f.mu.Unlock()

		f.data[args[1]] = args[2]

		return []byte("+OK\r\n")
	default:
		return []byte("-ERR unknown command\r\n")
	}
}

// readRequest parses one RESP2 request: an array of bulk strings, exactly
// what encodeCommand produces.
func readRequest(r *bufio.Reader) ([]string, error) {
	header, err := r.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read request header: %w", err)
	}

	header = strings.TrimRight(header, "\r\n")
	if len(header) == 0 || header[0] != '*' {
		return nil, fmt.Errorf("unexpected request header %q", header)
	}

	count, err := strconv.Atoi(header[1:])
	if err != nil {
		return nil, fmt.Errorf("parse request array length %q: %w", header, err)
	}

	args := make([]string, count)

	for i := range count {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read bulk header: %w", err)
		}

		lenLine = strings.TrimRight(lenLine, "\r\n")
		if len(lenLine) == 0 || lenLine[0] != '$' {
			return nil, fmt.Errorf("unexpected bulk header %q", lenLine)
		}

		n, err := strconv.Atoi(lenLine[1:])
		if err != nil {
			return nil, fmt.Errorf("parse bulk length %q: %w", lenLine, err)
		}

		buf := make([]byte, n+crlfLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("read bulk body: %w", err)
		}

		args[i] = string(buf[:n])
	}

	return args, nil
}

func TestClientPing(t *testing.T) {
	t.Parallel()

	addr := newFakeRedis().listen(t)
	c := newClient(addr, "", 0, time.Second, time.Second)

	require.NoError(t, c.ping())
}

func TestClientAuthAndSelect(t *testing.T) {
	t.Parallel()

	fr := newFakeRedis()
	fr.wantPassword = "secret"
	addr := fr.listen(t)

	c := newClient(addr, "secret", 3, time.Second, time.Second)
	require.NoError(t, c.ping())
}

func TestClientAuthFailure(t *testing.T) {
	t.Parallel()

	fr := newFakeRedis()
	fr.wantPassword = "secret"
	addr := fr.listen(t)

	c := newClient(addr, "wrong", 0, time.Second, time.Second)
	require.Error(t, c.ping())
}

func TestClientGetSet(t *testing.T) {
	t.Parallel()

	addr := newFakeRedis().listen(t)
	c := newClient(addr, "", 0, time.Second, time.Second)

	_, found, err := c.get("missing")
	require.NoError(t, err)
	assert.False(t, found)

	require.NoError(t, c.setEX("k", "v", 30*time.Second))

	v, found, err := c.get("k")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "v", v)
}

func TestClientReconnectsAfterConnectionDrop(t *testing.T) {
	t.Parallel()

	fr := newFakeRedis()
	fr.closeAfterN = 1 // server closes the connection after the first reply
	addr := fr.listen(t)

	c := newClient(addr, "", 0, time.Second, time.Second)
	require.NoError(t, c.ping())

	// The next call observes the dropped connection (a read/write error),
	// closes it, and a subsequent call must successfully redial.
	_ = c.ping()

	fr2 := newFakeRedis()
	c.addr = fr2.listen(t)
	require.NoError(t, c.ping())
}
