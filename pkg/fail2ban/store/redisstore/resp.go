package redisstore

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// crlfLen is the length of a trailing "\r\n" terminator on a RESP bulk string body.
const crlfLen = 2

// replyType identifies which of the RESP2 reply types a Reply holds.
type replyType int

const (
	replySimpleString replyType = iota
	replyError
	replyInteger
	replyBulkString
)

// reply is a parsed RESP2 server reply. Only the fields relevant to Type
// are meaningful: Str for simpleString/error/bulkString, Int for integer,
// Nil for a bulk-string nil reply ("$-1").
type reply struct {
	Type replyType
	Str  string
	Int  int64
	Nil  bool
}

// encodeCommand encodes args as a RESP2 request: an array of bulk strings.
func encodeCommand(args ...string) []byte {
	var b strings.Builder

	b.WriteString("*")
	b.WriteString(strconv.Itoa(len(args)))
	b.WriteString("\r\n")

	for _, a := range args {
		b.WriteString("$")
		b.WriteString(strconv.Itoa(len(a)))
		b.WriteString("\r\n")
		b.WriteString(a)
		b.WriteString("\r\n")
	}

	return []byte(b.String())
}

// readReply reads and parses exactly one RESP2 reply from r.
func readReply(r *bufio.Reader) (reply, error) {
	line, err := readLine(r)
	if err != nil {
		return reply{}, fmt.Errorf("redisstore: failed to read reply line: %w", err)
	}

	if len(line) == 0 {
		return reply{}, errors.New("redisstore: empty reply line")
	}

	switch line[0] {
	case '+':
		return reply{Type: replySimpleString, Str: line[1:]}, nil
	case '-':
		return reply{Type: replyError, Str: line[1:]}, nil
	case ':':
		n, err := strconv.ParseInt(line[1:], 10, 64)
		if err != nil {
			return reply{}, fmt.Errorf("redisstore: invalid integer reply %q: %w", line, err)
		}

		return reply{Type: replyInteger, Int: n}, nil
	case '$':
		return readBulkString(r, line)
	default:
		return reply{}, fmt.Errorf("redisstore: unsupported reply type in %q", line)
	}
}

func readBulkString(r *bufio.Reader, line string) (reply, error) {
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return reply{}, fmt.Errorf("redisstore: invalid bulk string length %q: %w", line, err)
	}

	if n < 0 {
		return reply{Type: replyBulkString, Nil: true}, nil
	}

	buf := make([]byte, n+crlfLen)

	if _, err := io.ReadFull(r, buf); err != nil {
		return reply{}, fmt.Errorf("redisstore: failed to read bulk string body: %w", err)
	}

	return reply{Type: replyBulkString, Str: string(buf[:n])}, nil
}

// readLine reads one CRLF-terminated line and returns it without the CRLF.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("redisstore: failed to read line: %w", err)
	}

	return strings.TrimRight(line, "\r\n"), nil
}
