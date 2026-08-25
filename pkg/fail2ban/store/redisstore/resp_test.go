package redisstore

import (
	"bufio"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncodeCommand(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "PING",
			args: []string{"PING"},
			want: "*1\r\n$4\r\nPING\r\n",
		},
		{
			name: "GET",
			args: []string{"GET", "fail2ban:default:1.2.3.4"},
			want: "*2\r\n$3\r\nGET\r\n$24\r\nfail2ban:default:1.2.3.4\r\n",
		},
		{
			name: "SET EX",
			args: []string{"SET", "k", "v", "EX", "60"},
			want: "*5\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n$2\r\nEX\r\n$2\r\n60\r\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, test.want, string(encodeCommand(test.args...)))
		})
	}
}

// oneByteReader forces the bufio.Reader on top of it to see fragmented
// delivery, so readReply/io.ReadFull can't assume one Read() returns a
// full message.
type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}

	p[0] = r.data[r.pos]
	r.pos++

	return 1, nil
}

func TestReadReply(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		want    reply
		wantErr bool
	}{
		{
			name: "simple string",
			raw:  "+OK\r\n",
			want: reply{Type: replySimpleString, Str: "OK"},
		},
		{
			name: "error",
			raw:  "-ERR something bad\r\n",
			want: reply{Type: replyError, Str: "ERR something bad"},
		},
		{
			name: "integer",
			raw:  ":1\r\n",
			want: reply{Type: replyInteger, Int: 1},
		},
		{
			name: "bulk string",
			raw:  "$5\r\nhello\r\n",
			want: reply{Type: replyBulkString, Str: "hello"},
		},
		{
			name: "nil bulk string",
			raw:  "$-1\r\n",
			want: reply{Type: replyBulkString, Nil: true},
		},
		{
			name: "empty bulk string",
			raw:  "$0\r\n\r\n",
			want: reply{Type: replyBulkString, Str: ""},
		},
		{
			name:    "unsupported type",
			raw:     "*1\r\n",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := readReply(bufio.NewReader(&oneByteReader{data: []byte(test.raw)}))
			if test.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestReadReplyMultipleInSequence(t *testing.T) {
	t.Parallel()

	r := bufio.NewReader(&oneByteReader{data: []byte("+OK\r\n:42\r\n$3\r\nfoo\r\n")})

	rep1, err := readReply(r)
	require.NoError(t, err)
	assert.Equal(t, reply{Type: replySimpleString, Str: "OK"}, rep1)

	rep2, err := readReply(r)
	require.NoError(t, err)
	assert.Equal(t, reply{Type: replyInteger, Int: 42}, rep2)

	rep3, err := readReply(r)
	require.NoError(t, err)
	assert.Equal(t, reply{Type: replyBulkString, Str: "foo"}, rep3)
}
