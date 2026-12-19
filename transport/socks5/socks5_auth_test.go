package socks5

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/auth"
)

type pipeConnWithAddrs struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c pipeConnWithAddrs) LocalAddr() net.Addr  { return c.local }
func (c pipeConnWithAddrs) RemoteAddr() net.Addr { return c.remote }

func newSocks5TestPair() (client net.Conn, server net.Conn) {
	c, s := net.Pipe()
	return c, pipeConnWithAddrs{
		Conn:   s,
		local:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080},
		remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321},
	}
}

func buildUserPassFrame(user, pass string) []byte {
	b := []byte{1, byte(len(user))}
	b = append(b, []byte(user)...)
	b = append(b, byte(len(pass)))
	b = append(b, []byte(pass)...)
	return b
}

func TestServerHandshakeWithOptionsPasswordlessAndAnonymous(t *testing.T) {
	authenticator := auth.NewAuthenticator([]auth.AuthUser{
		{User: "relay-b", Pass: ""},
		{User: "secret", Pass: "pw123"},
	})

	t.Run("passwordless_user_plen_zero", func(t *testing.T) {
		client, server := newSocks5TestPair()
		defer client.Close()
		defer server.Close()

		done := make(chan struct{})
		var gotUser string
		var gotCmd Command
		var gotErr error
		go func() {
			defer close(done)
			_, gotCmd, gotUser, gotErr = ServerHandshakeWithOptions(server, authenticator, true, nil)
		}()

		_, _ = client.Write([]byte{5, 2, 0, 2})
		resp := make([]byte, 2)
		if _, err := io.ReadFull(client, resp); err != nil || !bytes.Equal(resp, []byte{5, 2}) {
			t.Fatalf("expected {5,2}, got %v (err=%v)", resp, err)
		}
		_, _ = client.Write(buildUserPassFrame("relay-b", ""))
		if _, err := io.ReadFull(client, resp); err != nil || !bytes.Equal(resp, []byte{1, 0}) {
			t.Fatalf("expected {1,0}, got %v (err=%v)", resp, err)
		}
		// CONNECT 1.1.1.1:443
		_, _ = client.Write([]byte{5, CmdConnect, 0, AtypIPv4, 1, 1, 1, 1, 0x01, 0xbb})
		reply := make([]byte, 10)
		if _, err := io.ReadFull(client, reply); err != nil || reply[1] != 0 {
			t.Fatalf("expected success reply, got %v (err=%v)", reply, err)
		}
		<-done
		if gotErr != nil || gotUser != "relay-b" || gotCmd != CmdConnect {
			t.Fatalf("unexpected result: user=%q cmd=%d err=%v", gotUser, gotCmd, gotErr)
		}
	})

	t.Run("anonymous_no_auth_allowed", func(t *testing.T) {
		client, server := newSocks5TestPair()
		defer client.Close()
		defer server.Close()

		done := make(chan struct{})
		var gotUser string
		var gotErr error
		go func() {
			defer close(done)
			_, _, gotUser, gotErr = ServerHandshakeWithOptions(server, authenticator, true, nil)
		}()

		_, _ = client.Write([]byte{5, 1, 0})
		resp := make([]byte, 2)
		if _, err := io.ReadFull(client, resp); err != nil || !bytes.Equal(resp, []byte{5, 0}) {
			t.Fatalf("expected {5,0}, got %v (err=%v)", resp, err)
		}
		_, _ = client.Write([]byte{5, CmdConnect, 0, AtypIPv4, 1, 1, 1, 1, 0x00, 0x50})
		reply := make([]byte, 10)
		if _, err := io.ReadFull(client, reply); err != nil || reply[1] != 0 {
			t.Fatalf("expected success reply, got %v (err=%v)", reply, err)
		}
		<-done
		if gotErr != nil || gotUser != "" {
			t.Fatalf("expected anonymous user \"\", got user=%q err=%v", gotUser, gotErr)
		}
	})

	t.Run("anonymous_no_auth_denied_when_disabled", func(t *testing.T) {
		client, server := newSocks5TestPair()
		defer client.Close()
		defer server.Close()

		done := make(chan struct{})
		var gotErr error
		go func() {
			defer close(done)
			_, _, _, gotErr = ServerHandshakeWithOptions(server, authenticator, false, nil)
		}()

		_, _ = client.Write([]byte{5, 1, 0})
		resp := make([]byte, 2)
		if _, err := io.ReadFull(client, resp); err != nil || !bytes.Equal(resp, []byte{5, 0xff}) {
			t.Fatalf("expected {5,0xff}, got %v (err=%v)", resp, err)
		}
		<-done
		if !errors.Is(gotErr, ErrAuth) {
			t.Fatalf("expected ErrAuth, got %v", gotErr)
		}
	})

	t.Run("unknown_user_rejected", func(t *testing.T) {
		client, server := newSocks5TestPair()
		defer client.Close()
		defer server.Close()

		done := make(chan struct{})
		var gotErr error
		go func() {
			defer close(done)
			_, _, _, gotErr = ServerHandshakeWithOptions(server, authenticator, true, nil)
		}()

		_, _ = client.Write([]byte{5, 1, 2})
		resp := make([]byte, 2)
		_, _ = io.ReadFull(client, resp)
		_, _ = client.Write(buildUserPassFrame("typo", ""))
		if _, err := io.ReadFull(client, resp); err != nil || !bytes.Equal(resp, []byte{1, 1}) {
			t.Fatalf("expected {1,1}, got %v (err=%v)", resp, err)
		}
		<-done
		if !errors.Is(gotErr, ErrAuth) {
			t.Fatalf("expected ErrAuth, got %v", gotErr)
		}
	})

	t.Run("wrong_password_rejected", func(t *testing.T) {
		client, server := newSocks5TestPair()
		defer client.Close()
		defer server.Close()

		done := make(chan struct{})
		var gotErr error
		go func() {
			defer close(done)
			_, _, _, gotErr = ServerHandshakeWithOptions(server, authenticator, true, nil)
		}()

		_, _ = client.Write([]byte{5, 1, 2})
		resp := make([]byte, 2)
		_, _ = io.ReadFull(client, resp)
		_, _ = client.Write(buildUserPassFrame("relay-b", "wrong"))
		if _, err := io.ReadFull(client, resp); err != nil || !bytes.Equal(resp, []byte{1, 1}) {
			t.Fatalf("expected {1,1}, got %v (err=%v)", resp, err)
		}
		<-done
		if !errors.Is(gotErr, ErrAuth) {
			t.Fatalf("expected ErrAuth, got %v", gotErr)
		}
	})

	t.Run("udp_associate_disabled_returns_cmd_not_supported", func(t *testing.T) {
		client, server := newSocks5TestPair()
		defer client.Close()
		defer server.Close()

		done := make(chan struct{})
		var gotErr error
		go func() {
			defer close(done)
			_, _, _, gotErr = ServerHandshakeWithOptions(server, authenticator, true, func(user string) (net.Addr, error) {
				return nil, ErrCommandNotSupported
			})
		}()

		_, _ = client.Write([]byte{5, 1, 0})
		resp := make([]byte, 2)
		_, _ = io.ReadFull(client, resp)
		_, _ = client.Write([]byte{5, CmdUDPAssociate, 0, AtypIPv4, 0, 0, 0, 0, 0, 0})
		reply := make([]byte, 10)
		if _, err := io.ReadFull(client, reply); err != nil || reply[1] != byte(ErrCommandNotSupported) {
			t.Fatalf("expected REP=7, got %v (err=%v)", reply, err)
		}
		<-done
		if !errors.Is(gotErr, ErrCommandNotSupported) {
			t.Fatalf("expected ErrCommandNotSupported, got %v", gotErr)
		}
	})
}
