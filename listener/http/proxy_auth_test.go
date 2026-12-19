package http

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
)

type captureTunnel struct {
	C.Tunnel
	tcpMetaCh chan *C.Metadata
}

func (t *captureTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	t.tcpMetaCh <- metadata
	_ = conn.Close()
}

func TestHTTPProxyPasswordlessAndAnonymousAuth(t *testing.T) {
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{
		{User: "relay-b", Pass: ""},
	}))

	runConnect := func(t *testing.T, allowAnon bool, authHeader string) (statusLine string, gotUser string, reachedTunnel bool) {
		t.Helper()
		client, server := net.Pipe()
		defer client.Close()

		tun := &captureTunnel{tcpMetaCh: make(chan *C.Metadata, 1)}
		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleConnWithOptions(server, tun, store, allowAnon, inbound.WithInName("http-test"))
		}()

		req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
		if authHeader != "" {
			req += fmt.Sprintf("Proxy-Authorization: %s\r\n", authHeader)
		}
		req += "\r\n"
		_, _ = client.Write([]byte(req))

		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(client).ReadString('\n')
		if err != nil {
			t.Fatalf("read response failed: %v", err)
		}
		statusLine = strings.TrimSpace(line)
		_ = client.Close()
		<-done

		select {
		case md := <-tun.tcpMetaCh:
			return statusLine, md.InUser, true
		default:
			return statusLine, "", false
		}
	}

	// 1. Passwordless Basic base64("relay-b:") -> 200 Connection established, InUser == "relay-b".
	credRelayB := "Basic " + base64.StdEncoding.EncodeToString([]byte("relay-b:"))
	status, user, ok := runConnect(t, true, credRelayB)
	if !strings.Contains(status, "200") || !ok || user != "relay-b" {
		t.Fatalf("expected 200 with user=relay-b, got status=%q ok=%v user=%q", status, ok, user)
	}

	// 2. Anonymous (no Proxy-Authorization) with allowAnonymous=true -> 200, InUser == "".
	status, user, ok = runConnect(t, true, "")
	if !strings.Contains(status, "200") || !ok || user != "" {
		t.Fatalf("expected 200 with anonymous user, got status=%q ok=%v user=%q", status, ok, user)
	}

	// 3. Anonymous with allowAnonymous=false -> 407 Proxy Authentication Required.
	status, _, ok = runConnect(t, false, "")
	if !strings.Contains(status, "407") || ok {
		t.Fatalf("expected 407 without tunnel entry, got status=%q ok=%v", status, ok)
	}

	// 4. Unknown user with allowAnonymous=true -> 403 Forbidden.
	credTypo := "Basic " + base64.StdEncoding.EncodeToString([]byte("typo:"))
	status, _, ok = runConnect(t, true, credTypo)
	if !strings.Contains(status, "403") || ok {
		t.Fatalf("expected 403 without tunnel entry, got status=%q ok=%v", status, ok)
	}

	// 5. Malformed / unsupported auth scheme (Bearer bad) under allowAnonymous=true -> 403 Forbidden.
	status, _, ok = runConnect(t, true, "Bearer bad")
	if !strings.Contains(status, "403") || ok {
		t.Fatalf("expected 403 on unsupported scheme under allowAnonymous=true, got status=%q ok=%v", status, ok)
	}

	// 6. Explicit empty/whitespace Proxy-Authorization header under allowAnonymous=true -> 403 Forbidden.
	status, _, ok = runConnect(t, true, "   ")
	if !strings.Contains(status, "403") || ok {
		t.Fatalf("expected 403 on explicit empty Proxy-Authorization under allowAnonymous=true, got status=%q ok=%v", status, ok)
	}
}

func TestHTTPListenerCloseRaceFree(t *testing.T) {
	tun := &captureTunnel{tcpMetaCh: make(chan *C.Metadata, 1)}
	l, err := NewWithConfig(LC.AuthServer{
		Enable:    true,
		Listen:    "127.0.0.1:0",
		AuthStore: authStore.Nil,
	}, inbound.NewListenConfig(), tun, inbound.WithInName("http-close-test"))
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

type httpEchoTunnel struct {
	C.Tunnel
	users chan string
}

func (t *httpEchoTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	t.users <- metadata.InUser
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			return
		}
	}
}

func TestHTTPProxyKeepAliveAuthRevalidation(t *testing.T) {
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{
		{User: "relay-b", Pass: ""},
	}))
	client, server := net.Pipe()
	defer client.Close()

	tun := &httpEchoTunnel{users: make(chan string, 4)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		HandleConnWithOptions(server, tun, store, true, inbound.WithInName("http-ka-test"))
	}()

	reader := bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))

	// Request 1: valid passwordless user with keep-alive -> 200 OK.
	credOK := "Basic " + base64.StdEncoding.EncodeToString([]byte("relay-b:"))
	req1 := fmt.Sprintf("GET http://example.com/1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: %s\r\n\r\n", credOK)
	if _, err := io.WriteString(client, req1); err != nil {
		t.Fatalf("write req1: %v", err)
	}
	status1, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status1, "200") {
		t.Fatalf("expected 200 on req1, got %q (err=%v)", status1, err)
	}
	// Drain headers + 2-byte body "ok".
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("drain req1 headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	body1 := make([]byte, 2)
	if _, err := io.ReadFull(reader, body1); err != nil || string(body1) != "ok" {
		t.Fatalf("expected body 'ok', got %q (err=%v)", string(body1), err)
	}
	if u := <-tun.users; u != "relay-b" {
		t.Fatalf("expected InUser=relay-b on req1, got %q", u)
	}

	// Request 2 on the SAME TCP connection with invalid user -> 403 Forbidden (must not reuse trusted=true).
	credBad := "Basic " + base64.StdEncoding.EncodeToString([]byte("typo:"))
	req2 := fmt.Sprintf("GET http://example.com/2 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: %s\r\n\r\n", credBad)
	if _, err := io.WriteString(client, req2); err != nil {
		t.Fatalf("write req2: %v", err)
	}
	status2, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status2, "403") {
		t.Fatalf("expected 403 on req2, got %q (err=%v)", status2, err)
	}

	_ = client.Close()
	<-done
}
