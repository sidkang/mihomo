package socks4

import (
	"bytes"
	"errors"
	"testing"

	"github.com/metacubex/mihomo/component/auth"
)

func buildSocks4Req(userID string) []byte {
	req := []byte{
		Version, CmdConnect,
		0x01, 0xbb, // port 443
		1, 1, 1, 1, // 1.1.1.1
	}
	req = append(req, []byte(userID)...)
	req = append(req, 0x00)
	return req
}

func TestServerHandshakeWithOptions(t *testing.T) {
	authenticator := auth.NewAuthenticator([]auth.AuthUser{
		{User: "u1", Pass: ""},
	})

	// 1. Anonymous (userID == "") allowed when allowAnonymous == true.
	rw := bytes.NewBuffer(buildSocks4Req(""))
	_, _, user, err := ServerHandshakeWithOptions(rw, authenticator, true)
	if err != nil || user != "" {
		t.Fatalf("expected anonymous SOCKS4 ok, got user=%q err=%v", user, err)
	}
	if reply := rw.Bytes(); len(reply) != 8 || reply[1] != RequestGranted {
		t.Fatalf("expected RequestGranted (90), got %v", reply)
	}

	// 2. Anonymous (userID == "") rejected when allowAnonymous == false.
	rw = bytes.NewBuffer(buildSocks4Req(""))
	_, _, _, err = ServerHandshakeWithOptions(rw, authenticator, false)
	if !errors.Is(err, ErrRequestIdentdMismatched) {
		t.Fatalf("expected ErrRequestIdentdMismatched, got %v", err)
	}
	if reply := rw.Bytes(); len(reply) != 8 || reply[1] != RequestIdentdMismatched {
		t.Fatalf("expected RequestIdentdMismatched (93), got %v", reply)
	}

	// 3. Valid passwordless user ("u1") succeeds when allowAnonymous == true.
	rw = bytes.NewBuffer(buildSocks4Req("u1"))
	_, _, user, err = ServerHandshakeWithOptions(rw, authenticator, true)
	if err != nil || user != "u1" {
		t.Fatalf("expected u1 ok, got user=%q err=%v", user, err)
	}

	// 4. Invalid user ("typo") rejected with code 93 even when allowAnonymous == true.
	rw = bytes.NewBuffer(buildSocks4Req("typo"))
	_, _, _, err = ServerHandshakeWithOptions(rw, authenticator, true)
	if !errors.Is(err, ErrRequestIdentdMismatched) {
		t.Fatalf("expected ErrRequestIdentdMismatched for typo, got %v", err)
	}
	if reply := rw.Bytes(); len(reply) != 8 || reply[1] != RequestIdentdMismatched {
		t.Fatalf("expected RequestIdentdMismatched (93), got %v", reply)
	}
}
