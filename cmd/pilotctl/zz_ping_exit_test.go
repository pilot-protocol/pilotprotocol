// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pilot-protocol/common/ipcutil"
)

// pingFailDaemon answers Handshake trusted and Dial refused, so every ping
// attempt fails immediately, and records how the IPC socket ends.
type pingFailDaemon struct {
	path   string
	ln     net.Listener
	eof    chan error
	closed sync.Once
}

func newPingFailDaemon(t *testing.T) *pingFailDaemon {
	t.Helper()
	path := shortSock(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	p := &pingFailDaemon{path: path, ln: ln, eof: make(chan error, 1)}
	go p.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *pingFailDaemon) serve() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func (p *pingFailDaemon) handle(conn net.Conn) {
	defer conn.Close()
	for {
		msg, err := ipcutil.Read(conn)
		if err != nil {
			p.closed.Do(func() {
				if errors.Is(err, io.EOF) {
					p.eof <- nil
				} else {
					p.eof <- err
				}
			})
			return
		}
		if len(msg) == 0 {
			continue
		}
		var reply []byte
		switch msg[0] {
		case tdCmdHandshake:
			body := []byte(`{"trusted":true}`)
			reply = append([]byte{tdCmdHandshakeOK}, body...)
		case tdCmdDial:
			reply = append([]byte{tdCmdError, 0, 1}, []byte("refused")...)
		case tdCmdInfo:
			reply = append([]byte{tdCmdInfoOK}, []byte(`{}`)...)
		case tdCmdClose:
			reply = []byte{tdCmdCloseOK, 0, 0, 0, 0}
		default:
			continue
		}
		if err := ipcutil.Write(conn, reply); err != nil {
			return
		}
	}
}

// TestCmdPingAllFailedReturnsExitCodeAndClosesCleanly: the all-attempts-
// failed path used to call os.Exit(1) inside cmdPing, skipping the deferred
// d.Close() so the driver's IPC socket was torn down by process exit. It
// returns the exit code now, so the deferred close runs before main exits.
func TestCmdPingAllFailedReturnsExitCodeAndClosesCleanly(t *testing.T) {
	p := newPingFailDaemon(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PILOT_SOCKET", p.path)
	t.Setenv("PILOT_REGISTRY", "127.0.0.1:1")

	var code int
	withJSON(func() {
		code = cmdPing([]string{"0:0000.0000.002A", "--count", "1", "--timeout", "5s"})
	})
	if code != 1 {
		t.Fatalf("cmdPing returned %d, want 1 (all attempts failed)", code)
	}
	select {
	case err := <-p.eof:
		if err != nil {
			t.Fatalf("pilotctl closed the IPC socket with an error: %v (want clean EOF)", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the driver's deferred close never closed the IPC socket before cmdPing returned")
	}
}
