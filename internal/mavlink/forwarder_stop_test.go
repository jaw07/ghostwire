package mavlink

import (
	"net"
	"testing"
	"time"
)

// Removing a TCP link must not wait for idle client connections to go away.
func TestRemoveLinkWithActiveTCPConn(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			defer c.Close() // hold it open, idle
		}
	}()

	f := NewForwarder()
	if err := f.CreateLink(LinkConfig{Name: "l", Protocol: "tcp", ListenAddr: "127.0.0.1:0", TargetAddr: target.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("tcp", f.List()[0].ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Wait until the forwarder has the connection.
	deadline := time.Now().Add(2 * time.Second)
	for f.List()[0].ActiveConns == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	done := make(chan error, 1)
	go func() { done <- f.RemoveLink("l") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RemoveLink hung with an idle TCP connection open")
	}

	// The client side must observe the close.
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Error("client connection still open after the link was removed")
	}
}

// A UDP link whose target cannot be resolved is an error, not a dead link.
func TestCreateUDPLinkBadTarget(t *testing.T) {
	f := NewForwarder()
	err := f.CreateLink(LinkConfig{Name: "l", Protocol: "udp", ListenAddr: "127.0.0.1:0", TargetAddr: "no-such-host.invalid:14550"})
	if err == nil {
		t.Fatal("expected an error for an unresolvable UDP target")
	}
	if n := len(f.List()); n != 0 {
		t.Errorf("failed link was registered (%d links)", n)
	}
}
