package proxy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mzz2017/gg/dialer"
	"golang.org/x/net/dns/dnsmessage"
)

type dnsTestDialer func(string, string) (net.Conn, error)

func (d dnsTestDialer) Dial(network, addr string) (net.Conn, error) {
	return d(network, addr)
}

func TestDNSOverSOCKSUsesTCP(t *testing.T) {
	const resolver = "1.1.1.1:53"
	name, err := dnsmessage.NewName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	query := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassINET,
		}},
	}
	request, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serverErr := make(chan error, 1)
	go func() {
		defer server.Close()
		frame := make([]byte, len(request)+2)
		_, err := io.ReadFull(server, frame)
		if err == nil && (int(binary.BigEndian.Uint16(frame)) != len(request) || !bytes.Equal(frame[2:], request)) {
			err = fmt.Errorf("unexpected DNS request: %x", frame)
		}
		if err == nil {
			frame[4] |= 0x80 // Set the DNS response bit.
			_, err = server.Write(frame)
		}
		serverErr <- err
	}()

	d := dnsTestDialer(func(network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != resolver {
			return nil, fmt.Errorf("unexpected SOCKS target: %s %s", network, addr)
		}
		return client, nil
	})
	p := Proxy{dialer: dialer.NewDialer(d, false, "", "socks5h", "")}
	if !p.RemoteDNS() {
		t.Fatal("socks5h should use remote DNS even with UDP disabled")
	}
	response, err := p.exchangeDNS(resolver, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(response); err != nil {
		t.Fatal(err)
	}
	if !reply.Response || reply.ID != query.ID {
		t.Fatalf("unexpected DNS response: %+v", reply.Header)
	}
}
