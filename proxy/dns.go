package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/mzz2017/gg/dialer"
	"golang.org/x/net/proxy"
)

const (
	dohURL         = "https://cloudflare-dns.com/dns-query"
	dnsContentType = "application/dns-message"
	maxDNSSize     = 65535
)

func isLoopbackDNS(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil || port != "53" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func newDoHClient(upstream proxy.Dialer) *http.Client {
	d := dialer.ContextDialer{Dialer: upstream}
	return &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext},
		Timeout:   DnsQueryTimeout,
	}
}

func (p *Proxy) exchangeDNS(target string, query []byte) ([]byte, error) {
	if isLoopbackDNS(target) {
		return p.exchangeDNSOverHTTPS(query)
	}

	conn, err := p.dialer.Dial("tcp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(DnsQueryTimeout)); err != nil {
		return nil, err
	}
	if err := writeDNSFrame(conn, query); err != nil {
		return nil, err
	}
	return readDNSFrame(conn)
}

func (p *Proxy) exchangeDNSOverHTTPS(query []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, dohURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dnsContentType)
	req.Header.Set("Accept", dnsContentType)
	resp, err := p.dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS over HTTPS returned %s", resp.Status)
	}
	msg, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSSize+1))
	if len(msg) > maxDNSSize {
		return nil, fmt.Errorf("DNS over HTTPS response exceeds %d bytes", maxDNSSize)
	}
	return msg, err
}

func (p *Proxy) relayTCPDNS(conn net.Conn) error {
	for {
		if err := conn.SetDeadline(time.Now().Add(DnsQueryTimeout)); err != nil {
			return err
		}
		query, err := readDNSFrame(conn)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		resp, err := p.exchangeDNSOverHTTPS(query)
		if err != nil {
			return err
		}
		if err := conn.SetWriteDeadline(time.Now().Add(DnsQueryTimeout)); err != nil {
			return err
		}
		if err := writeDNSFrame(conn, resp); err != nil {
			return err
		}
	}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeDNSFrame(w io.Writer, msg []byte) error {
	if len(msg) > maxDNSSize {
		return fmt.Errorf("DNS message exceeds %d bytes", maxDNSSize)
	}
	frame := make([]byte, len(msg)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(msg)))
	copy(frame[2:], msg)
	_, err := w.Write(frame)
	return err
}
