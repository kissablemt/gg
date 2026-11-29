package socks

import "testing"

func TestSocks5hURL(t *testing.T) {
	const link = "socks5h://127.0.0.1:1080"

	s, err := ParseSocksURL(link)
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol != "socks5h" {
		t.Fatalf("unexpected protocol: %q", s.Protocol)
	}
	if !s.UDP {
		t.Fatal("socks5h should keep SOCKS5 UDP support")
	}

	d, err := s.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	if d.Protocol() != "socks5h" || d.Link() != link {
		t.Fatalf("unexpected dialer metadata: protocol=%q link=%q", d.Protocol(), d.Link())
	}
}
