package panelapi

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOpenStreamGETRedirectAndChunked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rd := bufio.NewReader(c)
				line, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				for {
					h, err := rd.ReadString('\n')
					if err != nil || h == "\r\n" {
						break
					}
				}
				parts := strings.Fields(line)
				if len(parts) < 2 {
					return
				}
				switch parts[1] {
				case "/redirect":
					fmt.Fprintf(c, "HTTP/1.1 302 Found\r\nLocation: http://%s/chunked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", addr)
				case "/chunked":
					body := "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%s", body)
				case "/truncated":
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort")
				case "/loop":
					fmt.Fprintf(c, "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				default:
					fmt.Fprintf(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rc, err := OpenStreamGET(ctx, "http://"+addr+"/redirect", "test-agent")
	if err != nil {
		t.Fatalf("OpenStreamGET redirect: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != "hello world" {
		t.Fatalf("unexpected chunked body: %q err=%v", string(got), err)
	}

	rc2, err := OpenStreamGET(ctx, "http://"+addr+"/truncated", "test-agent")
	if err != nil {
		t.Fatalf("OpenStreamGET truncated: %v", err)
	}
	_, err = io.ReadAll(rc2)
	_ = rc2.Close()
	if err == nil {
		t.Fatal("expected unexpected EOF on truncated Content-Length body")
	}

	if _, err := OpenStreamGET(ctx, "http://"+addr+"/loop", "test-agent"); err == nil {
		t.Fatal("expected redirect loop error")
	}
}
