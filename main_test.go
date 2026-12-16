package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPairs(t *testing.T) {
	value := strings.Repeat("x", 200)
	got, err := decodePairs(encodePairs(map[string]string{"key": value}))
	if err != nil || got["key"] != value {
		t.Fatal(got, err)
	}
	if _, err := decodePairs([]byte{1, 5, 'a'}); err == nil {
		t.Fatal("accepted truncated pair")
	}
}

func TestRecord(t *testing.T) {
	var b bytes.Buffer
	if err := writeRecord(&b, stdout, 1, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	r, err := readRecord(&b)
	if err != nil || r.id != 1 || r.kind != stdout || string(r.body) != "hello" {
		t.Fatal(r, err)
	}
}

func TestPing(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		for i := 0; i < 4; i++ {
			if _, e = readRecord(c); e != nil {
				done <- e
				return
			}
		}
		if e = writeRecord(c, stdout, 1, []byte("Content-Type: text/plain\r\n\r\npong")); e == nil {
			e = writeRecord(c, endRequest, 1, make([]byte, 8))
		}
		done <- e
	}()
	r, err := inspect("tcp", listener.Addr().String(), "ping", "/ping", time.Second)
	if err != nil || r.Body != "pong" {
		t.Fatal(r, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSafe(t *testing.T) {
	if strings.Contains(safe("a\x1b[31m"), "\x1b") {
		t.Fatal("escape survived")
	}
}
