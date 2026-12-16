package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	version         = "1.0.0"
	beginRequest    = 1
	endRequest      = 3
	params          = 4
	stdin           = 5
	stdout          = 6
	stderr          = 7
	getValues       = 9
	getValuesResult = 10
	maxResponse     = 1 << 20
)

type record struct {
	kind byte
	id   uint16
	body []byte
}

func writeRecord(w io.Writer, kind byte, id uint16, body []byte) error {
	if len(body) > 65535 {
		return errors.New("record too large")
	}
	header := []byte{1, kind, byte(id >> 8), byte(id), byte(len(body) >> 8), byte(len(body)), 0, 0}
	for _, part := range [][]byte{header, body} {
		n, err := w.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readRecord(r io.Reader) (record, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return record{}, err
	}
	if h[0] != 1 {
		return record{}, errors.New("unsupported FastCGI version")
	}
	b := make([]byte, int(binary.BigEndian.Uint16(h[4:6]))+int(h[6]))
	if _, err := io.ReadFull(r, b); err != nil {
		return record{}, err
	}
	return record{h[1], binary.BigEndian.Uint16(h[2:4]), b[:len(b)-int(h[6])]}, nil
}

func appendLength(b []byte, n int) []byte {
	if n < 128 {
		return append(b, byte(n))
	}
	return binary.BigEndian.AppendUint32(b, uint32(n)|0x80000000)
}

func encodePairs(values map[string]string) []byte {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b []byte
	for _, k := range keys {
		v := values[k]
		b = appendLength(b, len(k))
		b = appendLength(b, len(v))
		b = append(b, k...)
		b = append(b, v...)
	}
	return b
}

func readLength(b *[]byte) (int, error) {
	if len(*b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if (*b)[0]&128 == 0 {
		n := int((*b)[0])
		*b = (*b)[1:]
		return n, nil
	}
	if len(*b) < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint32(*b) & 0x7fffffff)
	*b = (*b)[4:]
	return n, nil
}

func decodePairs(b []byte) (map[string]string, error) {
	result := map[string]string{}
	for len(b) > 0 {
		n, e := readLength(&b)
		if e != nil {
			return nil, e
		}
		v, e := readLength(&b)
		if e != nil {
			return nil, e
		}
		if n > len(b) || v > len(b)-n {
			return nil, io.ErrUnexpectedEOF
		}
		result[string(b[:n])] = string(b[n : n+v])
		b = b[n+v:]
	}
	return result, nil
}

type report struct {
	Endpoint       string              `json:"endpoint"`
	Operation      string              `json:"operation"`
	LatencyMS      float64             `json:"latency_ms"`
	Capabilities   map[string]string   `json:"capabilities,omitempty"`
	Headers        map[string][]string `json:"headers,omitempty"`
	Body           string              `json:"body,omitempty"`
	Stderr         string              `json:"stderr,omitempty"`
	AppStatus      uint32              `json:"app_status"`
	ProtocolStatus byte                `json:"protocol_status"`
	Error          string              `json:"error,omitempty"`
}

func inspect(network, address, operation, path string, timeout time.Duration) (out report, err error) {
	out.Endpoint = address
	out.Operation = operation
	start := time.Now()
	defer func() { out.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond) }()
	conn, err := net.DialTimeout(network, address, timeout)
	if err != nil {
		return out, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(start.Add(timeout)); err != nil {
		return out, err
	}
	if operation == "probe" {
		err = writeRecord(conn, getValues, 0, encodePairs(map[string]string{"FCGI_MAX_CONNS": "", "FCGI_MAX_REQS": "", "FCGI_MPXS_CONNS": ""}))
		if err != nil {
			return out, err
		}
		rec, e := readRecord(conn)
		if e != nil {
			return out, e
		}
		if rec.kind != getValuesResult || rec.id != 0 {
			return out, errors.New("unexpected management response")
		}
		out.Capabilities, err = decodePairs(rec.body)
		return out, err
	}
	env := map[string]string{"REQUEST_METHOD": "GET", "SCRIPT_NAME": path, "SCRIPT_FILENAME": path, "REQUEST_URI": path, "QUERY_STRING": "", "SERVER_PROTOCOL": "HTTP/1.1", "GATEWAY_INTERFACE": "CGI/1.1", "SERVER_NAME": "localhost", "SERVER_PORT": "80", "REMOTE_ADDR": "127.0.0.1", "CONTENT_LENGTH": "0"}
	if operation == "status" {
		env["QUERY_STRING"] = "json"
		env["REQUEST_URI"] = path + "?json"
	}
	for _, r := range []record{{beginRequest, 1, []byte{0, 1, 0, 0, 0, 0, 0, 0}}, {params, 1, encodePairs(env)}, {params, 1, nil}, {stdin, 1, nil}} {
		if err = writeRecord(conn, r.kind, r.id, r.body); err != nil {
			return out, err
		}
	}
	var output, diagnostics bytes.Buffer
	for count := 0; count < 4096; count++ {
		r, e := readRecord(conn)
		if e != nil {
			return out, e
		}
		if r.id != 1 {
			return out, errors.New("unexpected request ID")
		}
		if output.Len()+diagnostics.Len()+len(r.body) > maxResponse {
			return out, errors.New("response exceeds 1 MiB")
		}
		switch r.kind {
		case stdout:
			output.Write(r.body)
		case stderr:
			diagnostics.Write(r.body)
		case endRequest:
			if len(r.body) != 8 {
				return out, errors.New("invalid END_REQUEST")
			}
			out.AppStatus = binary.BigEndian.Uint32(r.body)
			out.ProtocolStatus = r.body[4]
			out.Stderr = diagnostics.String()
			if out.AppStatus != 0 || out.ProtocolStatus != 0 {
				return out, errors.New("backend returned failure status")
			}
			reader := bufio.NewReader(bytes.NewReader(output.Bytes()))
			headers, e := textproto.NewReader(reader).ReadMIMEHeader()
			if e != nil {
				return out, fmt.Errorf("CGI headers: %w", e)
			}
			body, e := io.ReadAll(reader)
			if e != nil {
				return out, e
			}
			out.Headers = headers
			out.Body = string(body)
			if status := headers.Get("Status"); status != "" && !strings.HasPrefix(status, "200") {
				return out, fmt.Errorf("backend status: %s", status)
			}
			return out, nil
		default:
			return out, fmt.Errorf("unexpected record type %d", r.kind)
		}
	}
	return out, errors.New("record count limit exceeded")
}

func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, s)
}

func display(r report, asJSON, color bool) {
	if asJSON {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
		return
	}
	heading := "FASTCGI SENTINEL / v" + version
	if color {
		heading = "\x1b[1;38;2;181;135;255m" + heading + "\x1b[0m"
	}
	fmt.Printf("\n%s\n%s\nEndpoint     %s\nOperation    %s\nLatency      %.3f ms\n", heading, strings.Repeat("─", 48), safe(r.Endpoint), r.Operation, r.LatencyMS)
	if r.Error != "" {
		fmt.Println("Error       ", safe(r.Error))
		return
	}
	keys := make([]string, 0, len(r.Capabilities))
	for k := range r.Capabilities {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%-20s %s\n", safe(k), safe(r.Capabilities[k]))
	}
	if r.Body != "" {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(r.Body), &fields) == nil && fields != nil {
			keys = keys[:0]
			for k := range fields {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("%-24s %s\n", safe(k), safe(string(fields[k])))
			}
		} else {
			fmt.Println("Response    ", safe(r.Body))
		}
	}
	if r.Stderr != "" {
		fmt.Println("Backend stderr:", safe(r.Stderr))
	}
}

func main() {
	socket := flag.String("socket", "", "Unix socket path")
	tcp := flag.String("tcp", "", "loopback TCP address")
	ping := flag.Bool("ping", false, "request /ping")
	status := flag.Bool("status", false, "request /status?json")
	probe := flag.Bool("probe", false, "query FastCGI management capabilities (default)")
	discover := flag.Bool("discover", false, "list common local PHP-FPM sockets")
	watch := flag.Bool("watch", false, "repeat selected operation")
	interval := flag.Duration("interval", 5*time.Second, "watch interval")
	timeout := flag.Duration("timeout", 3*time.Second, "total request deadline")
	asJSON := flag.Bool("json", false, "JSON lines output")
	noColor := flag.Bool("no-color", false, "disable terminal colors")
	showVersion := flag.Bool("version", false, "show version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *discover {
		for _, pattern := range []string{"/run/php-fpm/*.sock", "/run/php/*.sock", "/run/php-fpm.sock"} {
			matches, _ := filepath.Glob(pattern)
			for _, p := range matches {
				if info, e := os.Stat(p); e == nil && info.Mode()&os.ModeSocket != 0 {
					fmt.Println(safe(p))
				}
			}
		}
		return
	}
	modes := 0
	for _, v := range []bool{*ping, *status, *probe} {
		if v {
			modes++
		}
	}
	if modes > 1 || (*socket != "" && *tcp != "") || *timeout <= 0 || *timeout > time.Minute || *interval < time.Second || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid options; see -help")
		os.Exit(2)
	}
	network, address := "unix", *socket
	if *tcp != "" {
		network, address = "tcp", *tcp
		host, _, e := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		if e != nil || ip == nil || !ip.IsLoopback() {
			fmt.Fprintln(os.Stderr, "TCP requires a numeric loopback address")
			os.Exit(2)
		}
	} else if address == "" {
		address = "/run/php-fpm/www.sock"
	}
	operation, path := "probe", ""
	if *ping {
		operation, path = "ping", "/ping"
	}
	if *status {
		operation, path = "status", "/status"
	}
	info, _ := os.Stdout.Stat()
	color := !*noColor && os.Getenv("NO_COLOR") == "" && info != nil && info.Mode()&os.ModeCharDevice != 0
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	for {
		r, e := inspect(network, address, operation, path, *timeout)
		if e != nil {
			r.Error = e.Error()
		}
		display(r, *asJSON, color)
		if !*watch {
			if e != nil {
				os.Exit(1)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
		}
	}
}
