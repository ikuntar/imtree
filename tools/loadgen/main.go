// go:build ignore

// ignore 是为了不让 `go build ./...` 把它当常规包编译;用法:
//
//	go run tools/loadgen/main.go -addr 127.0.0.1:28484 -ca <root_ca.crt> ...
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 帧格式(PROTOCOL §2.1):4B 长度前缀(BE)+ 8B 帧头[ver,type,flags,rid(u32)]+ JSON 载荷。
type frame struct {
	typ  byte
	rid  uint32
	body []byte
}

type client struct {
	id   int
	conn *tls.Conn
	rid  uint32
	mu   sync.Mutex
}

func dialStream(addr, caPath, user, pass, device string) (*client, error) {
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("读 CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("CA PEM 无效")
	}
	d := &tls.Dialer{Config: &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
		// 服务端叶证书的 SAN 是 localhost/主机名;压测连 127.0.0.1 时用 localhost 校验。
		ServerName: "localhost",
	}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("拨号: %w", err)
	}
	tc := c.(*tls.Conn)
	if err := tc.Handshake(); err != nil {
		return nil, fmt.Errorf("TLS 握手: %w", err)
	}
	// transport 协商:发 0x49,回 0x49
	if _, err := tc.Write([]byte{0x49}); err != nil {
		return nil, err
	}
	one := make([]byte, 1)
	if _, err := tc.Read(one); err != nil {
		return nil, fmt.Errorf("transport 握手: %w", err)
	}
	cl := &client{conn: tc}
	// AUTH
	payload := map[string]any{
		"proto_version": 1, "method": "password",
		"username": user, "password": pass, "device_id": device,
	}
	f, err := cl.call(0x01, payload, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("auth_io")
	}
	if f.typ == 0x03 {
		var e struct{ Code string }
		_ = json.Unmarshal(f.body, &e)
		if e.Code == "" {
			e.Code = "ERR_UNKNOWN"
		}
		return nil, fmt.Errorf("auth:%s", e.Code)
	}
	if f.typ != 0x02 {
		return nil, fmt.Errorf("auth_bad_type_0x%02X", f.typ)
	}
	return cl, nil
}

func (c *client) send(typ byte, payload any) (uint32, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.rid++
	rid := c.rid
	c.mu.Unlock()
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint32(hdr[0:4], uint32(8+len(body)))
	hdr[4], hdr[5] = 1, typ
	binary.BigEndian.PutUint32(hdr[8:12], rid)
	buf := append(hdr, body...)
	_, err = c.conn.Write(buf)
	return rid, err
}

func (c *client) read(timeout time.Duration) (frame, error) {
	if err := c.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return frame{}, err
	}
	lb := make([]byte, 4)
	if _, err := readFull(c.conn, lb); err != nil {
		return frame{}, err
	}
	n := binary.BigEndian.Uint32(lb)
	if n < 8 || n > 20<<20 {
		return frame{}, fmt.Errorf("帧长非法 %d", n)
	}
	buf := make([]byte, n)
	if _, err := readFull(c.conn, buf); err != nil {
		return frame{}, err
	}
	return frame{typ: buf[1], rid: binary.BigEndian.Uint32(buf[4:8]), body: buf[8:]}, nil
}

func readFull(c *tls.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := c.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// call 发一帧并等到同 rid 的应答(或 ERR)。
func (c *client) call(typ byte, payload any, timeout time.Duration) (frame, error) {
	rid, err := c.send(typ, payload)
	if err != nil {
		return frame{}, err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f, err := c.read(timeout)
		if err != nil {
			return frame{}, err
		}
		if f.rid == rid || f.typ == 0x03 {
			return f, nil
		}
	}
	return frame{}, fmt.Errorf("等应答超时(rid=%d)", rid)
}

type result struct {
	mu   sync.Mutex
	lat  []time.Duration
	errs map[string]int
	sent int64
	ok   int64
}

// note 记录一次采样(压测器自身也会被并发写坏,必须加锁)。
func (r *result) note(d time.Duration, ok bool, errKey string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if errKey != "" {
		r.errs[errKey]++
		return
	}
	if ok {
		r.ok++
		r.lat = append(r.lat, d)
	}
}

func main() {
	var (
		addr     = flag.String("addr", "127.0.0.1:28484", "帧口地址")
		caPath   = flag.String("ca", "", "根 CA PEM")
		user     = flag.String("user", "alice", "账号")
		pass     = flag.String("pass", "alicepw", "口令")
		devices  = flag.Int("devices", 10, "并发连接数")
		conv     = flag.String("conv", "", "会话 id(msg/pull 模式必填)")
		rate     = flag.Float64("rate", 20, "总消息速率(msg/s,按连接均分)")
		dur      = flag.Duration("duration", 15*time.Second, "压测时长")
		payload  = flag.Int("payload", 128, "消息体字节数")
		mode     = flag.String("mode", "msg", "conn|msg|pull")
		outJSON  = flag.Bool("json", false, "只输出 JSON")
		clientCP = flag.Int("client-cpus", 0, "0=不限(由外部 taskset 控制)")
	)
	flag.Parse()
	_ = clientCP

	body := make([]byte, *payload)
	for i := range body {
		body[i] = byte('a' + i%26)
	}
	text := string(body)

	res := &result{errs: map[string]int{}}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	perConnRate := 0.0
	if *rate > 0 && *devices > 0 {
		perConnRate = *rate / float64(*devices)
	}

	for i := 0; i < *devices; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			device := fmt.Sprintf("load-%03d", i)
			cl, err := dialStream(*addr, *caPath, *user, *pass, device)
			if err != nil {
				res.note(0, false, classify(err))
				return
			}
			defer cl.conn.Close()

			switch *mode {
			case "conn":
				<-stop // 只保持连接(心跳由服务端驱动,这里不主动发)
			case "msg":
				interval := time.Duration(0)
				if perConnRate > 0 {
					interval = time.Duration(float64(time.Second) / perConnRate)
				}
				tk := time.NewTicker(maxDur(interval, 5*time.Millisecond))
				defer tk.Stop()
				for {
					select {
					case <-stop:
						return
					case <-tk.C:
						cmid := fmt.Sprintf("ld-%d-%d", i, rand.Int63())
						start := time.Now()
						f, err := cl.call(0x10, map[string]any{
							"conv_id": *conv, "client_msg_id": cmid,
							"kind": "text", "body": text,
						}, 5*time.Second)
						atomic.AddInt64(&res.sent, 1)
						if err != nil {
							res.note(0, false, "send:"+shrink(err.Error()))
							continue
						}
						if f.typ == 0x03 {
							var e struct{ Code string }
							_ = json.Unmarshal(f.body, &e)
							res.note(0, false, e.Code)
							continue
						}
						if f.typ != 0x11 {
							res.note(0, false, fmt.Sprintf("unexpected_0x%02X", f.typ))
							continue
						}
						res.note(time.Since(start), true, "")
					}
				}
			case "pull":
				tk := time.NewTicker(time.Second)
				defer tk.Stop()
				for {
					select {
					case <-stop:
						return
					case <-tk.C:
						start := time.Now()
						f, err := cl.call(0x12, map[string]any{
							"conv_id": *conv, "since_seq": 0, "limit": 500,
						}, 10*time.Second)
						atomic.AddInt64(&res.sent, 1)
						if err != nil {
							res.note(0, false, "pull:"+shrink(err.Error()))
							continue
						}
						if f.typ == 0x03 {
							var e struct{ Code string }
							_ = json.Unmarshal(f.body, &e)
							res.note(0, false, e.Code)
							continue
						}
						res.note(time.Since(start), true, "")
					}
				}
			}
		}(i)
	}

	time.Sleep(*dur)
	close(stop)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
	}

	sort.Slice(res.lat, func(i, j int) bool { return res.lat[i] < res.lat[j] })
	pct := func(p float64) int64 {
		if len(res.lat) == 0 {
			return 0
		}
		idx := int(float64(len(res.lat)-1) * p)
		return res.lat[idx].Microseconds()
	}
	summary := map[string]any{
		"mode": *mode, "devices": *devices, "rate": *rate, "duration_s": dur.Seconds(),
		"sent": atomic.LoadInt64(&res.sent), "ok": atomic.LoadInt64(&res.ok),
		"p50_us": pct(0.50), "p95_us": pct(0.95), "p99_us": pct(0.99),
		"errors": res.errs,
	}
	b, _ := json.Marshal(summary)
	if *outJSON {
		fmt.Println(string(b))
		return
	}
	fmt.Printf("mode=%s devices=%d rate=%.0f/s sent=%d ok=%d p50=%.1fms p95=%.1fms p99=%.1fms\n",
		*mode, *devices, *rate, summary["sent"], summary["ok"],
		float64(summary["p50_us"].(int64))/1000, float64(summary["p95_us"].(int64))/1000,
		float64(summary["p99_us"].(int64))/1000)
	if len(res.errs) > 0 {
		eb, _ := json.Marshal(res.errs)
		fmt.Println("errors:", string(eb))
	}
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

// classify 把错误归到有限桶(否则每个端口/时间戳都是一个新键,统计反而失真)。
func classify(err error) string {
	m := err.Error()
	switch {
	case strings.HasPrefix(m, "auth:"):
		return m // auth:ERR_XXX
	case strings.Contains(m, "EOF"):
		return "dial_eof"
	case strings.Contains(m, "timeout"):
		return "dial_timeout"
	case strings.Contains(m, "TLS"):
		return "dial_tls"
	case strings.Contains(m, "帧长"):
		return "frame_len"
	default:
		return "dial_other"
	}
}

// shrink 把错误串截断,避免高基数错误键把内存打爆(压测器自己也要省)。
func shrink(s string) string {
	if len(s) > 60 {
		return s[:60]
	}
	return s
}
