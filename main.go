// Command ptcp copies files between two machines over parallel TCP streams,
// directly or through a relay, encrypted end to end.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/2minchul/ptcp/internal/auth"
	"github.com/2minchul/ptcp/internal/relay"
	"github.com/2minchul/ptcp/internal/xfer"
)

const usage = `ptcp: fast file copy between two machines

  ptcp send <path>... [--to <folder on the other machine>]
  ptcp recv <path on the other machine>... [--to <local folder>]
  ptcp bench [--down] [--time 10]     network speed, memory to memory
  ptcp status                         check every path to the other machine
  ptcp connect                        stay on, so the other machine can send and fetch files
  ptcp init --name <me> --peer <other> --path <host:port>... [--listen :port] [--key <key>]
  ptcp --version                      print the installed version
  ptcp relay-key                      print the key a relay server needs
  ptcp relay --key-file <file> [--listen :8443]

send, recv and bench connect the two machines directly if their routers allow
it, and go through the relay otherwise. --direct never uses the relay for file
data, --relay always does. They also take --streams <n> and --via <path>.
send and recv also take --verify (compare SHA-256 of both copies) and
--no-compress (by default, blocks that zstd makes smaller travel compressed).
`

const (
	defaultStreams = 8
	defaultChunk   = 4 << 20
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

// parse allows flags after positional arguments, as in "send a b --to c".
func parse(f *flag.FlagSet, args []string) (pos []string) {
	for {
		f.Parse(args)
		if args = f.Args(); len(args) == 0 {
			return pos
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		if ctx.Err() != nil {
			err = errors.New("interrupted; run the same command again to resume")
		}
		fmt.Fprintln(os.Stderr, "ptcp:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string) error {
	f := flag.NewFlagSet("ptcp "+cmd, flag.ExitOnError)
	switch cmd {
	case "send", "recv", "bench":
		return transfer(ctx, cmd, f, args)
	case "status":
		parse(f, args)
		return status(ctx)
	case "connect":
		parse(f, args)
		return connect(ctx)
	case "init":
		return initialize(f, args)
	case "relay-key":
		parse(f, args)
		c, err := loadConfig()
		if err != nil {
			return err
		}
		key, err := auth.DecodeKey(c.Key)
		if err != nil {
			return err
		}
		fmt.Println(auth.EncodeKey(auth.RelayKey(key)))
		return nil
	case "relay":
		return relayServer(ctx, f, args)
	case "version", "-version", "--version":
		// Stamped by the go command, both for go install and for a build
		// inside the repository.
		v := "unknown"
		if info, ok := debug.ReadBuildInfo(); ok {
			v = info.Main.Version
		}
		fmt.Println("ptcp", v)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	fmt.Fprint(os.Stderr, usage)
	return fmt.Errorf("unknown command %q", cmd)
}

func initialize(f *flag.FlagSet, args []string) error {
	var c config
	var paths list
	f.StringVar(&c.Name, "name", "", "this machine's name")
	f.StringVar(&c.Peer, "peer", "", "the other machine's name")
	f.Var(&paths, "path", "relay address, best first; @name:port follows that machine's public IP (repeatable)")
	f.StringVar(&c.Listen, "listen", "", "accept direct connections here, for example :8443")
	f.StringVar(&c.Key, "key", "", "key printed by init on the other machine")
	f.StringVar(&c.Dir, "dir", "~/Downloads", "where files from the other machine go by default")
	force := f.Bool("force", false, "replace an existing config")
	parse(f, args)
	if c.Name == "" || c.Peer == "" || c.Name == c.Peer || len(paths) == 0 {
		return errors.New("init needs --name, a different --peer, and at least one --path")
	}
	fresh := c.Key == ""
	if fresh {
		c.Key = auth.EncodeKey(auth.NewKey())
	} else if _, err := auth.DecodeKey(c.Key); err != nil {
		return err
	}
	if c.Listen != "" {
		_, port, err := net.SplitHostPort(c.Listen)
		if err != nil {
			return fmt.Errorf("--listen: %w", err)
		}
		paths = append(list{"127.0.0.1:" + port}, paths...)
	}
	c.Paths = paths
	if strings.HasPrefix(c.Dir, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		c.Dir = filepath.Join(home, c.Dir[1:])
	}
	p, err := c.save(*force)
	if err != nil {
		return err
	}
	fmt.Println("wrote", p)
	if fresh {
		fmt.Printf("on %s, run init with the same key:\n  ptcp init --name %s --peer %s --key %s --path ...\n", c.Peer, c.Peer, c.Name, c.Key)
	}
	return nil
}

func relayServer(ctx context.Context, f *flag.FlagSet, args []string) error {
	listen := f.String("listen", ":8443", "address to listen on")
	keyFile := f.String("key-file", "", "file holding the output of ptcp relay-key")
	parse(f, args)
	if *keyFile == "" {
		return errors.New("relay needs --key-file")
	}
	b, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := auth.DecodeKey(string(b))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	log.Printf("relay listening on %s", ln.Addr())
	err = (&relay.Server{Key: key}).Serve(ln)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func connect(ctx context.Context) error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	n, err := c.node()
	if err != nil {
		return err
	}
	var ln net.Listener
	if c.Listen != "" {
		if ln, err = net.Listen("tcp", c.Listen); err != nil {
			return err
		}
		log.Printf("direct connections accepted on %s", ln.Addr())
	}
	err = n.Agent(ctx, ln)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func status(ctx context.Context) error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	n, err := c.node()
	if err != nil {
		return err
	}
	ok := false
	for _, s := range n.Status(ctx) {
		if s.Err != nil {
			fmt.Printf("fail  %-24s %v\n", s.Path, s.Err)
			continue
		}
		ok = true
		fmt.Printf("ok    %-24s %s answered in %.1f ms (via %s)\n", s.Path, s.Peer, float64(s.RTT.Microseconds())/1000, s.Addr)
	}
	if !ok {
		return fmt.Errorf("%s cannot be reached", c.Peer)
	}
	return nil
}

func transfer(ctx context.Context, cmd string, f *flag.FlagSet, args []string) error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	def := c.Streams
	if def == 0 {
		def = defaultStreams
	}
	streams := f.Int("streams", def, "parallel TCP connections")
	via := f.String("via", "", "use only this path")
	to := f.String("to", "", "destination folder")
	verify := f.Bool("verify", false, "compare SHA-256 of both copies before finishing")
	direct := f.Bool("direct", false, "fail rather than send file data through the relay")
	relayed := f.Bool("relay", false, "always send file data through the relay")
	raw := f.Bool("no-compress", false, "never compress")
	down := f.Bool("down", false, "bench: measure from the other machine to this one")
	secs := f.Int("time", 10, "bench: seconds")
	pos := parse(f, args)
	if *streams < 1 || *streams > xfer.MaxStreams {
		return fmt.Errorf("--streams must be 1 to %d", xfer.MaxStreams)
	}
	route := xfer.RouteAuto
	switch {
	case *direct && *relayed:
		return errors.New("--direct and --relay exclude each other")
	case *direct:
		route = xfer.RouteDirect
	case *relayed:
		route = xfer.RouteRelay
	}
	n, err := c.node()
	if err != nil {
		return err
	}
	if *via != "" {
		n.Only = *via
	}
	prog := new(xfer.Progress)
	o := xfer.Options{Streams: *streams, Chunk: defaultChunk, Verify: *verify, Zstd: !*raw, Route: route}

	if cmd == "bench" {
		stop := display(prog)
		bps, err := n.Bench(ctx, *down, *secs, o, prog)
		stop()
		if err != nil {
			return err
		}
		dir := c.Name + " -> " + c.Peer
		if *down {
			dir = c.Peer + " -> " + c.Name
		}
		fmt.Printf("%s: %.0f Mbps, via %s\n", dir, bps/1e6, prog.Path.Load())
		return nil
	}
	if len(pos) == 0 {
		return fmt.Errorf("%s needs at least one path", cmd)
	}
	start := time.Now()
	var stop func()
	note := func(s string) { fmt.Fprintf(os.Stderr, "\r\x1b[K%s\n", s) }
	if cmd == "send" {
		src, skipped, err := xfer.Scan(pos, ".")
		if err != nil {
			return err
		}
		if skipped > 0 {
			note(fmt.Sprintf("skipping %d links or special files", skipped))
		}
		stop = display(prog)
		err = n.Send(ctx, src, *to, o, prog, note)
		stop()
		if err != nil {
			return err
		}
	} else {
		dir, err := filepath.Abs(*to)
		if err != nil {
			return err
		}
		stop = display(prog)
		err = n.Recv(ctx, pos, dir, o, prog, note)
		stop()
		if err != nil {
			return err
		}
	}
	end := time.Now()
	t := end.Sub(start)
	if v := prog.VerifyAt.Load(); v > 0 {
		t = time.Unix(0, v).Sub(start)
	}
	moved := prog.Moved.Load()
	fmt.Printf("done: %s in %.1fs, %s, via %s", size(moved), t.Seconds(),
		speed(float64(moved)/t.Seconds()), prog.Path.Load())
	if w := prog.Wire.Load(); w < moved {
		fmt.Printf(", compressed to %s (%d%%)", size(w), w*100/moved)
	}
	if s := prog.Skipped.Load(); s > 0 {
		fmt.Printf(" (%s was already there)", size(s))
	}
	fmt.Println()
	if n := prog.Verified.Load(); *verify && n == 1 {
		fmt.Printf("verified in %.1fs: SHA-256 is identical on both machines\n  %s\n", (end.Sub(start) - t).Seconds(), prog.SHA256.Load())
	} else if *verify {
		fmt.Printf("verified in %.1fs: SHA-256 of all %d files is identical on both machines\n", (end.Sub(start) - t).Seconds(), n)
	}
	return nil
}

func size(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%.1f KB", float64(n)/1e3)
}

func speed(bytesPerSec float64) string {
	return fmt.Sprintf("%.1f MB/s (%.0f Mbps)", bytesPerSec/1e6, bytesPerSec*8/1e6)
}

// display redraws one status line on a terminal until the returned function
// is called. Where a line cannot be redrawn, as in a log or in Git Bash's own
// window, it prints a new one now and then.
func display(p *xfer.Progress) func() {
	every, start, end := 500*time.Millisecond, "\r\x1b[K", ""
	if fi, err := os.Stderr.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		every, start, end = 2*time.Second, "", "\n"
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		last, at, rate := int64(0), time.Now(), 0.0
		for {
			select {
			case <-quit:
				fmt.Fprint(os.Stderr, start)
				return
			case <-t.C:
			}
			now, moved := time.Now(), p.Moved.Load()
			r := float64(moved-last) / now.Sub(at).Seconds()
			if last, at = moved, now; rate == 0 {
				rate = r
			}
			rate = 0.6*rate + 0.4*r
			line := speed(rate)
			if total := p.Total.Load(); total > 0 {
				have := p.Have()
				line = fmt.Sprintf("%3d%%  %s / %s  %s", have*100/total, size(have), size(total), speed(rate))
				if rate > 1 && have < total {
					line += fmt.Sprintf("  %s left", time.Duration(float64(total-have)/rate*float64(time.Second)).Round(time.Second))
				}
			}
			if v := p.VerifyAt.Load(); v > 0 {
				line = fmt.Sprintf("100%%  %s  verifying, %s", size(p.Total.Load()), time.Since(time.Unix(0, v)).Round(time.Second))
			}
			if p.Path.Load() == nil {
				line = "connecting"
			}
			fmt.Fprint(os.Stderr, start+line+end)
		}
	}()
	return func() { close(quit); <-done }
}
