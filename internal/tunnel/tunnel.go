// Package tunnel exposes a local HTTP server at a public HTTPS URL with a
// cloudflared quick tunnel.
package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

// Tunnel is a running cloudflared quick tunnel.
type Tunnel struct {
	// URL is the tunnel's public base URL, such as
	// https://random-words.trycloudflare.com.
	URL string

	cmd  *exec.Cmd
	done chan struct{}
}

var urlPattern = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

// parseURL returns the quick tunnel URL in a line of cloudflared output, or "".
func parseURL(line string) string {
	return urlPattern.FindString(line)
}

// isProblem reports whether a cloudflared log line is an error, as opposed
// to its banner and progress lines.
func isProblem(line string) bool {
	return strings.Contains(line, " ERR ") || strings.Contains(line, "failed")
}

// Start runs cloudflared for localURL and returns once cloudflared reports the
// public URL. The URL may take a few more seconds to resolve in DNS. Cancel
// ctx or call Close to stop the tunnel.
func Start(ctx context.Context, localURL string) (*Tunnel, error) {
	if _, err := exec.LookPath("cloudflared"); err != nil {
		return nil, errors.New("cloudflared not found in PATH; install it with: brew install cloudflared")
	}
	cmd := exec.Command("cloudflared", "tunnel", "--no-autoupdate", "--url", localURL)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start cloudflared: %w", err)
	}
	t := &Tunnel{cmd: cmd, done: make(chan struct{})}
	found := make(chan string, 1)
	readDone := make(chan struct{})
	go func() {
		// Wait closes the pipe, so it runs only after every line is read.
		<-readDone
		_ = cmd.Wait()
		close(t.done)
	}()

	var mu sync.Mutex
	var problems []string // Error lines, for the error when no URL appears.
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			if isProblem(line) {
				mu.Lock()
				problems = append(problems, line)
				if len(problems) > 3 {
					problems = problems[1:]
				}
				mu.Unlock()
			}
			if u := parseURL(line); u != "" {
				select {
				case found <- u:
				default:
				}
			}
		}
		_, _ = io.Copy(io.Discard, stderr) // Keep cloudflared from blocking on a full pipe.
		close(readDone)
	}()

	select {
	case t.URL = <-found:
		return t, nil
	case <-t.done:
		mu.Lock()
		defer mu.Unlock()
		if len(problems) == 0 {
			return nil, errors.New("cloudflared exited before reporting a URL")
		}
		return nil, fmt.Errorf("cloudflared exited before reporting a URL: %s", strings.Join(problems, " | "))
	case <-ctx.Done():
		_ = t.Close()
		return nil, fmt.Errorf("waiting for cloudflared: %w", ctx.Err())
	}
}

// Close stops cloudflared and waits for it to exit.
func (t *Tunnel) Close() error {
	if t == nil || t.cmd.Process == nil {
		return nil
	}
	select {
	case <-t.done:
		return nil
	default:
	}
	if err := t.cmd.Process.Kill(); err != nil {
		return err
	}
	<-t.done
	return nil
}
