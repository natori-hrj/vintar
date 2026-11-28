package cli

import (
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"time"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/execution"
)

func runHTTP(i invocation, args []string) int {
	const help = "Usage: vintar http send [OPTIONS] METHOD URL\n\nCommands:\n  send  Send one GET or POST request.\n"
	if len(args) == 1 && isHelp(args[0]) {
		return writeText(i.stdout, i.stderr, help, 0)
	}
	if len(args) == 0 || args[0] != "send" {
		return diagnostic(i.stderr, badUsage, "expected http send; see vintar http --help")
	}
	i.command = command{name: "http send", summary: "Send one GET or POST request.", operands: "METHOD URL"}
	return runHTTPSend(i, args[1:])
}

type httpOptions struct {
	body        string
	timeout     time.Duration
	headers     map[string]string
	cookies     map[string]string
	cookieOrder []string
	params      []casefile.QueryPair
}

func runHTTPSend(i invocation, args []string) int {
	opts := httpOptions{headers: make(map[string]string), cookies: make(map[string]string)}
	fs := i.flags()
	fs.StringVar(&opts.body, "body", "", "Request body.")
	fs.DurationVar(&opts.timeout, "timeout", 10*time.Second, "Request timeout (100ms to 60s).")
	fs.DurationVar(&opts.timeout, "t", 10*time.Second, "Alias for -timeout.")

	header := func(raw string) error {
		name, value, ok := strings.Cut(raw, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" {
			return errors.New("invalid header")
		}
		opts.headers[textproto.CanonicalMIMEHeaderKey(name)] = value
		return nil
	}
	cookie := func(raw string) error {
		name, value, ok := strings.Cut(raw, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return errors.New("invalid cookie")
		}
		if _, exists := opts.cookies[name]; !exists {
			opts.cookieOrder = append(opts.cookieOrder, name)
		}
		opts.cookies[name] = value
		return nil
	}
	param := func(raw string) error {
		name, value, ok := strings.Cut(raw, "=")
		if !ok || name == "" {
			return errors.New("invalid query parameter")
		}
		opts.params = append(opts.params, casefile.QueryPair{Name: name, Value: value})
		return nil
	}
	fs.Func("header", "Repeatable header (Name: Value); Host is not supported.", header)
	fs.Func("H", "Alias for -header.", header)
	fs.Func("cookie", "Repeatable cookie (name=value).", cookie)
	fs.Func("C", "Alias for -cookie.", cookie)
	fs.Func("param", "Repeatable query parameter (name=value); replaces the URL query.", param)
	fs.Func("p", "Alias for -param.", param)
	if code, stop := i.parse(fs, args, 2); stop {
		return code
	}
	method, target := fs.Arg(0), fs.Arg(1)
	if method != "GET" && method != "POST" {
		return diagnostic(i.stderr, badInput, "method must be GET or POST")
	}
	if opts.timeout < 100*time.Millisecond || opts.timeout > 60*time.Second {
		return diagnostic(i.stderr, badInput, "timeout must be between 100ms and 60s")
	}
	if len(opts.cookies) != 0 {
		for name := range opts.headers {
			if strings.EqualFold(name, "Cookie") {
				delete(opts.headers, name)
			}
		}
		cookies := make([]string, 0, len(opts.cookieOrder))
		for _, name := range opts.cookieOrder {
			cookies = append(cookies, name+"="+opts.cookies[name])
		}
		opts.headers["Cookie"] = strings.Join(cookies, "; ")
	}
	request := execution.HTTPRequest{Method: method, URL: target, Body: []byte(opts.body), Headers: opts.headers}
	if len(opts.params) != 0 {
		query := casefile.EncodeQuery(opts.params)
		request.RawQuery = &query
	}
	response, err := execution.SendHTTP(i.ctx, request, opts.timeout, 1<<20)
	switch {
	case i.ctx.Err() != nil:
		return diagnostic(i.stderr, interrupted, "HTTP request interrupted")
	case errors.Is(err, execution.ErrHTTPInput):
		return diagnostic(i.stderr, badInput, "invalid HTTP request")
	case err != nil:
		return diagnostic(i.stderr, operation, "HTTP request failed")
	}
	text := fmt.Sprintf("Target: %s\nMethod: %s\nStatus: %d\nResponse time: %.3fs\nContent size: %d bytes\n",
		response.Origin, method, response.Status, response.Elapsed.Seconds(), len(response.Body))
	return writeText(i.stdout, i.stderr, text, 0)
}
