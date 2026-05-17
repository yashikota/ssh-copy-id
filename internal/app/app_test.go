package app

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestParseArgsIdentityOmitted(t *testing.T) {
	opts, err := parseArgs([]string{"-i", "user@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.SeenID || opts.Identity != "" || opts.Target != "user@example.com" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
}

func TestParseArgsIdentityProvided(t *testing.T) {
	opts, err := parseArgs([]string{"-i", "id_ed25519", "-p", "2222", "-o", "StrictHostKeyChecking=no", "user@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Identity != "id_ed25519" || opts.Target != "user@example.com" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	want := []string{"-p", "2222", "-o", "StrictHostKeyChecking=no"}
	if strings.Join(opts.SSHOptions, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("SSHOptions=%v want %v", opts.SSHOptions, want)
	}
}

func TestParseArgsRejectsDuplicateIdentity(t *testing.T) {
	_, err := parseArgs([]string{"-i=one", "-i=two", "host"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestInstallKeysShellQuotesPath(t *testing.T) {
	got := installKeysShell(".ssh/authorized keys'file")
	if !strings.Contains(got, "'\\''") {
		t.Fatalf("expected single quote escaping in %q", got)
	}
	if !strings.Contains(got, "exec sh -c") {
		t.Fatalf("expected sh command in %q", got)
	}
}

func TestFilterKeysSkipsExistingAndKeepsDenied(t *testing.T) {
	r := &fakeRunner{
		results: []fakeCall{
			{name: "ssh", code: 0},
			{name: "ssh", code: 255, stderr: "Permission denied (publickey)."},
		},
	}
	src := keySource{PublicKeys: []string{"ssh-ed25519 AAAA old", "ssh-ed25519 BBBB new"}, Private: "id_ed25519"}
	var errOut strings.Builder
	keys, code := filterKeys(context.Background(), options{}, r, src, []string{"user@host"}, &errOut)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
	if len(keys) != 1 || keys[0] != "ssh-ed25519 BBBB new" {
		t.Fatalf("keys=%v", keys)
	}
}

func TestForceDoesNotProbe(t *testing.T) {
	r := &fakeRunner{}
	src := keySource{PublicKeys: []string{"ssh-ed25519 AAAA key"}}
	keys, code := filterKeys(context.Background(), options{Force: true}, r, src, []string{"host"}, io.Discard)
	if code != 0 || len(keys) != 1 {
		t.Fatalf("code=%d keys=%v", code, keys)
	}
	if len(r.calls) != 0 {
		t.Fatalf("unexpected calls: %v", r.calls)
	}
}

type fakeRunner struct {
	results []fakeCall
	calls   []fakeCall
}

type fakeCall struct {
	name   string
	args   []string
	stdin  string
	stdout string
	stderr string
	code   int
}

func (r *fakeRunner) Run(_ context.Context, name string, args []string, stdin io.Reader) (Result, error) {
	body := ""
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		body = string(b)
	}
	r.calls = append(r.calls, fakeCall{name: name, args: append([]string{}, args...), stdin: body})
	if len(r.results) == 0 {
		return Result{}, nil
	}
	res := r.results[0]
	r.results = r.results[1:]
	return Result{Stdout: []byte(res.stdout), Stderr: []byte(res.stderr), Code: res.code}, nil
}
