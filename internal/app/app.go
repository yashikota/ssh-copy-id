package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const usageText = `Usage: ssh-copy-id [-h|-?|-f|-n|-s|-x] [-i [identity_file]] [-t target_path] [-F ssh_config] [[-o <ssh -o options>] ...] [-p port] [user@]hostname
	-f: force mode -- copy keys without trying to check if they are already installed
	-n: dry run    -- no keys are actually copied
	-s: SFTP mode  -- install keys using sftp instead of remote shell commands
	-x: debug mode -- print commands as they are run
	-h|-?: print this help
`

type Runner interface {
	Run(ctx context.Context, name string, args []string, stdin io.Reader) (Result, error)
}

type Result struct {
	Stdout []byte
	Stderr []byte
	Code   int
}

type ExecRunner struct {
	Stderr io.Writer
	Debug  bool
}

func (r ExecRunner) Run(ctx context.Context, name string, args []string, stdin io.Reader) (Result, error) {
	if r.Debug && r.Stderr != nil {
		fmt.Fprintf(r.Stderr, "+ %s %s\n", name, strings.Join(args, " "))
	}
	cmd := execCommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin = stdin
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Code: exitCode(err)}
	if err != nil && res.Code < 0 {
		return res, err
	}
	return res, nil
}

type options struct {
	Force      bool
	DryRun     bool
	SFTP       bool
	Debug      bool
	Help       bool
	Identity   string
	SeenID     bool
	TargetPath string
	SSHOptions []string
	Target     string
}

func Main(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-copy-id: ERROR: %v\n\n", err)
		fmt.Fprint(stderr, usageText)
		return 1
	}
	if opts.Help {
		fmt.Fprint(stderr, usageText)
		return 1
	}
	runner := ExecRunner{Stderr: stderr, Debug: opts.Debug}
	return run(ctx, opts, runner, stdout, stderr)
}

func run(ctx context.Context, opts options, runner Runner, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "ssh-copy-id: ERROR: cannot determine home directory: %v\n", err)
		return 1
	}

	source, err := resolveKeys(ctx, opts, runner, home, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-copy-id: ERROR: %v\n", err)
		return 1
	}
	if len(source.PublicKeys) == 0 {
		fmt.Fprintln(stderr, "ssh-copy-id: ERROR: No identities found")
		return 1
	}

	sshArgs := append([]string{}, opts.SSHOptions...)
	sshArgs = append(sshArgs, opts.Target)

	remoteVersion := detectRemoteVersion(ctx, runner, sshArgs)
	installPath := opts.TargetPath
	if installPath == "" && strings.HasPrefix(remoteVersion, "dropbear") {
		installPath = "/etc/dropbear/authorized_keys"
	}
	if installPath == "" {
		installPath = ".ssh/authorized_keys"
	}

	newKeys, code := filterKeys(ctx, opts, runner, source, sshArgs, stderr)
	if code != 0 {
		return code
	}
	if len(newKeys) == 0 {
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "ssh-copy-id: WARNING: All keys were skipped because they already exist on the remote system.")
		fmt.Fprintln(stderr, "\t\t(if you think this is a mistake, you may want to use -f option)")
		fmt.Fprintln(stderr)
		return 0
	}

	if opts.DryRun {
		fmt.Fprintln(stdout, "=-=-=-=-=-=-=-=")
		fmt.Fprintln(stdout, "Would have added the following key(s):")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, strings.Join(newKeys, "\n"))
		fmt.Fprintln(stdout, "=-=-=-=-=-=-=-=")
		return 0
	}

	added, err := installKeys(ctx, opts, runner, sshArgs, remoteVersion, installPath, newKeys)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-copy-id: ERROR: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Number of key(s) added: %d\n", added)
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Now try logging into the machine, with:   \"ssh %s\"\n", strings.Join(sshArgs, " "))
	fmt.Fprintln(stdout, "and check to make sure that only the key(s) you wanted were added.")
	fmt.Fprintln(stdout)
	return 0
}

type keySource struct {
	PublicKeys []string
	PublicFile string
	Private    string
}

func resolveKeys(ctx context.Context, opts options, runner Runner, home string, stderr io.Writer) (keySource, error) {
	if opts.SeenID {
		id := opts.Identity
		if id == "" {
			id = defaultPublicKey(home)
		}
		return useIDFile(id, opts.Force, stderr)
	}

	res, err := runner.Run(ctx, "ssh-add", []string{"-L"}, nil)
	if err == nil && res.Code == 0 {
		keys := splitNonEmptyLines(string(res.Stdout))
		if len(keys) > 0 {
			return keySource{PublicKeys: keys}, nil
		}
	}

	id := defaultPublicKey(home)
	if id == "" {
		return keySource{}, errors.New("no ID file found")
	}
	return useIDFile(id, opts.Force, stderr)
}

func useIDFile(id string, force bool, stderr io.Writer) (keySource, error) {
	if id == "" {
		return keySource{}, errors.New("no ID file found")
	}
	pub := id
	if !strings.HasSuffix(pub, ".pub") {
		pub += ".pub"
	}
	priv := strings.TrimSuffix(pub, ".pub")
	pubFile, err := os.Open(pub)
	if err != nil {
		return keySource{}, fmt.Errorf("failed to open ID file %q: %w", pub, err)
	}
	_ = pubFile.Close()
	if !force {
		privFile, err := os.Open(priv)
		if err != nil {
			return keySource{}, fmt.Errorf("failed to open ID file %q: %w\n\t(to install the contents of %q anyway, look at the -f option)", priv, err, pub)
		}
		_ = privFile.Close()
	}
	data, err := os.ReadFile(pub)
	if err != nil {
		return keySource{}, err
	}
	keys := splitNonEmptyLines(string(data))
	fmt.Fprintf(stderr, "ssh-copy-id: INFO: Source of key(s) to be installed: %q\n", pub)
	return keySource{PublicKeys: keys, PublicFile: pub, Private: priv}, nil
}

func filterKeys(ctx context.Context, opts options, runner Runner, source keySource, sshArgs []string, stderr io.Writer) ([]string, int) {
	if opts.Force {
		return source.PublicKeys, 0
	}

	fmt.Fprintln(stderr, "ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out any that are already installed")
	newKeys := make([]string, 0, len(source.PublicKeys))
	for _, key := range source.PublicKeys {
		args := []string{"-i", source.Private, "-o", "ControlPath=none", "-o", "LogLevel=INFO", "-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes"}
		if source.Private == "" {
			tmp, cleanup, err := writeTempPublicKey(key)
			if err != nil {
				fmt.Fprintf(stderr, "ssh-copy-id: ERROR: %v\n", err)
				return nil, 1
			}
			defer cleanup()
			args[1] = tmp
		}
		args = append(args, sshArgs...)
		args = append(args, "exit")
		res, err := runner.Run(ctx, "ssh", args, nil)
		if err != nil {
			fmt.Fprintf(stderr, "ssh-copy-id: ERROR: %v\n", err)
			return nil, 1
		}
		if res.Code == 0 {
			continue
		}
		if !bytes.Contains(res.Stderr, []byte("Permission denied")) && len(res.Stderr) > 0 {
			fmt.Fprintf(stderr, "\nssh-copy-id: ERROR: %s\n\n", strings.TrimSpace(string(res.Stderr)))
			return nil, 1
		}
		newKeys = append(newKeys, key)
	}
	fmt.Fprintf(stderr, "ssh-copy-id: INFO: %d key(s) remain to be installed -- if you are prompted now it is to install the new keys\n", len(newKeys))
	return newKeys, 0
}

func installKeys(ctx context.Context, opts options, runner Runner, sshArgs []string, remoteVersion, path string, keys []string) (int, error) {
	if strings.HasPrefix(remoteVersion, "NetScreen") {
		added := 0
		for i, key := range keys {
			fields := strings.Fields(key)
			if len(fields) < 2 || fields[0] != "ssh-dss" {
				continue
			}
			body := fmt.Sprintf("set ssh pka-dsa key %s\nsave\nexit\n", fields[1])
			args := append([]string{"-T"}, sshArgs...)
			res, err := runner.Run(ctx, "ssh", args, strings.NewReader(body))
			if err != nil {
				return added, err
			}
			if res.Code == 255 {
				return added, fmt.Errorf("installation of key #%d failed", i+1)
			}
			added++
		}
		if added == 0 {
			return 0, errors.New("no NetScreen-compatible DSA keys to install")
		}
		return added, nil
	}

	input := strings.Join(keys, "\n") + "\n"
	if opts.SFTP {
		return installSFTP(ctx, runner, sshArgs, path, input)
	}
	args := append([]string{}, sshArgs...)
	args = append(args, installKeysShell(path))
	res, err := runner.Run(ctx, "ssh", args, strings.NewReader(input))
	if err != nil {
		return 0, err
	}
	if res.Code != 0 {
		return 0, fmt.Errorf("remote key installation failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return len(keys), nil
}

func detectRemoteVersion(ctx context.Context, runner Runner, sshArgs []string) string {
	args := []string{"-v", "-o", "PreferredAuthentications=,", "-o", "ControlPath=none"}
	args = append(args, sshArgs...)
	res, err := runner.Run(ctx, "ssh", args, nil)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(append(res.Stdout, res.Stderr...)), "\n") {
		const marker = "remote software version "
		if idx := strings.Index(line, marker); idx >= 0 {
			return strings.TrimSpace(line[idx+len(marker):])
		}
	}
	return ""
}

func installKeysShell(path string) string {
	auth := shellSingleQuote(path)
	script := "cd; umask 077; AUTH=" + auth + "; mkdir -p \"$(dirname \"$AUTH\")\" && { [ ! -f \"$AUTH\" ] || [ -z \"$(tail -c 1 \"$AUTH\" 2>/dev/null)\" ] || echo >> \"$AUTH\"; } && cat >> \"$AUTH\" || exit 1; if type restorecon >/dev/null 2>&1; then restorecon -F \"$(dirname \"$AUTH\")\" \"$AUTH\"; fi"
	return "exec sh -c " + shellSingleQuote(script)
}

func installSFTP(ctx context.Context, runner Runner, sshArgs []string, path, input string) (int, error) {
	tmp, err := os.CreateTemp("", "ssh-copy-id-authorized-keys-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	getBatch := fmt.Sprintf("get %s %s\n", sftpPath(path), sftpPath(tmpPath))
	args := append([]string{}, sshArgs...)
	args = append([]string{"-b", "-"}, args...)
	res, err := runner.Run(ctx, "sftp", args, strings.NewReader(getBatch))
	if err != nil {
		return 0, err
	}
	existing := []byte{}
	if res.Code == 0 {
		existing, _ = os.ReadFile(tmpPath)
	}
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		existing = append(existing, '\n')
	}
	existing = append(existing, []byte(input)...)
	if err := os.WriteFile(tmpPath, existing, 0600); err != nil {
		return 0, err
	}
	putBatch := fmt.Sprintf("-mkdir %s\nput %s %s\n", sftpPath(filepath.Dir(path)), sftpPath(tmpPath), sftpPath(path))
	res, err = runner.Run(ctx, "sftp", args, strings.NewReader(putBatch))
	if err != nil {
		return 0, err
	}
	if res.Code != 0 {
		return 0, fmt.Errorf("sftp key installation failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return len(splitNonEmptyLines(input)), nil
}

func defaultPublicKey(home string) string {
	matches, _ := filepath.Glob(filepath.Join(home, ".ssh", "id*.pub"))
	filtered := matches[:0]
	for _, m := range matches {
		if !strings.HasSuffix(m, "-cert.pub") {
			filtered = append(filtered, m)
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		ai, aerr := os.Stat(filtered[i])
		bi, berr := os.Stat(filtered[j])
		if aerr != nil || berr != nil {
			return filtered[i] > filtered[j]
		}
		return ai.ModTime().After(bi.ModTime())
	})
	if len(filtered) == 0 {
		return ""
	}
	return filtered[0]
}

func parseArgs(args []string) (options, error) {
	var opts options
	var operands []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
			continue
		}
		switch {
		case arg == "-h" || arg == "-?":
			opts.Help = true
		case arg == "-f":
			opts.Force = true
		case arg == "-n":
			opts.DryRun = true
		case arg == "-s":
			opts.SFTP = true
		case arg == "-x":
			opts.Debug = true
		case arg == "-i":
			if opts.SeenID {
				return opts, errors.New("-i option must not be specified more than once")
			}
			opts.SeenID = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				remainingNonOptions := 0
				for _, rest := range args[i+1:] {
					if !strings.HasPrefix(rest, "-") {
						remainingNonOptions++
					}
				}
				if remainingNonOptions > 1 {
					i++
					opts.Identity = args[i]
				}
			}
		case strings.HasPrefix(arg, "-i="):
			if opts.SeenID {
				return opts, errors.New("-i option must not be specified more than once")
			}
			opts.SeenID = true
			opts.Identity = strings.TrimPrefix(arg, "-i=")
		case arg == "-o" || arg == "-p" || arg == "-F" || arg == "-t":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("%s requires an argument", arg)
			}
			i++
			if arg == "-t" {
				opts.TargetPath = args[i]
			} else {
				opts.SSHOptions = append(opts.SSHOptions, arg, args[i])
			}
		default:
			return opts, fmt.Errorf("unknown option %s", arg)
		}
	}
	if opts.Help {
		return opts, nil
	}
	if len(operands) == 0 {
		return opts, errors.New("missing target hostname")
	}
	if len(operands) != 1 {
		return opts, fmt.Errorf("Too many arguments. Expecting a target hostname, got: %s", strings.Join(operands, " "))
	}
	opts.Target = strings.TrimSuffix(operands[0], ":")
	return opts, nil
}

func splitNonEmptyLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func sftpPath(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func writeTempPublicKey(key string) (string, func(), error) {
	f, err := os.CreateTemp("", "ssh-copy-id-id-*")
	if err != nil {
		return "", nil, err
	}
	if _, err := f.WriteString(key + "\n"); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", nil, err
	}
	return f.Name(), func() { _ = os.Remove(f.Name()) }, nil
}
