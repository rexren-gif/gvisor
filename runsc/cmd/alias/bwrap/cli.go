// Copyright 2025 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bwrap

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
)

const (
	flagBind          = "bind"
	flagRoBind        = "ro-bind"
	flagTmpfs         = "tmpfs"
	flagUnshareNet    = "unshare-net"
	flagChdir         = "chdir"
	flagHelp          = "help"
	flagSetEnv        = "setenv"
	flagClearEnv      = "clearenv"
	flagUnsetEnv      = "unsetenv"
	flagUID           = "uid"
	flagGID           = "gid"
	flagUnshareUser   = "unshare-user"
	flagUserns        = "userns"
	flagUnshareIPC    = "unshare-ipc"
	flagUnsharePID    = "unshare-pid"
	flagUnshareUTS    = "unshare-uts"
	flagHostname      = "hostname"
	flagProc          = "proc"
	flagUnshareCgroup = "unshare-cgroup"
	flagUnshareAll    = "unshare-all"
	flagShareNet      = "share-net"
	flagCapDrop       = "cap-drop"
	flagCapAdd        = "cap-add"
	flagNewSession    = "new-session"
	flagDieWithParent = "die-with-parent"
	flagArgv0         = "argv0"
	flagPerms         = "perms"
	flagDir           = "dir"
	flagAsPID1        = "as-pid-1"
	flagDev           = "dev"
	flagArgs          = "args"
)

// Cli implements subcommands.Command for the "bwrap" command.
type Cli struct {
	// Placeholders for bwrap flags.
	bind          string
	roBind        string
	tmpfs         string
	unshareNet    bool
	chdir         string
	setEnv        string
	clearEnv      bool
	unsetEnv      string
	uid           int
	gid           int
	unshareUser   bool
	unshareIPC    bool
	unsharePID    bool
	unshareUTS    bool
	unshareCgroup bool
	unshareAll    bool
	hostname      string
	proc          string
	capDrop       string
	capAdd        string
	newSession    bool
	dieWithParent bool
	argv0         string
	perms         string
	dir           string
	asPID1        bool
	dev           string
	args          string
}

// Name implements subcommands.Command.Name.
func (*Cli) Name() string {
	return "bwrap"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*Cli) Synopsis() string {
	return "Bubblewrap-compatible sandboxing command."
}

// Usage implements subcommands.Command.Usage.
func (*Cli) Usage() string {
	return "bwrap [flags] <cmd> - runs command in gVisor sandbox with a bubblewrap-like cli.\n"
}

// SetFlags implements subcommands.Command.SetFlags.
func (c *Cli) SetFlags(f *flag.FlagSet) {
	f.StringVar(&c.bind, flagBind, "", "Bind mount SRC to DEST.")
	f.StringVar(&c.roBind, flagRoBind, "", "Read-only bind mount SRC to DEST.")
	f.StringVar(&c.tmpfs, flagTmpfs, "", "Mount tmpfs at DEST.")
	f.BoolVar(&c.unshareNet, flagUnshareNet, false, "Unshare network namespace.")
	f.StringVar(&c.chdir, flagChdir, "", "Change directory to DIR.")
	f.StringVar(&c.setEnv, flagSetEnv, "", "Set an environment variable")
	f.BoolVar(&c.clearEnv, flagClearEnv, false, "Unset all environment variables")
	f.StringVar(&c.unsetEnv, flagUnsetEnv, "", "Unset an environment variable")
	f.IntVar(&c.uid, flagUID, -1, "Custom uid in the sandbox (requires --unshare-user or --userns)")
	f.IntVar(&c.gid, flagGID, -1, "Custom gid in the sandbox (requires --unshare-user or --userns)")
	f.BoolVar(&c.unshareUser, flagUnshareUser, false, "Create new user namespace (may be automatically implied if not root)")
	f.BoolVar(&c.unshareIPC, flagUnshareIPC, false, "Create new ipc namespace")
	f.BoolVar(&c.unsharePID, flagUnsharePID, false, "Create new pid namespace")
	f.BoolVar(&c.unshareUTS, flagUnshareUTS, false, "Create new uts namespace")
	f.StringVar(&c.hostname, flagHostname, "", "Custom hostname in the sandbox")
	f.StringVar(&c.proc, flagProc, "", "Mount new procfs on DEST")
	f.BoolVar(&c.unshareCgroup, flagUnshareCgroup, false, "Create new cgroup namespace")
	f.BoolVar(&c.unshareAll, flagUnshareAll, false, "Unshare every namespace we support by default")
	f.StringVar(&c.capDrop, flagCapDrop, "", "Drop capabilities when running as privileged user")
	f.StringVar(&c.capAdd, flagCapAdd, "", "Add capabilities when running as privileged user")
	f.BoolVar(&c.newSession, flagNewSession, false, "Create a new terminal session")
	f.BoolVar(&c.dieWithParent, flagDieWithParent, false, "Kills with SIGKILL child process (COMMAND) when runsc or runsc's parent dies")
	f.StringVar(&c.argv0, flagArgv0, "", "Set argv[0] to VALUE before running the program")
	f.StringVar(&c.perms, flagPerms, "", "Set permissions of the next argument (--tmpfs, --dir)")
	f.StringVar(&c.dir, flagDir, "", "Create dir at DEST")
	f.BoolVar(&c.asPID1, flagAsPID1, false, "Do not install a reaper process with PID=1")
	f.StringVar(&c.dev, flagDev, "", "Mount new dev on DEST")
	f.StringVar(&c.args, flagArgs, "", "Read more options from FD, as NUL-separated strings")

	// Override the default usage function to print the custom usage message.
	f.Usage = func() {
		fmt.Fprint(f.Output(), c.Usage())
		fmt.Fprint(f.Output(), "\nSupported flags:\n")
		f.VisitAll(func(fl *flag.Flag) {
			fmt.Fprintf(f.Output(), "  --%-20s %s\n", fl.Name, fl.Usage)
		})
	}
}

// FetchSpec implements util.SubCommand.FetchSpec.
func (c *Cli) FetchSpec(_ *config.Config, _ *flag.FlagSet) (string, *specs.Spec, error) {
	return "", nil, nil
}

// parseBwrapArgs parses the bwrap arguments and returns a bwrapConfig struct.
func parseBwrapArgs(bwrapArgs []string) (*bwrapConfig, error) {
	cfg := &bwrapConfig{
		Env: os.Environ(),
		UID: -1,
		GID: -1,
	}
	if err := cfg.parseOptions(bwrapArgs, false /* fromFD */); err != nil {
		return nil, err
	}

	cfg.resolveEnv()

	if len(cfg.Args) == 0 || cfg.Args[0] == "" {
		return nil, fmt.Errorf("bwrap: no command specified")
	}
	return cfg, nil
}

// parseOptions parses the options in args. When fromFD is false, args is the
// command line, and parseOptions sets c.Args to the command that follows the
// options. When fromFD is true, args is the data of an --args flag. Then "--"
// or the first argument that is not an option ends the options, and
// parseOptions ignores the remaining arguments.
func (c *bwrapConfig) parseOptions(args []string, fromFD bool) error {
	var err error
	for i := 0; i < len(args); {
		arg := args[i]

		// --perms only modifies the operation that immediately follows it.
		// --args gives the pending --perms to the first option in its data.
		if c.nextPerms != nil && arg != "--"+flagArgs && (!strings.HasPrefix(arg, "--") || !acceptsPerms(strings.TrimPrefix(arg, "--"))) {
			return fmt.Errorf("bwrap: --%s must be followed by an option that creates a file", flagPerms)
		}

		// "--" ends the options. On the command line, the arguments that
		// follow it are the command.
		if arg == "--" {
			if !fromFD {
				c.Args = args[i+1:]
			}
			return nil
		}
		if !strings.HasPrefix(arg, "--") {
			// Bwrap does not allow flags with `-` prefix.
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("bwrap: Unknown option: %s", arg)
			}
			// An argument that is not an option ends the options. On the
			// command line, it and the arguments that follow it are the
			// command.
			if !fromFD {
				c.Args = args[i:]
			}
			return nil
		}
		// Parse the flags.
		strippedArg := strings.TrimPrefix(arg, "--")
		switch strippedArg {
		case flagBind:
			i, err = c.parseBind(args, i)
		case flagRoBind:
			i, err = c.parseRoBind(args, i)
		case flagTmpfs:
			i, err = c.parseTmpfs(args, i)
		case flagUnshareNet:
			i, err = c.parseUnshareNet(args, i)
		case flagShareNet:
			i, err = c.parseShareNet(args, i)
		case flagChdir:
			i, err = c.parseChdir(args, i)
		case flagSetEnv:
			i, err = c.parseSetEnv(args, i)
		case flagClearEnv:
			i, err = c.parseClearEnv(args, i)
		case flagUnsetEnv:
			i, err = c.parseUnsetEnv(args, i)
		case flagUID:
			i, err = c.parseUID(args, i)
		case flagGID:
			i, err = c.parseGID(args, i)
		case flagUnshareUser:
			i, err = c.parseUnshareUser(args, i)
		case flagUserns:
			i, err = c.parseUserns(args, i)
		case flagHostname:
			i, err = c.parseHostname(args, i)
		case flagUnshareIPC, flagUnsharePID, flagUnshareUTS, flagUnshareCgroup, flagNewSession, flagDieWithParent:
			i, err = c.parseNoopZeroArg(args, i)
		case flagProc:
			i, err = c.parseProc(args, i)
		case flagUnshareAll:
			i, err = c.parseUnshareAll(args, i)
		case flagCapDrop:
			i, err = c.parseCapDrop(args, i)
		case flagCapAdd:
			i, err = c.parseCapAdd(args, i)
		case flagArgv0:
			i, err = c.parseArgv0(args, i)
		case flagPerms:
			i, err = c.parsePerms(args, i)
		case flagDir:
			i, err = c.parseDir(args, i)
		case flagAsPID1:
			i, err = c.parseAsPID1(args, i)
		case flagDev:
			i, err = c.parseDev(args, i)
		case flagArgs:
			if fromFD {
				return fmt.Errorf("bwrap: --%s is not allowed in --%s data", flagArgs, flagArgs)
			}
			i, err = c.parseArgs(args, i)
		default:
			return fmt.Errorf("bwrap: Unknown option: %s", arg)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Cli) getBwrapArgs(args []string) []string {
	delimiter := c.Name()
	// Skip all arguments until the delimiter.
	for i, arg := range args {
		if arg == delimiter {
			return args[i+1:]
		}
	}
	return nil
}

// Execute implements subcommands.Command.Execute.
func (c *Cli) Execute(ctx context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	conf := args[0].(*config.Config)
	waitStatus := args[1].(*unix.WaitStatus)

	// Parse bwrap arguments.
	bwrapArgs := c.getBwrapArgs(os.Args)
	cfg, err := parseBwrapArgs(bwrapArgs)
	if err != nil {
		return util.Errorf("bwrap: %v", err)
	}
	cfg.runscConfig = conf
	// When called as `runsc bwrap`, arguments start at index 2.
	return do(ctx, cfg, waitStatus)
}

/*
Flags parsing functions below.
*/

func (c *bwrapConfig) parseBind(args []string, i int) (int, error) {
	if i+2 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 2 arguments", flagBind)
	}
	mnt, err := c.newMount(args[i+1], args[i+2], sandbox.MountTypeBind, false /* readOnly */)
	if err != nil {
		return i, err
	}
	c.Mounts = append(c.Mounts, mnt)
	return i + 3, nil
}

func (c *bwrapConfig) parseRoBind(args []string, i int) (int, error) {
	if i+2 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 2 arguments", flagRoBind)
	}
	mnt, err := c.newMount(args[i+1], args[i+2], sandbox.MountTypeBind, true /* readOnly */)
	if err != nil {
		return i, err
	}
	c.Mounts = append(c.Mounts, mnt)
	return i + 3, nil
}

func (c *bwrapConfig) parseTmpfs(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagTmpfs)
	}
	mnt, err := c.newMount("", args[i+1], sandbox.MountTypeTmpfs, false /* readOnly */)
	if err != nil {
		return i, err
	}
	mnt.Mode = c.takePerms()
	c.Mounts = append(c.Mounts, mnt)
	return i + 2, nil
}

// parseDir handles --dir DEST. It is a no-op
// when DEST exists, otherwise a mkdir in whatever filesystem holds DEST. When
// a bind mount declared before --dir covers DEST, that filesystem is on the
// host, so do() applies the same rules to the host path. Otherwise DEST lives
// in a sandbox filesystem that runsc cannot reach before the sandbox starts.
// DEST already exists there if an earlier mount sits at or below it, so --dir
// does nothing. If not, an empty tmpfs mounted at DEST stands in for the
// directory.
func (c *bwrapConfig) parseDir(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagDir)
	}
	dst := args[i+1]
	perms := c.takePerms()
	if bind, hostPath, ok := c.hostPath(dst); ok {
		dir := HostDir{Dest: dst, Path: hostPath, ReadOnly: bind.ReadOnly, Perms: defaultDirPerms}
		if perms != nil {
			dir.Perms = *perms
		}
		c.HostDirs = append(c.HostDirs, dir)
		return i + 2, nil
	}
	if c.hasMountAtOrBelow(dst) {
		return i + 2, nil
	}
	mnt, err := c.newMount("", dst, sandbox.MountTypeTmpfs, false /* readOnly */)
	if err != nil {
		return i, err
	}
	mnt.Mode = perms
	c.Mounts = append(c.Mounts, mnt)
	return i + 2, nil
}

func (c *bwrapConfig) parseUnshareNet(args []string, i int) (int, error) {
	c.UnshareNet = true
	return i + 1, nil
}

func (c *bwrapConfig) parseChdir(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("--%s takes 1 argument", flagChdir)
	}
	c.Chdir = args[i+1]
	return i + 2, nil
}

func (c *bwrapConfig) parseSetEnv(args []string, i int) (int, error) {
	if i+2 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 2 arguments", flagSetEnv)
	}
	c.Env = append(c.Env, args[i+1]+"="+args[i+2])
	return i + 3, nil
}

func (c *bwrapConfig) parseClearEnv(args []string, i int) (int, error) {
	pwd, err := c.mapCWD()
	if err != nil {
		return i, fmt.Errorf("bwrap: failed to get current working directory: %v", err)
	}
	c.Env = nil
	if pwd != "" {
		c.Env = []string{"PWD=" + pwd}
	}
	c.UnsetEnv = nil
	return i + 1, nil
}

func (c *bwrapConfig) parseUnsetEnv(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagUnsetEnv)
	}
	c.UnsetEnv = append(c.UnsetEnv, args[i+1])
	return i + 2, nil
}

func (c *bwrapConfig) parseUID(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagUID)
	}
	uid, err := strconv.ParseUint(args[i+1], 10, 32)
	if err != nil {
		return i, fmt.Errorf("bwrap: Invalid uid %v: %v", args[i+1], err)
	}
	c.UID = int(uid)

	return i + 2, nil
}

func (c *bwrapConfig) parseGID(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagGID)
	}
	gid, err := strconv.ParseUint(args[i+1], 10, 32)
	if err != nil {
		return i, fmt.Errorf("bwrap: Invalid gid %v: %v", args[i+1], err)
	}
	c.GID = int(gid)

	return i + 2, nil
}

func (c *bwrapConfig) parseUnshareUser(args []string, i int) (int, error) {
	c.UnshareUser = true
	return i + 1, nil
}

func (c *bwrapConfig) parseHostname(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagHostname)
	}
	c.Hostname = args[i+1]
	return i + 2, nil
}

func (c *bwrapConfig) parseProc(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("--%s takes 1 argument", flagProc)
	}

	dst := filepath.Clean(args[i+1])
	for _, m := range c.Mounts {
		if m.Type == sandbox.MountTypeProc && m.Destination == dst {
			return i + 2, nil
		}
	}
	mnt, err := c.newMount("", dst, sandbox.MountTypeProc, false /* readOnly */)
	if err != nil {
		return i, err
	}
	c.Mounts = append(c.Mounts, mnt)

	return i + 2, nil
}

// parseDev handles --dev DEST. gVisor's dev filesystem provides the device
// nodes and symlinks that bubblewrap bind mounts from the host, but only an
// empty pts directory, so a devpts is mounted at DEST/pts as bubblewrap does.
func (c *bwrapConfig) parseDev(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagDev)
	}

	dst := filepath.Clean(args[i+1])
	for _, m := range append(defaultMounts(), c.Mounts...) {
		if m.Type == sandbox.MountTypeDevtmpfs && m.Destination == dst {
			return i + 2, nil
		}
	}
	dev, err := c.newMount("", dst, sandbox.MountTypeDevtmpfs, false /* readOnly */)
	if err != nil {
		return i, err
	}
	pts, err := c.newMount("", filepath.Join(dst, "pts"), sandbox.MountTypeDevpts, false /* readOnly */)
	if err != nil {
		return i, err
	}
	c.Mounts = append(c.Mounts, dev, pts)

	return i + 2, nil
}

// TODO: b/518882196 - Support joining existing user namespaces.
// Currently, runsc cannot join an existing user namespace (specs.UserNamespace with Path != "").
func (c *bwrapConfig) parseUserns(args []string, i int) (int, error) {
	return i + 2, fmt.Errorf("bwrap: --userns is currently not supported by runsc")
}

// parseNoopZeroArg parses flags that are treated as no-ops.
//
// --unshare-ipc, --unshare-pid, --unshare-uts and --unshare-cgroup are no-ops
// because the Sentry already virtualizes those namespaces in every sandbox.
//
// --new-session is a no-op because its purpose is to block TIOCSTI input
// injection into the host terminal, and the Sentry leaves TIOCSTI
// unimplemented (see pkg/sentry/fsimpl/host/tty.go).
//
// --die-with-parent is a no-op because the sandbox init process is a
// /bin/sleep placeholder (see sandboxexec/sandbox/oci.go) and COMMAND runs as
// an exec inside it, so there is no parent-child relationship for
// PR_SET_PDEATHSIG to act on. do() instead bounds the sandbox lifetime with
// sandbox.Close(), which does not run if runsc is SIGKILLed.
//
// All are accepted for bubblewrap CLI compatibility.
func (c *bwrapConfig) parseNoopZeroArg(args []string, i int) (int, error) {
	return i + 1, nil
}

// parseAsPID1 handles --as-pid-1. The /bin/sleep placeholder is PID 1 of the
// sandbox and COMMAND runs as an exec inside it, so do() runs COMMAND in a new
// PID namespace where it is PID 1. The Sentry always gives the sandbox its own
// PID namespace, so this does not require --unshare-pid.
func (c *bwrapConfig) parseAsPID1(args []string, i int) (int, error) {
	c.AsPID1 = true
	return i + 1, nil
}

// TODO: Support --share-net once netstack has a rootless mode.
func (c *bwrapConfig) parseShareNet(args []string, i int) (int, error) {
	return i + 1, fmt.Errorf("bwrap: --%s is currently not supported by runsc", flagShareNet)
}

// Todo: - set unshare-user-try to true also after implementing it.
func (c *bwrapConfig) parseUnshareAll(args []string, i int) (int, error) {
	c.UnshareUser = true
	c.UnshareNet = true
	return i + 1, nil
}

func (c *bwrapConfig) parseCapDrop(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("--%s takes 1 argument", flagCapDrop)
	}
	c.CapOps = append(c.CapOps, &CapOp{Type: CapOpDrop, Cap: args[i+1]})
	return i + 2, nil
}

func (c *bwrapConfig) parseCapAdd(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("--%s takes 1 argument", flagCapAdd)
	}
	c.CapOps = append(c.CapOps, &CapOp{Type: CapOpAdd, Cap: args[i+1]})
	return i + 2, nil
}

func (c *bwrapConfig) parseArgv0(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes one argument", flagArgv0)
	}

	if args[i+1] == "" {
		return i, fmt.Errorf("bwrap: --%s does not support an empty value", flagArgv0)
	}

	if c.hasArgv0 {
		return i, fmt.Errorf("bwrap: --%s used multiple times", flagArgv0)
	}
	c.Argv0 = args[i+1]
	c.hasArgv0 = true
	return i + 2, nil
}

const maxPerms = 07777

func (c *bwrapConfig) parsePerms(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagPerms)
	}
	if c.nextPerms != nil {
		return i, fmt.Errorf("bwrap: --%s given twice for the same action", flagPerms)
	}
	perms, err := strconv.ParseUint(args[i+1], 8, 32)
	if err != nil || perms > maxPerms {
		return i, fmt.Errorf("bwrap: --%s takes an octal argument <= %#o", flagPerms, maxPerms)
	}
	p := uint32(perms)
	c.nextPerms = &p
	return i + 2, nil
}

// acceptsPerms reports whether the flag consumes a pending --perms value.
// --perms itself is included so that repeating it reports its own error.
//
// TODO: b/508701483 - bubblewrap also accepts --perms before --file, --bind-data
// and --ro-bind-data. Add them here as they are implemented.
func acceptsPerms(flagName string) bool {
	return flagName == flagTmpfs || flagName == flagDir || flagName == flagPerms
}

// parseArgs handles --args FD. It reads FD to the end and parses the
// NUL-separated strings in the data as options at the position of --args. A
// NUL after the last string is optional. The options in the data must be
// complete: a value of an option cannot come from the command line, and a
// --perms in the data must be followed by its operation in the data.
func (c *bwrapConfig) parseArgs(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return i, fmt.Errorf("bwrap: --%s takes 1 argument", flagArgs)
	}
	// The kernel takes a descriptor as a 32-bit value, so a larger number
	// refers to a different descriptor.
	fd, err := strconv.ParseInt(args[i+1], 10, 32)
	if err != nil || fd < 0 {
		return i, fmt.Errorf("bwrap: Invalid --%s fd %q", flagArgs, args[i+1])
	}
	data, err := readArgsFD(int(fd))
	if err != nil {
		return i, fmt.Errorf("bwrap: Can't read --%s fd %d: %v", flagArgs, fd, err)
	}
	var fdArgs []string
	if len(data) > 0 {
		fdArgs = strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
	}
	if err := c.parseOptions(fdArgs, true /* fromFD */); err != nil {
		return i, err
	}
	if c.nextPerms != nil {
		return i, fmt.Errorf("bwrap: --%s must be followed by an option that creates a file", flagPerms)
	}
	return i + 2, nil
}

// runscFDFlags are the global runsc flags that give runsc a descriptor of its
// own. Keep them in sync with the descriptor flags in runsc/cli/cli.go.
var runscFDFlags = []string{"log-fd", "debug-log-fd", "panic-log-fd", "coverage-fd"}

// readArgsFD reads fd to the end. fd must be a descriptor that runsc inherited
// and that no global runsc flag uses. runsc opens its own descriptors
// close-on-exec, and a descriptor that survived execve is not close-on-exec.
// When a stdio descriptor is closed at startup, the Go runtime opens /dev/null
// on it, so it reads as empty data. readArgsFD reads from a
// close-on-exec duplicate and closes fd, so that the runsc processes that run
// the sandbox do not keep it open. It does not close a stdio descriptor,
// because a file that runsc opens later can then get that number.
func readArgsFD(fd int) ([]byte, error) {
	for _, name := range runscFDFlags {
		if f := flag.Lookup(name); f != nil && f.Value.String() == strconv.Itoa(fd) {
			return nil, fmt.Errorf("runsc uses it for --%s", name)
		}
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return nil, err
	}
	if flags&unix.FD_CLOEXEC != 0 {
		return nil, fmt.Errorf("runsc did not inherit it")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if fd > 2 {
		unix.Close(fd)
	}
	f := os.NewFile(uintptr(dup), "")
	defer f.Close()
	return io.ReadAll(f)
}
