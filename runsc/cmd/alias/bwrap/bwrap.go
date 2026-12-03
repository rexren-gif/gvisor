// Copyright 2026 The gVisor Authors.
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

// Package bwrap implements a bubblewrap-compatible command line for running
// commands in a gVisor sandbox.
package bwrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
)

// generateUID generates a random ID for the runsc container.
func generateUID() string {
	return fmt.Sprintf("runsc-bwrap-%06d", rand.Int31n(1000000))
}

// CapOpType represents the type of capability operation.
type CapOpType string

const (
	// CapOpDrop represents a capability drop operation.
	CapOpDrop CapOpType = "drop"
	// CapOpAdd represents a capability add operation.
	CapOpAdd CapOpType = "add"
)

// CapOp represents a capability operation.
type CapOp struct {
	Type CapOpType
	Cap  string
}

// defaultDirPerms is the mode bubblewrap gives a --dir without --perms.
const defaultDirPerms = 0755

// HostDir is a --dir that a bind mount backs, so it is created on the host
// rather than mounted as a tmpfs.
type HostDir struct {
	// Dest is the sandbox path, as given on the command line.
	Dest string
	// Path is the host path behind Dest.
	Path string
	// ReadOnly reports whether the bind mount behind Dest is read-only.
	ReadOnly bool
	// Perms is the mode of the directory, from --perms or defaultDirPerms.
	Perms uint32
	// Root, if set, is a host directory that holds Path. Then make does not
	// follow symlinks below Root, and gives the directories in Parents their
	// mode and owner.
	Root string
	// Parents are directories between Root and Path that get a given mode
	// and owner when make creates them.
	Parents []HostDirParent
}

// HostDirParent is a directory between HostDir.Root and HostDir.Path with a
// given mode and owner.
type HostDirParent struct {
	// Path is relative to HostDir.Root.
	Path string
	Mode uint32
	UID  int
	GID  int
}

// bwrapConfig represents the configuration for the bwrap sandbox.
type bwrapConfig struct {
	Mounts      []sandbox.Mount
	HostDirs    []HostDir
	CapOps      []*CapOp
	UnshareNet  bool
	Args        []string
	Chdir       string
	runscConfig *config.Config
	Env         []string
	UnsetEnv    []string
	UID         int
	GID         int
	UnshareUser bool
	Hostname    string
	Argv0       string
	AsPID1      bool
	hasArgv0    bool
	nextPerms   *uint32
	// PrintVersion reports whether to print the version instead of running a
	// command.
	PrintVersion bool

	// overlaySrcs are the --overlay-src layers that the next overlay option
	// takes, from bottom to top.
	overlaySrcs []string
}

// String returns a string representation of the bwrapConfig.
func (c *bwrapConfig) String() string {
	j, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		panic(fmt.Sprintf("failed to marshal bwrapConfig to JSON: %v", err))
	}
	return string(j)
}

// defaultMounts are the filesystems bwrap provides in every sandbox.
func defaultMounts() []sandbox.Mount {
	return []sandbox.Mount{
		{Destination: "/proc", Type: sandbox.MountTypeProc},
		{Destination: "/sys", Type: sandbox.MountTypeSysfs},
		{Destination: "/dev", Type: sandbox.MountTypeDevtmpfs},
		{Destination: "/dev/pts", Type: sandbox.MountTypeDevpts},
		{Destination: "/sys/fs/cgroup", Type: sandbox.MountTypeCgroup},
		{Destination: "/tmp", Type: sandbox.MountTypeTmpfs},
	}
}

// newMount creates a mount for the sandbox bindings.
func (c *bwrapConfig) newMount(src, dst string, mountType sandbox.MountType, readOnly bool) (sandbox.Mount, error) {
	if dst == "" {
		return sandbox.Mount{}, fmt.Errorf("bwrap: destination path is empty")
	}
	dst = filepath.Clean(dst)
	if mountType != sandbox.MountTypeBind {
		return sandbox.Mount{Type: mountType, Destination: dst}, nil
	}
	absSrc, err := filepath.Abs(src)
	if err != nil {
		return sandbox.Mount{}, fmt.Errorf("bwrap: Can't get absolute path for source path %v: %v", src, err)
	}
	if _, err := os.Stat(src); err != nil {
		return sandbox.Mount{}, fmt.Errorf("bwrap: Can't find source path %v: %v", absSrc, err)
	}
	m := sandbox.Mount{
		Type:        sandbox.MountTypeBind,
		Source:      absSrc,
		Destination: dst,
		ReadOnly:    readOnly,
	}
	if absSrc == "/" {
		m.Recursive, m.Private, m.NoSuid, m.NoDev = true, true, true, true
	}
	return m, nil
}

// getRootMount returns the root mount if it exists.
func (c *bwrapConfig) getRootMount() (sandbox.Mount, bool) {
	for _, m := range c.Mounts {
		if m.Destination == "/" {
			return m, true
		}
	}
	return sandbox.Mount{}, false
}

// subDirPath returns the absolute path of a child path
// if it is a subpath of the parent path.
func (c *bwrapConfig) subDirPath(parent, child string) (string, bool) {
	// Empty paths are not valid.
	if parent == "" || child == "" {
		return "", false
	}
	splitFunc := func(c rune) bool {
		return c == filepath.Separator
	}
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return "", false
	}
	parentParts := strings.FieldsFunc(absParent, splitFunc)

	absChild, err := filepath.Abs(child)
	if err != nil {
		return "", false
	}
	childParts := strings.FieldsFunc(absChild, splitFunc)

	if len(childParts) < len(parentParts) {
		return "", false
	}
	for i := 0; i < len(parentParts); i++ {
		if parentParts[i] != childParts[i] {
			return "", false
		}
	}
	return filepath.Join(parent, filepath.Join(childParts[len(parentParts):]...)), true
}

// mapCWD maps the current working directory to the sandbox directory.
// Follows similar logic as bwrap.
func (c *bwrapConfig) mapCWD() (string, error) {
	cwd := ""
	if c.Chdir != "" {
		cwd = c.Chdir
	} else {
		hostCWD, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to get current working directory: %v", err)
		}
		cwd = hostCWD
	}
	for _, m := range c.Mounts {
		if m.Source == "" {
			continue
		}
		if path, ok := c.subDirPath(m.Source, cwd); ok {
			return filepath.Join(m.Destination, strings.TrimPrefix(path, m.Source)), nil
		}
	}
	return "/", nil
}

// hostPath maps a sandbox path to the host path behind it. Mounts stack in
// command-line order, so the most recent mount that covers path decides: a
// bind mount yields its source plus the rest of path, while any other mount
// type, or no mount at all, means the path exists only inside the sandbox.
func (c *bwrapConfig) hostPath(path string) (bind sandbox.Mount, host string, ok bool) {
	path = filepath.Clean(path)
	for i := len(c.Mounts) - 1; i >= 0; i-- {
		m := c.Mounts[i]
		rel, err := filepath.Rel(m.Destination, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		if m.Type != sandbox.MountTypeBind {
			return sandbox.Mount{}, "", false
		}
		return m, filepath.Join(m.Source, rel), true
	}
	return sandbox.Mount{}, "", false
}

// coveringMount returns the mount declared so far that holds path, and path
// relative to its destination. The sandbox puts mounts in place in the order
// of the length of their destinations, so the mount that holds path is the
// one with the longest destination at or above path, and the last one
// declared of those.
func (c *bwrapConfig) coveringMount(path string) (m sandbox.Mount, rel string, ok bool) {
	path = filepath.Clean(path)
	best := -1
	for i, m := range c.Mounts {
		r, err := filepath.Rel(m.Destination, path)
		if err != nil || r == ".." || strings.HasPrefix(r, "../") {
			continue
		}
		if best < 0 || len(filepath.Clean(m.Destination)) >= len(filepath.Clean(c.Mounts[best].Destination)) {
			best, rel = i, r
		}
	}
	if best < 0 {
		return sandbox.Mount{}, "", false
	}
	return c.Mounts[best], rel, true
}

// hasCoveringOverlay reports whether any mount declared so far at or above
// path is an overlay mount.
func (c *bwrapConfig) hasCoveringOverlay(path string) bool {
	path = filepath.Clean(path)
	for _, m := range c.Mounts {
		if m.Type != sandbox.MountTypeOverlay {
			continue
		}
		r, err := filepath.Rel(m.Destination, path)
		if err == nil && r != ".." && !strings.HasPrefix(r, "../") {
			return true
		}
	}
	return false
}

// overlayFile is the type of file that an overlay shows at a path.
type overlayFile int

const (
	// overlayMissing is no file.
	overlayMissing overlayFile = iota
	// overlayDir is a directory.
	overlayDir
	// overlayNonDir is a file that is not a directory.
	overlayNonDir
	// overlayUnknown is a path that runsc cannot look up on the host: the
	// path has a symlink, a host mount point, or a whiteout in the upper
	// directory.
	overlayUnknown
)

// overlayLookup returns the type of file that the overlay mount ovl shows at
// the relative path rel. It walks the host directories of the layers using
// directory file descriptors without following symlinks, from the upper
// directory to the bottom layer. A character device 0:0 in a layer hides the
// files at its path in the layers below, and a directory with the
// "user.overlay.opaque" extended attribute set to "y" hides the directories
// at its path in the layers below. The sandbox does not see host mounts in a
// layer, and overlayLookup does not follow symlinks, so it returns
// overlayUnknown for a path through either of them.
//
// For a missing file, parents holds the directories in the path that the
// lower layers supply and the upper directory does not have, from the top
// down: the overlay shows them with the mode and owner of the lower
// directory.
func overlayLookup(ovl sandbox.Mount, rel string) (kind overlayFile, parents []HostDirParent, err error) {
	rel = filepath.Clean(rel)
	if rel == "." {
		return overlayDir, nil, nil
	}
	if rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return overlayMissing, nil, fmt.Errorf("invalid relative path %q", rel)
	}

	// layer is a host directory pinned by fd that the overlay merges at the
	// current path.
	type layer struct {
		fd    int
		mount uint64
		upper bool
	}
	var opened []int
	defer func() {
		for _, fd := range opened {
			unix.Close(fd)
		}
	}()
	var layers []layer
	add := func(root string, upper bool) error {
		fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		opened = append(opened, fd)
		mount, err := hostMountOfFD(fd)
		if err != nil {
			return err
		}
		layers = append(layers, layer{fd: fd, mount: mount, upper: upper})
		return nil
	}
	if ovl.Upper != "" {
		if err := add(ovl.Upper, true); err != nil {
			return overlayMissing, nil, err
		}
	}
	for i := len(ovl.Lowers) - 1; i >= 0; i-- {
		if err := add(ovl.Lowers[i], false); err != nil {
			return overlayMissing, nil, err
		}
	}
	cur := ""
	for _, name := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, name)
		var dirs []layer
		var top unix.Statx_t
		for _, l := range layers {
			var stx unix.Statx_t
			if err := unix.Statx(l.fd, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &stx); err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return overlayMissing, nil, err
			}
			// Detect host mount crossings for any file type before
			// interpreting the entry.
			if mountOfStatx(&stx) != l.mount {
				return overlayUnknown, nil, nil
			}
			switch {
			case stx.Mode&unix.S_IFMT == unix.S_IFLNK:
				if len(dirs) == 0 {
					return overlayUnknown, nil, nil
				}
			case stx.Mode&unix.S_IFMT == unix.S_IFCHR && stx.Rdev_major == 0 && stx.Rdev_minor == 0:
				if l.upper {
					return overlayUnknown, nil, nil
				}
			case stx.Mode&unix.S_IFMT != unix.S_IFDIR:
				if len(dirs) == 0 {
					return overlayNonDir, nil, nil
				}
			default:
				childFD, err := unix.Openat(l.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				pathOnly := false
				if errors.Is(err, unix.EACCES) {
					pathOnly = true
					childFD, err = unix.Openat(l.fd, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				}
				if err != nil {
					if errors.Is(err, unix.ENOENT) {
						continue
					}
					if errors.Is(err, unix.ELOOP) {
						return overlayUnknown, nil, nil
					}
					return overlayMissing, nil, err
				}
				opened = append(opened, childFD)
				var childStx unix.Statx_t
				if err := unix.Statx(childFD, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &childStx); err != nil {
					return overlayMissing, nil, err
				}
				if mountOfStatx(&childStx) != l.mount {
					return overlayUnknown, nil, nil
				}
				if len(dirs) == 0 {
					top = childStx
				}
				dirs = append(dirs, layer{fd: childFD, mount: l.mount, upper: l.upper})
				buf := make([]byte, 1)
				var n int
				if pathOnly {
					n, err = unix.Getxattr(fmt.Sprintf("/proc/self/fd/%d", childFD), "user.overlay.opaque", buf)
				} else {
					n, err = unix.Fgetxattr(childFD, "user.overlay.opaque", buf)
				}
				if err != nil || n != 1 || buf[0] != 'y' {
					continue
				}
			}
			// The file hides the layers below it.
			break
		}
		if len(dirs) == 0 {
			return overlayMissing, parents, nil
		}
		if ovl.Upper != "" && !dirs[0].upper {
			parents = append(parents, HostDirParent{
				Path: cur,
				Mode: uint32(top.Mode) &^ unix.S_IFMT,
				UID:  int(top.Uid),
				GID:  int(top.Gid),
			})
		}
		layers = dirs
	}
	return overlayDir, nil, nil
}

// mountOfStatx returns a number that identifies the host mount from stx: the
// mount ID, or the device number on hosts that do not report mount IDs.
func mountOfStatx(stx *unix.Statx_t) uint64 {
	if stx.Mask&unix.STATX_MNT_ID != 0 {
		return stx.Mnt_id
	}
	return unix.Mkdev(stx.Dev_major, stx.Dev_minor)
}

// hostMountOfFD returns the host mount identifier of the file pinned by fd.
func hostMountOfFD(fd int) (uint64, error) {
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &stx); err != nil {
		return 0, err
	}
	return mountOfStatx(&stx), nil
}

// hasMountAtOrBelow reports whether the sandbox already has a directory at
// path because of the mounts declared so far: path is the root, a mount
// point, or a parent of one.
func (c *bwrapConfig) hasMountAtOrBelow(path string) bool {
	path = filepath.Clean(path)
	if path == "/" {
		return true
	}
	for _, m := range c.Mounts {
		rel, err := filepath.Rel(path, m.Destination)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return true
		}
	}
	return false
}

// userNamespace returns the namespace and the user options implied by
// --unshare-user, --uid and --gid.
func (c *bwrapConfig) userNamespace(sudoUID, sudoGID uint32) []sandbox.Option {
	hostUID := os.Getuid()
	targetUID := hostUID
	if c.UID != -1 {
		targetUID = c.UID
	}
	hostGID := os.Getgid()
	targetGID := hostGID
	if c.GID != -1 {
		targetGID = c.GID
	}

	uidMappings := []specs.LinuxIDMapping{
		{ContainerID: uint32(targetUID), HostID: sudoUID, Size: 1},
	}
	gidMappings := []specs.LinuxIDMapping{
		{ContainerID: uint32(targetGID), HostID: sudoGID, Size: 1},
	}

	// When runsc is executed by root (hostUID == 0), gVisor's Gofer initialization requires Container 0:0
	// to be mapped to Host 0:0 so the Gofer process can successfully call setuid(0)/setgid(0).
	// TODO(gvisor.dev/issue/13747): Have the sandbox bindings add the 0:0 mapping for root sandboxes with a user namespace.
	if hostUID == 0 {
		if targetUID != 0 {
			uidMappings = append(uidMappings, specs.LinuxIDMapping{ContainerID: 0, HostID: 0, Size: 1})
		}
		if targetGID != 0 {
			gidMappings = append(gidMappings, specs.LinuxIDMapping{ContainerID: 0, HostID: 0, Size: 1})
		}
	}

	return []sandbox.Option{
		sandbox.WithUser(uint32(targetUID), uint32(targetGID)),
		sandbox.WithIDMappings(uidMappings, gidMappings),
	}
}

// prepareSandbox validates the sandbox options before creating host directories.
func (c *bwrapConfig) prepareSandbox() ([]sandbox.Option, error) {
	if c.UID != -1 && !c.UnshareUser {
		return nil, fmt.Errorf("bwrap: Specifying --uid requires --unshare-user")
	}
	if c.GID != -1 && !c.UnshareUser {
		return nil, fmt.Errorf("bwrap: Specifying --gid requires --unshare-user")
	}

	cwd, err := c.mapCWD()
	if err != nil {
		return nil, fmt.Errorf("failed to map current working directory: %v", err)
	}

	network := sandbox.NetworkModeHost
	if c.UnshareNet {
		network = sandbox.NetworkModeNone
	}

	opts := []sandbox.Option{
		sandbox.WithID(generateUID()),
		sandbox.WithWorkingDir(cwd),
		// A bubblewrap sandbox holds only what the command line asks for.
		sandbox.WithoutLinuxSystemMounts(),
		sandbox.WithoutHostBinaryMounts(),
		sandbox.WithoutBaseEnv(),
		sandbox.WithEnv(c.Env...),
		// TODO: b/508701483 - Fix support for network args.
		sandbox.WithNetwork(network),
	}
	opts = append(opts,
		sandbox.WithStateDir(c.runscConfig.RootDir),
	)
	if c.runscConfig.Debug {
		opts = append(opts, sandbox.WithDebug(c.runscConfig.DebugLog))
	}
	if c.Hostname != "" {
		opts = append(opts, sandbox.WithHostname(c.Hostname))
	}

	hasOverlay := slices.ContainsFunc(c.Mounts, func(m sandbox.Mount) bool { return m.Type == sandbox.MountTypeOverlay })
	var mounts []sandbox.Mount
	if rootMount, ok := c.getRootMount(); ok {
		// The sandbox prepares the overlay layers in the root filesystem
		// that the gofer serves, which must be the default tmpfs.
		if hasOverlay {
			if rootMount.Type == sandbox.MountTypeBind {
				return nil, fmt.Errorf("bwrap: runsc does not support overlay options together with a bind mount at /")
			}
			return nil, fmt.Errorf("bwrap: runsc does not support overlay options together with a mount at /")
		}
		opts = append(opts, sandbox.WithRootfs(rootMount.Source, rootMount.ReadOnly))
	} else {
		mounts = append(mounts, sandbox.Mount{Destination: "/", Type: sandbox.MountTypeTmpfs})
	}
	mounts = append(mounts, defaultMounts()...)
	mounts = append(mounts, c.Mounts...)
	opts = append(opts, sandbox.WithMount(mounts...))

	var namespaces []specs.LinuxNamespace
	// Leave ownership unchanged without a user namespace. Otherwise the mapped
	// user must own new host directories so it can enter them even with mode 0700.
	dirUID, dirGID := -1, -1
	if c.UnshareUser {
		sudoUID, err := getEnvID("SUDO_UID", uint32(os.Getuid()))
		if err != nil {
			return nil, err
		}
		sudoGID, err := getEnvID("SUDO_GID", uint32(os.Getgid()))
		if err != nil {
			return nil, err
		}
		namespaces = append(namespaces, specs.LinuxNamespace{Type: specs.UserNamespace})
		opts = append(opts, c.userNamespace(sudoUID, sudoGID)...)
		dirUID, dirGID = int(sudoUID), int(sudoGID)
	}
	opts = append(opts, sandbox.WithNamespaces(namespaces...))

	caps := specutils.AllCapabilities()
	for _, capOp := range c.CapOps {
		normCap, err := normalizeCap(capOp.Cap)
		if err != nil {
			return nil, err
		}
		switch capOp.Type {
		case CapOpAdd:
			addCapability(caps, normCap)
		case CapOpDrop:
			dropCapability(caps, normCap)
		}
	}
	opts = append(opts, sandbox.WithCapabilities(caps))

	// Validate overlay options and spec constraints before creating host
	// directories so rejected invocations leave the host untouched.
	if hasOverlay {
		if _, err := sandbox.DebugSpec(opts...); err != nil {
			return nil, fmt.Errorf("bwrap: %w", err)
		}
	}

	if err := c.makeHostDirs(dirUID, dirGID); err != nil {
		return nil, err
	}
	return opts, nil
}

// makeHostDirs applies every --dir that a bind mount backs, as bubblewrap's
// --dir would inside the sandbox: an existing directory is left as it
// is, a missing one is created along with its parents, and a missing one
// under a read-only bind fails with EROFS. The directories outlive the
// sandbox, as they do with bubblewrap.
func (c *bwrapConfig) makeHostDirs(uid, gid int) (retErr error) {
	var batch beneathBatch
	defer func() { batch.close(retErr != nil) }()
	for _, d := range c.HostDirs {
		if d.Root != "" {
			if err := batch.add(d, uid, gid); err != nil {
				return fmt.Errorf("bwrap: Can't mkdir %s: %v", d.Dest, err)
			}
			continue
		}
		if err := d.make(uid, gid); err != nil {
			return fmt.Errorf("bwrap: Can't mkdir %s: %v", d.Dest, err)
		}
	}
	if dest, err := batch.applyModes(); err != nil {
		return fmt.Errorf("bwrap: Can't mkdir %s: %v", dest, err)
	}
	return nil
}

// make creates d on the host unless it already exists. Every directory it
// creates is handed to uid:gid.
func (d HostDir) make(uid, gid int) error {
	if d.Root != "" {
		return d.makeBeneath(uid, gid)
	}
	if info, err := os.Stat(d.Path); err == nil {
		if !info.IsDir() {
			return unix.ENOTDIR
		}
		return nil
	}
	if d.ReadOnly {
		return unix.EROFS
	}
	// Collect the missing parents, nearest first, then create them from the
	// top down.
	var parents []string
	for p := filepath.Dir(d.Path); p != "/"; p = filepath.Dir(p) {
		if _, err := os.Stat(p); err == nil {
			break
		}
		parents = append(parents, p)
	}
	for i := len(parents) - 1; i >= 0; i-- {
		if err := mkdir(parents[i], d.parentPerms(), uid, gid); err != nil {
			return err
		}
	}
	return mkdir(d.Path, d.Perms, uid, gid)
}

// createdHostDir records a directory created by beneathBatch so its target
// mode can be applied once all directories are created, or rolled back on
// failure.
type createdHostDir struct {
	dest     string
	parentFD int
	name     string
	fd       int
	mode     uint32
}

// beneathBatch creates directories under their respective Roots with mode 0700
// first and applies final modes bottom-up in applyModes, so sibling --dir
// entries can share a newly copied-up read-only parent directory.
type beneathBatch struct {
	created []createdHostDir
	fds     []int
}

func (b *beneathBatch) add(d HostDir, uid, gid int) error {
	rel, err := filepath.Rel(d.Root, d.Path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return fmt.Errorf("%s is not below %s", d.Path, d.Root)
	}
	parents := make(map[string]HostDirParent, len(d.Parents))
	for _, p := range d.Parents {
		parents[p.Path] = p
	}
	dirFD, err := unix.Open(d.Root, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	b.fds = append(b.fds, dirFD)
	rootMount, err := hostMountOfFD(dirFD)
	if err != nil {
		return err
	}
	names := strings.Split(rel, "/")
	cur := ""
	for i, name := range names {
		cur = filepath.Join(cur, name)
		fd, err := unix.Openat(dirFD, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			b.fds = append(b.fds, fd)
			mount, err := hostMountOfFD(fd)
			if err != nil {
				return err
			}
			if mount != rootMount {
				return unix.EXDEV
			}
			dirFD = fd
			continue
		}
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
		mode, dirUID, dirGID := d.parentPerms(), uid, gid
		p, copied := parents[cur]
		switch {
		case copied:
			mode, dirUID, dirGID = p.Mode, p.UID, p.GID
		case i == len(names)-1:
			mode = d.Perms
		}
		if err := unix.Mkdirat(dirFD, name, 0700); err != nil {
			return err
		}
		fd, err = unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR)
			return err
		}
		b.fds = append(b.fds, fd)
		mount, err := hostMountOfFD(fd)
		if err != nil {
			unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR)
			return err
		}
		if mount != rootMount {
			return unix.EXDEV
		}
		b.created = append(b.created, createdHostDir{dest: d.Dest, parentFD: dirFD, name: name, fd: fd, mode: mode})
		if err := unix.Fchown(fd, dirUID, dirGID); err != nil {
			return fmt.Errorf("changing the owner of %s to %d:%d: %w", filepath.Join(d.Root, cur), dirUID, dirGID, err)
		}
		if !copied {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				return err
			}
			b.created[len(b.created)-1].mode |= st.Mode & unix.S_ISGID
		}
		dirFD = fd
	}
	return nil
}

func (b *beneathBatch) applyModes() (string, error) {
	for i := len(b.created) - 1; i >= 0; i-- {
		if err := unix.Fchmod(b.created[i].fd, b.created[i].mode); err != nil {
			return b.created[i].dest, err
		}
	}
	return "", nil
}

func (b *beneathBatch) close(rollback bool) {
	if rollback {
		// Restore writable modes top-down before unlinking bottom-up so
		// rollback succeeds even after a restrictive mode was applied.
		for i := range b.created {
			unix.Fchmod(b.created[i].fd, 0700)
		}
		for i := len(b.created) - 1; i >= 0; i-- {
			unix.Unlinkat(b.created[i].parentFD, b.created[i].name, unix.AT_REMOVEDIR)
		}
	}
	for _, fd := range b.fds {
		unix.Close(fd)
	}
	b.created = nil
	b.fds = nil
}

// makeBeneath creates d below d.Root, one directory at a time, and does not
// follow symlinks. A directory in d.Parents gets its mode and owner. Other
// new directories go to uid:gid, with d.Perms for d.Path and parentPerms for
// its parents, and keep a set-group-ID bit inherited from the parent. The
// modes are set last, so that a mode without write permission does not stop
// the creation of the directories below. On failure, makeBeneath deletes the
// directories that it created.
func (d HostDir) makeBeneath(uid, gid int) (retErr error) {
	var batch beneathBatch
	defer func() { batch.close(retErr != nil) }()
	if err := batch.add(d, uid, gid); err != nil {
		return err
	}
	_, err := batch.applyModes()
	return err
}

// parentPerms returns the mode bubblewrap gives the parents it creates for d:
// 0755, minus the group and other bits that d itself does not grant.
func (d HostDir) parentPerms() uint32 {
	perms := uint32(0755)
	if d.Perms&0070 == 0 {
		perms &^= 0050
	}
	if d.Perms&0007 == 0 {
		perms &^= 0005
	}
	return perms
}

// mkdir creates path with mode perms and hands it to uid:gid. bubblewrap
// clears its umask while it sets up the sandbox, so the umask runsc inherits
// must not narrow perms: a chmod after mkdir(2) restores any bits it masked,
// keeping a setgid bit inherited from the parent as mkdir(2) would. A path
// that appeared in the meantime is left as it is.
func mkdir(path string, perms uint32, uid, gid int) error {
	if err := unix.Mkdir(path, perms); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return err
	}
	return unix.Chmod(path, perms|st.Mode&unix.S_ISGID)
}

// do runs the command in a gVisor sandbox and records its exit status.
func do(ctx context.Context, c *bwrapConfig, waitStatus *unix.WaitStatus) subcommands.ExitStatus {
	opts, err := c.prepareSandbox()
	if err != nil {
		return util.Errorf("%v", err)
	}
	// Configure the sandbox to invoke the current runsc executable.
	if err := os.Setenv(sandbox.RunscPathEnvVar, specutils.ExePath); err != nil {
		return util.Errorf("bwrap: %v", err)
	}

	sb, err := sandbox.New(ctx, opts...)
	if err != nil {
		return util.Errorf("bwrap: %v", err)
	}
	defer func() {
		if err := sb.Close(ctx); err != nil {
			log.Warningf("bwrap: failed to clean up sandbox: %v", err)
		}
	}()

	execOpts := []sandbox.ExecOption{
		sandbox.WithExecStdio(os.Stdin, os.Stdout, os.Stderr),
		sandbox.WithExecSignalRelay(),
	}
	if c.AsPID1 {
		execOpts = append(execOpts, sandbox.WithExecNewPIDNamespace())
	}
	argv := c.Args
	if c.hasArgv0 {
		// bwrap names the program with COMMAND and lets --argv0 replace argv[0],
		// so pass the program path separately from the argv it runs with.
		execOpts = append(execOpts, sandbox.WithExecPath(argv[0]))
		argv = append([]string{c.Argv0}, argv[1:]...)
	}

	res, err := sb.Exec(ctx, argv, execOpts...)
	if err != nil {
		return util.Errorf("bwrap: %v", err)
	}
	*waitStatus = unix.WaitStatus(res.ExitCode << 8)
	return subcommands.ExitSuccess
}

// getEnvID returns fallback when the variable is unset. Invalid IDs
// must not silently select a different host user or group.
func getEnvID(key string, fallback uint32) (uint32, error) {
	s, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s=%q: %w", key, s, err)
	}
	// Linux reserves the all-ones ID; it cannot identify a host user or group.
	if v < 0 || v >= math.MaxUint32 {
		return 0, fmt.Errorf("%s=%q: %w", key, s, strconv.ErrRange)
	}
	return uint32(v), nil
}

func (c *bwrapConfig) resolveEnv() {
	var env []string
	for _, e := range c.Env {
		if strings.Contains(e, "=") {
			env = append(env, e)
		}
	}
	for _, e := range c.UnsetEnv {
		for i, v := range env {
			if strings.HasPrefix(v, e+"=") {
				env = append(env[:i], env[i+1:]...)
				break
			}
		}
	}
	c.Env = env
}

// normalizeCap normalizes a capability name to uppercase and prepends "CAP_"
// if necessary. "ALL" is treated as a special CLI keyword and returned as-is.
func normalizeCap(capName string) (string, error) {
	normCap := strings.ToUpper(strings.TrimSpace(capName))
	if normCap != "ALL" {
		if !strings.HasPrefix(normCap, "CAP_") {
			normCap = "CAP_" + normCap
		}
		if !isKnownCapability(normCap) {
			return "", fmt.Errorf("bwrap: unknown cap: %s", capName)
		}
	}
	return normCap, nil
}

// isKnownCapability checks if capName is a valid Linux capability known to gVisor.
func isKnownCapability(capName string) bool {
	for _, c := range specutils.AllCapabilities().Bounding {
		if c == capName {
			return true
		}
	}
	return false
}

// addCapability adds a single capability to all 5 capability sets.
// This is used by bwrap to support re-adding capabilities after --cap-drop ALL.
// If capName is "ALL" (a CLI keyword for --cap-add ALL), every capability is
// restored, which is a no-op unless a previous --cap-drop removed some.
func addCapability(caps *specs.LinuxCapabilities, capName string) {
	if capName == "ALL" {
		*caps = *specutils.AllCapabilities()
		return
	}

	addUnique := func(set []string) []string {
		for _, c := range set {
			if c == capName {
				return set
			}
		}
		return append(set, capName)
	}
	caps.Bounding = addUnique(caps.Bounding)
	caps.Effective = addUnique(caps.Effective)
	caps.Inheritable = addUnique(caps.Inheritable)
	caps.Permitted = addUnique(caps.Permitted)
	caps.Ambient = addUnique(caps.Ambient)
}

// dropCapability removes a capability from all 5 capability sets.
//
// If capName is "ALL" (a CLI keyword for --cap-drop ALL), all capability
// sets are cleared. This logic is kept in bwrap rather than specutils because
// "ALL" is not a valid Linux capability name, and bwrap uniquely supports
// dropping all capabilities and subsequently re-adding specific ones via --cap-add.
func dropCapability(caps *specs.LinuxCapabilities, capName string) {
	if capName == "ALL" {
		caps.Bounding = nil
		caps.Effective = nil
		caps.Inheritable = nil
		caps.Permitted = nil
		caps.Ambient = nil
		return
	}
	specutils.DropCapability(caps, capName)
}

// takePerms returns the pending --perms value if one was given, otherwise nil,
// and clears the pending value either way. A nil result leaves the mount at the
// filesystem's own default mode, which is 01777 for tmpfs.
func (c *bwrapConfig) takePerms() *uint32 {
	perms := c.nextPerms
	c.nextPerms = nil
	return perms
}
