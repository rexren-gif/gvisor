// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sandbox_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
)

func TestSpec(t *testing.T) {
	for _, netMode := range []sandbox.NetworkMode{sandbox.NetworkModeNone, sandbox.NetworkModeHost, sandbox.NetworkModeSandbox} {
		t.Run(string(netMode), func(t *testing.T) {
			spec, err := sandbox.DebugSpec(sandbox.WithNetwork(netMode))
			if err != nil {
				t.Fatalf("DebugSpec(netMode=%v) failed: %v", netMode, err)
			}

			if spec.Version != "1.0.0" {
				t.Errorf("spec.Version = %q, want %q", spec.Version, "1.0.0")
			}
			if spec.Root == nil || spec.Root.Path != "rootfs" {
				t.Errorf("spec.Root.Path is not 'rootfs', got: %+v", spec.Root)
			}
			if spec.Root.Readonly {
				t.Errorf("spec.Root.Readonly is true, want false")
			}
			if spec.Linux == nil {
				t.Fatalf("spec.Linux is nil")
			}

			var expectedNamespaces []specs.LinuxNamespace
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.PIDNamespace})
			if netMode == sandbox.NetworkModeSandbox {
				expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.NetworkNamespace})
			}
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.MountNamespace})
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.UTSNamespace})
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.IPCNamespace})
			if os.Geteuid() != 0 {
				expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.UserNamespace})
			}

			if len(spec.Linux.Namespaces) != len(expectedNamespaces) {
				t.Errorf("netMode=%v: Namespaces length = %d, want %d. Got: %+v, Want: %+v", netMode, len(spec.Linux.Namespaces), len(expectedNamespaces), spec.Linux.Namespaces, expectedNamespaces)
			}
			namespaceComparator := func(a, b specs.LinuxNamespace) int {
				if a.Type == b.Type && a.Path == b.Path {
					return 0
				}
				if a.Type < b.Type || a.Path < b.Path {
					return -1
				}
				return 1
			}
			slices.SortFunc(spec.Linux.Namespaces, namespaceComparator)
			slices.SortFunc(expectedNamespaces, namespaceComparator)
			if !slices.Equal(spec.Linux.Namespaces, expectedNamespaces) {
				t.Errorf("netMode=%v: spec.Linux.Namespaces=%+v, want: %+v", netMode, spec.Linux.Namespaces, expectedNamespaces)
			}
		})
	}
}

func TestSpecMountNormalization(t *testing.T) {
	spec, err := sandbox.DebugSpec(
		sandbox.WithMount(
			sandbox.Mount{
				Source:      "/tmp/foo/../bar",
				Destination: "/mnt/foo/./bar",
				Type:        sandbox.MountTypeBind,
			},
			sandbox.Mount{
				Destination: "/mnt/baz/..",
				Type:        sandbox.MountTypeTmpfs,
			},
		),
	)
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}

	var foundBind, foundTmpfs bool
	for _, m := range spec.Mounts {
		if m.Type == "bind" && m.Destination == "/mnt/foo/bar" {
			foundBind = true
			if m.Source != "/tmp/bar" {
				t.Errorf("bind source = %q, want %q", m.Source, "/tmp/bar")
			}
		}
		if m.Type == "tmpfs" && m.Destination == "/mnt" {
			foundTmpfs = true
		}
	}

	if !foundBind {
		t.Errorf("failed to find normalized bind mount '/mnt/foo/bar'")
	}
	if !foundTmpfs {
		t.Errorf("failed to find normalized tmpfs mount '/mnt'")
	}
}

func TestSpecEnv(t *testing.T) {
	spec, err := sandbox.DebugSpec(sandbox.WithEnv("TEST_VAR=A", "TEST_VAR=B"))
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}

	expectedEnv := []string{
		"PATH=/bin:/usr/bin:/usr/local/bin",
		"TEST_VAR=A",
		"TEST_VAR=B",
	}

	// Verify default env vars
	if !slices.Equal(spec.Process.Env, expectedEnv) {
		t.Errorf("spec.Process.Env = %+v, want %+v", spec.Process.Env, expectedEnv)
	}
}

func TestSpecWorkingDir(t *testing.T) {
	customCwd := "/custom/absolute/path"

	spec, err := sandbox.DebugSpec(sandbox.WithWorkingDir(customCwd))
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}

	if spec.Process.Cwd != customCwd {
		t.Errorf("spec.Process.Cwd = %q, want %q", spec.Process.Cwd, customCwd)
	}
}

func modePtr(mode uint32) *uint32 { return &mode }

func TestSpecMountMode(t *testing.T) {
	const dst = "/mnt/foo"

	tests := []struct {
		name    string
		mount   sandbox.Mount
		wantOpt string
	}{
		{
			name:    "TmpfsWithMode",
			mount:   sandbox.Mount{Destination: dst, Type: sandbox.MountTypeTmpfs, Mode: modePtr(0700)},
			wantOpt: "mode=0700",
		},
		{
			name:    "TmpfsWithDefaultMode",
			mount:   sandbox.Mount{Destination: dst, Type: sandbox.MountTypeTmpfs, Mode: modePtr(01777)},
			wantOpt: "mode=1777",
		},
		{
			// ociMount translates whatever Mode it is given; restricting Mode to
			// tmpfs is the caller's job.
			name:    "ModePassedThroughForBind",
			mount:   sandbox.Mount{Source: "/tmp", Destination: dst, Type: sandbox.MountTypeBind, Mode: modePtr(0700)},
			wantOpt: "mode=0700",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := sandbox.DebugSpec(sandbox.WithMount(tc.mount))
			if err != nil {
				t.Fatalf("DebugSpec failed: %v", err)
			}

			var opts []string
			found := false
			for _, m := range spec.Mounts {
				if m.Destination == dst {
					opts = m.Options
					found = true
				}
			}
			if !found {
				t.Fatalf("no mount with destination %q, got mounts: %+v", dst, spec.Mounts)
			}

			hasMode := slices.ContainsFunc(opts, func(o string) bool {
				return strings.HasPrefix(o, "mode=")
			})
			if tc.wantOpt == "" {
				if hasMode {
					t.Errorf("mount options = %v, want no mode= option", opts)
				}
				return
			}
			if !slices.Contains(opts, tc.wantOpt) {
				t.Errorf("mount options = %v, want it to contain %q", opts, tc.wantOpt)
			}
		})
	}
}

func TestSpecFiles(t *testing.T) {
	data, err := os.CreateTemp(t.TempDir(), "data")
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	spec, err := sandbox.DebugSpec(sandbox.WithFiles(
		sandbox.File{Path: "/etc/x", Mode: 0640, Data: data},
		sandbox.File{Path: "y/", Mode: 0666, Data: data},
		sandbox.File{Path: "/a/b/z", Mode: 0604, Data: data},
	))
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}
	// Missing parents get 0755, without the group or other bits that the
	// file mode does not have.
	const wantVal = `[{"dir":{"path":"/etc","mode":488}},{"file":{"fd":3,"path":"/etc/x","mode":416}},{"file":{"fd":4,"path":"/y","mode":438}},{"dir":{"path":"/a/b","mode":453}},{"file":{"fd":5,"path":"/a/b/z","mode":388}}]`
	if got := spec.Annotations[specutils.AnnotationFileOps]; got != wantVal {
		t.Errorf("annotation %s = %s, want %s", specutils.AnnotationFileOps, got, wantVal)
	}
	got, err := specutils.FileOps(spec, &config.Config{FileOpsAnnotation: config.FileOpsAnnotationEnabled})
	if err != nil {
		t.Fatalf("specutils.FileOps failed: %v", err)
	}
	modeX, modeY, modeZ, modeEtc, modeAB := uint32(0640), uint32(0666), uint32(0604), uint32(0750), uint32(0705)
	want := []specutils.FileOp{
		{Dir: &specutils.Dir{Path: "/etc", Mode: &modeEtc}},
		{File: &specutils.File{FD: 3, Path: "/etc/x", Mode: &modeX}},
		{File: &specutils.File{FD: 4, Path: "/y", Mode: &modeY}},
		{Dir: &specutils.Dir{Path: "/a/b", Mode: &modeAB}},
		{File: &specutils.File{FD: 5, Path: "/a/b/z", Mode: &modeZ}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("file operations = %+v, want %+v", got, want)
	}

	spec, err = sandbox.DebugSpec()
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}
	if _, ok := spec.Annotations[specutils.AnnotationFileOps]; ok {
		t.Errorf("spec without files has annotation %s", specutils.AnnotationFileOps)
	}

	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	wo, err := os.OpenFile(filepath.Join(t.TempDir(), "wo"), os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer wo.Close()
	for _, f := range []sandbox.File{
		{Path: "/x"},
		{Data: data},
		{Path: "/", Data: data},
		{Path: "/a/../b", Data: data},
		{Path: "/x\xff", Data: data},
		{Path: "/x\x00", Data: data},
		{Path: "/" + strings.Repeat("a", 4095), Data: data},
		{Path: strings.Repeat("a", 4095), Data: data},
		{Path: "/x", Mode: 010000, Data: data},
		{Path: "/x", Data: dir},
		{Path: "/x", Data: wo},
	} {
		if _, err := sandbox.DebugSpec(sandbox.WithFiles(f)); err == nil {
			t.Errorf("DebugSpec(WithFiles(%+v)) succeeded, want error", f)
		}
	}
}
