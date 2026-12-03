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

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	sys "syscall"
	"unsafe"

	"github.com/google/subcommands"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/runsc/flag"
)

// usernsCheck verifies clone(CLONE_NEWUSER) and, when user namespaces are
// expected to be disabled, clone3(CLONE_NEWUSER).
type usernsCheck struct {
	expectDisabled bool
}

// Name implements subcommands.Command.Name.
func (*usernsCheck) Name() string {
	return "userns-check"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*usernsCheck) Synopsis() string {
	return "checks whether clone/clone3 with CLONE_NEWUSER succeeds or fails with ENOSPC"
}

// Usage implements subcommands.Command.Usage.
func (*usernsCheck) Usage() string {
	return "userns-check [-expect-disabled]"
}

// SetFlags implements subcommands.Command.SetFlags.
func (u *usernsCheck) SetFlags(f *flag.FlagSet) {
	f.BoolVar(&u.expectDisabled, "expect-disabled", false, "expect CLONE_NEWUSER to fail with ENOSPC")
}

// Execute implements subcommands.Command.Execute.
func (u *usernsCheck) Execute(ctx context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	cmd := exec.Command("/bin/true")
	cmd.SysProcAttr = &sys.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER,
	}
	err := cmd.Run()
	if u.expectDisabled {
		if !errors.Is(err, unix.ENOSPC) {
			fmt.Printf("clone(CLONE_NEWUSER): got %v, want ENOSPC\n", err)
			return subcommands.ExitFailure
		}
		cloneArgs := linux.CloneArgs{
			Flags:      linux.CLONE_NEWUSER,
			ExitSignal: uint64(unix.SIGCHLD),
		}
		r1, _, errno := unix.RawSyscall(unix.SYS_CLONE3, uintptr(unsafe.Pointer(&cloneArgs)), unsafe.Sizeof(cloneArgs), 0)
		if errno == 0 && r1 == 0 {
			unix.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
		}
		if errno != unix.ENOSPC {
			fmt.Printf("clone3(CLONE_NEWUSER): got errno=%v (r1=%d), want ENOSPC\n", errno, r1)
			return subcommands.ExitFailure
		}
		fmt.Println("userns-check=disabled")
		return subcommands.ExitSuccess
	}
	if err != nil {
		fmt.Printf("clone(CLONE_NEWUSER): unexpected error %v\n", err)
		return subcommands.ExitFailure
	}
	fmt.Println("userns-check=enabled")
	return subcommands.ExitSuccess
}
