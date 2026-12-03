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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// TestDenyPtraceAttach checks that DenyPtraceAttach blocks attach-mode ptrace
// access checks from other thread groups regardless of credentials,
// capabilities, or YAMA exceptions, while leaving read-mode and
// same-thread-group access allowed.
func TestDenyPtraceAttach(t *testing.T) {
	userns := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userns)
	pidns := newTaskSet(NewRootPIDNamespace(userns)).Root
	k := &Kernel{}
	k.tasks = pidns.owner
	k.ptraceExceptions = make(map[*Task]*Task)
	k.YAMAPtraceScope.Store(linux.YAMA_SCOPE_RELATIONAL)

	newTask := func(tg *ThreadGroup) *Task {
		task := &Task{}
		task.k = k
		task.tg = tg
		task.userDumpable = true
		task.creds.Store(creds)
		return task
	}

	targetTG := &ThreadGroup{}
	targetTG.pidns = pidns
	targetTG.signalHandlers = &SignalHandlers{}
	target := newTask(targetTG)
	targetTG.leader = target
	sameTG := newTask(targetTG)

	callerTG := &ThreadGroup{}
	callerTG.pidns = pidns
	callerTG.signalHandlers = &SignalHandlers{}
	caller := newTask(callerTG)
	callerTG.leader = caller

	// Grant an explicit YAMA exception so only DenyPtraceAttach can block attach.
	target.SetYAMAException(nil)

	checkLocked := func(c, dst *Task, attach bool) bool {
		pidns.owner.mu.RLock()
		defer pidns.owner.mu.RUnlock()
		return c.canTraceLocked(dst, attach)
	}

	if !caller.CanTrace(target, true) || !checkLocked(caller, target, true) {
		t.Fatalf("before DenyPtraceAttach: attach check unexpectedly failed")
	}
	if !caller.CanTrace(target, false) || !checkLocked(caller, target, false) {
		t.Fatalf("before DenyPtraceAttach: read check unexpectedly failed")
	}

	targetTG.DenyPtraceAttach()

	if caller.CanTrace(target, true) {
		t.Errorf("after DenyPtraceAttach: CanTrace(attach=true) = true, want false")
	}
	if checkLocked(caller, target, true) {
		t.Errorf("after DenyPtraceAttach: canTraceLocked(attach=true) = true, want false")
	}
	if caller.CanTrace(sameTG, true) {
		t.Errorf("after DenyPtraceAttach: non-leader CanTrace(attach=true) = true, want false")
	}
	if checkLocked(caller, sameTG, true) {
		t.Errorf("after DenyPtraceAttach: non-leader canTraceLocked(attach=true) = true, want false")
	}
	if !caller.CanTrace(target, false) {
		t.Errorf("after DenyPtraceAttach: CanTrace(attach=false) = false, want true")
	}
	if !checkLocked(caller, target, false) {
		t.Errorf("after DenyPtraceAttach: canTraceLocked(attach=false) = false, want true")
	}
	if !sameTG.CanTrace(target, true) {
		t.Errorf("after DenyPtraceAttach: same-TG CanTrace(attach=true) = false, want true")
	}
	if !checkLocked(sameTG, target, true) {
		t.Errorf("after DenyPtraceAttach: same-TG canTraceLocked(attach=true) = false, want true")
	}
}
