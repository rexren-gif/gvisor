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

package auth

import (
	"testing"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func mapRootIDs(t *testing.T, ns *UserNamespace) {
	t.Helper()
	ns.mu.Lock()
	defer ns.mu.Unlock()
	entries := []IDMapEntry{{FirstID: 0, FirstParentID: 0, Length: 1}}
	if err := ns.trySetUIDMap(entries); err != nil {
		t.Fatalf("trySetUIDMap(): %v", err)
	}
	if err := ns.trySetGIDMap(entries); err != nil {
		t.Fatalf("trySetGIDMap(): %v", err)
	}
}

func TestDisableUserNamespaces(t *testing.T) {
	root := NewRootUserNamespace()
	creds := NewRootCredentials(root)
	child, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace() before disable: %v", err)
	}
	mapRootIDs(t, child)
	childCreds := NewRootCredentials(child)
	if root.UserNamespacesDisabled() {
		t.Errorf("root.UserNamespacesDisabled() before disable = true, want false")
	}
	if child.UserNamespacesDisabled() {
		t.Errorf("child.UserNamespacesDisabled() before disable = true, want false")
	}

	root.DisableUserNamespaces()
	if !root.UserNamespacesDisabled() {
		t.Errorf("root.UserNamespacesDisabled() after disable = false, want true")
	}
	if !child.UserNamespacesDisabled() {
		t.Errorf("child.UserNamespacesDisabled() after root disable = false, want true")
	}
	if _, err := creds.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("NewChildUserNamespace() after disable: got %v, want ENOSPC", err)
	}

	// Writing max_user_namespaces does not enable creation again.
	root.SetMaxUserNamespaces(100)
	if _, err := creds.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("NewChildUserNamespace() after max_user_namespaces=100: got %v, want ENOSPC", err)
	}

	// A namespace created before the disable cannot create descendants.
	child.SetMaxUserNamespaces(100)
	if _, err := childCreds.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("childCreds.NewChildUserNamespace(): got %v, want ENOSPC", err)
	}

	// The failed attempts leave no charge behind.
	if got := root.numUserNamespaces.Load(); got != 1 {
		t.Errorf("root namespace count = %d, want 1", got)
	}
	if got := child.numUserNamespaces.Load(); got != 0 {
		t.Errorf("child namespace count = %d, want 0", got)
	}
}

func TestDisableUserNamespacesInChild(t *testing.T) {
	root := NewRootUserNamespace()
	creds := NewRootCredentials(root)
	child, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace(): %v", err)
	}
	mapRootIDs(t, child)
	childCreds := NewRootCredentials(child)
	grandchild, err := childCreds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("childCreds.NewChildUserNamespace() before disable: %v", err)
	}
	mapRootIDs(t, grandchild)
	grandchildCreds := NewRootCredentials(grandchild)

	child.DisableUserNamespaces()
	if !child.UserNamespacesDisabled() {
		t.Errorf("child.UserNamespacesDisabled() = false, want true")
	}
	if !grandchild.UserNamespacesDisabled() {
		t.Errorf("grandchild.UserNamespacesDisabled() = false, want true")
	}
	if root.UserNamespacesDisabled() {
		t.Errorf("root.UserNamespacesDisabled() = true, want false")
	}
	if _, err := childCreds.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("childCreds.NewChildUserNamespace(): got %v, want ENOSPC", err)
	}
	if _, err := grandchildCreds.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("grandchildCreds.NewChildUserNamespace(): got %v, want ENOSPC", err)
	}
	if got := grandchild.numUserNamespaces.Load(); got != 0 {
		t.Errorf("grandchild namespace count = %d, want 0", got)
	}
	if got := child.numUserNamespaces.Load(); got != 1 {
		t.Errorf("child namespace count = %d, want 1", got)
	}
	if got := root.numUserNamespaces.Load(); got != 2 {
		t.Errorf("root namespace count = %d, want 2", got)
	}

	// The parent of the disabled namespace can still create namespaces.
	if _, err := creds.NewChildUserNamespace(); err != nil {
		t.Errorf("NewChildUserNamespace() in root: %v", err)
	}
}

func TestDisableUserNamespacesErrorPrecedence(t *testing.T) {
	root := NewRootUserNamespace()
	creds := NewRootCredentials(root)
	child, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace(): %v", err)
	}

	// Build a chain up to maxUserNamespaceDepth before disabling.
	cur := child
	for cur.depth() < maxUserNamespaceDepth {
		mapRootIDs(t, cur)
		next, err := NewRootCredentials(cur).NewChildUserNamespace()
		if err != nil {
			t.Fatalf("NewChildUserNamespace() at depth %d: %v", cur.depth(), err)
		}
		cur = next
	}
	// Leave cur's IDs mapped so only depth vs disabled is tested at the leaf,
	// and keep an unmapped sibling under child to test EPERM precedence.
	mapRootIDs(t, cur)
	unmapped, err := NewRootCredentials(child).NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace() unmapped: %v", err)
	}

	root.DisableUserNamespaces()

	// Depth limit returns EUSERS before checking userNamespacesDisabled.
	if _, err := NewRootCredentials(cur).NewChildUserNamespace(); !linuxerr.Equals(linuxerr.EUSERS, err) {
		t.Errorf("NewChildUserNamespace() at max depth: got %v, want EUSERS", err)
	}
	// Unmapped UID/GID returns EPERM before checking userNamespacesDisabled.
	if _, err := NewRootCredentials(unmapped).NewChildUserNamespace(); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("NewChildUserNamespace() with unmapped UID/GID: got %v, want EPERM", err)
	}
}
