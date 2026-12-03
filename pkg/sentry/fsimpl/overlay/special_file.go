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

package overlay

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	fslock "gvisor.dev/gvisor/pkg/sentry/fsimpl/lock"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// newSpecialFileFD returns a file description for the FIFO or device file d,
// given layerFD, an open file description of d's top layer file that names
// the layer file. This happens when the layer filesystem gives the file its
// own kind of file description and so ignores vfs.OpenOptions.SpecialFileVD,
// as gofer filesystems do for FIFOs and devices backed by host files. The
// returned description's mount and dentry are vd's, so that it names vd
// rather than the layer file. newSpecialFileFD consumes the caller's
// reference on layerFD.
func (d *dentry) newSpecialFileFD(ctx context.Context, vd vfs.VirtualDentry, creds *auth.Credentials, layerFD *vfs.FileDescription) (*vfs.FileDescription, error) {
	fd := &specialFileFD{
		layerFD:    layerFD,
		layerCreds: d.fs.creds,
	}
	// Metadata operations go through vd's dentry, as they do for a path on
	// the overlay.
	opts := layerFD.Options()
	opts.UseDentryMetadata = true
	opts.SpecialFile = true
	if err := fd.vfsfd.Init(fd, layerFD.StatusFlags(), creds, vd.Mount(), vd.Dentry(), &opts); err != nil {
		layerFD.DecRef(ctx)
		return nil, err
	}
	return &fd.vfsfd, nil
}

// specialFileFD implements vfs.FileDescriptionImpl for FIFOs and device files
// on an overlay whose layer file has its own kind of file description; see
// newSpecialFileFD. It forwards I/O, ioctls, readiness, and locks to the
// description of the layer file, and metadata operations to the overlay's
// dentry.
//
// +stateify savable
type specialFileFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl

	// mu serializes updates of layerFD's status flags.
	mu specialFileFDMutex `state:"nosave"`

	// layerFD is the description of the layer file. layerFD is immutable.
	layerFD *vfs.FileDescription

	// layerCreds are the credentials that opened layerFD. layerCreds is
	// immutable.
	layerCreds *auth.Credentials
}

// layerFlags are the status flags that specialFileFD forwards to layerFD.
// O_ASYNC is handled by fd.vfsfd, whose waiter registrations are forwarded
// to layerFD.
const layerFlags = linux.O_APPEND | linux.O_DIRECT | linux.O_NOATIME | linux.O_NONBLOCK

// syncStatusFlags updates fd.layerFD's status flags to match fd's.
func (fd *specialFileFD) syncStatusFlags(ctx context.Context) error {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	statusFlags := fd.vfsfd.StatusFlags()
	layerStatusFlags := fd.layerFD.StatusFlags()
	if (statusFlags^layerStatusFlags)&layerFlags == 0 {
		return nil
	}
	return fd.layerFD.SetStatusFlags(ctx, fd.layerCreds, (layerStatusFlags&^layerFlags)|(statusFlags&layerFlags))
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *specialFileFD) Release(ctx context.Context) {
	fd.layerFD.DecRef(ctx)
}

// OnClose implements vfs.FileDescriptionImpl.OnClose.
func (fd *specialFileFD) OnClose(ctx context.Context) error {
	return fd.layerFD.OnClose(ctx)
}

// Allocate implements vfs.FileDescriptionImpl.Allocate.
func (fd *specialFileFD) Allocate(ctx context.Context, mode, offset, length uint64) error {
	return fd.layerFD.Allocate(ctx, mode, offset, length)
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *specialFileFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return fd.layerFD.Readiness(mask)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *specialFileFD) EventRegister(e *waiter.Entry) error {
	return fd.layerFD.EventRegister(e)
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *specialFileFD) EventUnregister(e *waiter.Entry) {
	fd.layerFD.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *specialFileFD) Epollable() bool {
	return fd.layerFD.Epollable()
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *specialFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.PRead(ctx, dst, offset, opts)
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *specialFileFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.Read(ctx, dst, opts)
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *specialFileFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.PWrite(ctx, src, offset, opts)
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *specialFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.Write(ctx, src, opts)
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *specialFileFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	return fd.layerFD.Seek(ctx, offset, whence)
}

// Sync implements vfs.FileDescriptionImpl.Sync.
func (fd *specialFileFD) Sync(ctx context.Context, opts vfs.SyncOptions) error {
	if opts.DataOnly {
		return fd.layerFD.SyncData(ctx)
	}
	return fd.layerFD.Sync(ctx)
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *specialFileFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return fd.layerFD.ConfigureMMap(ctx, opts)
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *specialFileFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.Ioctl(ctx, uio, sysno, args)
}

// SupportsLocks implements vfs.FileDescriptionImpl.SupportsLocks.
func (fd *specialFileFD) SupportsLocks() bool {
	return fd.layerFD.SupportsLocks()
}

// LockBSD implements vfs.FileDescriptionImpl.LockBSD.
func (fd *specialFileFD) LockBSD(ctx context.Context, uid fslock.UniqueID, ownerPID int32, t fslock.LockType, block bool) error {
	return fd.layerFD.Impl().LockBSD(ctx, uid, ownerPID, t, block)
}

// UnlockBSD implements vfs.FileDescriptionImpl.UnlockBSD.
func (fd *specialFileFD) UnlockBSD(ctx context.Context, uid fslock.UniqueID) error {
	return fd.layerFD.Impl().UnlockBSD(ctx, uid)
}

// LockPOSIX implements vfs.FileDescriptionImpl.LockPOSIX.
func (fd *specialFileFD) LockPOSIX(ctx context.Context, uid fslock.UniqueID, ownerPID int32, t fslock.LockType, r fslock.LockRange, block bool) error {
	return fd.layerFD.LockPOSIX(ctx, uid, ownerPID, t, r, block)
}

// UnlockPOSIX implements vfs.FileDescriptionImpl.UnlockPOSIX.
func (fd *specialFileFD) UnlockPOSIX(ctx context.Context, uid fslock.UniqueID, r fslock.LockRange) error {
	return fd.layerFD.UnlockPOSIX(ctx, uid, r)
}

// TestPOSIX implements vfs.FileDescriptionImpl.TestPOSIX.
func (fd *specialFileFD) TestPOSIX(ctx context.Context, uid fslock.UniqueID, t fslock.LockType, r fslock.LockRange) (linux.Flock, error) {
	return fd.layerFD.TestPOSIX(ctx, uid, t, r)
}
