//go:build unix

package lib

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCpFromInstance_ArchiveKeepsExistingDstOwner checks that archive mode
// applies the guest's ownership to the directories and files it creates at
// their remapped paths, but not to an existing DstPath that a directory's
// contents are merged into, as docker cp does.
func TestCpFromInstance_ArchiveKeepsExistingDstOwner(t *testing.T) {
	root := t.TempDir()
	dst := filepath.Join(root, "exist")
	require.NoError(t, os.Mkdir(dst, 0755))
	before, err := os.Stat(dst)
	require.NoError(t, err)
	beforeGid := before.Sys().(*syscall.Stat_t).Gid

	groups, err := os.Getgroups()
	require.NoError(t, err)
	otherGid := -1
	for _, g := range groups {
		if uint32(g) != beforeGid {
			otherGid = g
			break
		}
	}
	if otherGid < 0 {
		t.Skip("needs membership in a second group to observe a chown")
	}
	gid := uint32(otherGid)

	err = CpFromInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpFromInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    "/root/d",
		DstPath:    dst,
		Archive:    true,
		Dialer: &MockWsDialer{conn: &MockWsConn{readQueue: guestStream(t,
			guestEntry{path: "d", isDir: true, gid: gid},
			guestEntry{path: "d/sub", isDir: true, gid: gid},
			guestEntry{path: "d/f.txt", content: "f", gid: gid},
		)}},
	})
	require.NoError(t, err)

	after, err := os.Stat(dst)
	require.NoError(t, err)
	assert.Equal(t, beforeGid, after.Sys().(*syscall.Stat_t).Gid, "existing DstPath must keep its group")
	created, err := os.Stat(filepath.Join(dst, "sub"))
	require.NoError(t, err)
	assert.Equal(t, gid, created.Sys().(*syscall.Stat_t).Gid, "created directory takes the guest's group")
	file, err := os.Stat(filepath.Join(dst, "f.txt"))
	require.NoError(t, err)
	assert.Equal(t, gid, file.Sys().(*syscall.Stat_t).Gid, "created file takes the guest's group")
}
