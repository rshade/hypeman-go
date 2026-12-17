package lib

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wsMessage represents a message to be sent/received
type wsMessage struct {
	Type int
	Data []byte
}

// MockWsConn implements WsConn for testing
type MockWsConn struct {
	writtenMessages []wsMessage
	readQueue       []wsMessage
	readIndex       int
	closed          bool
}

func (m *MockWsConn) WriteMessage(messageType int, data []byte) error {
	m.writtenMessages = append(m.writtenMessages, wsMessage{Type: messageType, Data: data})
	return nil
}

func (m *MockWsConn) ReadMessage() (int, []byte, error) {
	if m.readIndex >= len(m.readQueue) {
		return 0, nil, &websocket.CloseError{Code: websocket.CloseNormalClosure}
	}
	msg := m.readQueue[m.readIndex]
	m.readIndex++
	return msg.Type, msg.Data, nil
}

func (m *MockWsConn) Close() error {
	m.closed = true
	return nil
}

// MockWsDialer implements WsDialer for testing
type MockWsDialer struct {
	conn     *MockWsConn
	dialErr  error
	dialResp *http.Response
}

func (d *MockWsDialer) DialContext(ctx context.Context, url string, headers http.Header) (WsConn, *http.Response, error) {
	if d.dialErr != nil {
		return nil, d.dialResp, d.dialErr
	}
	return d.conn, nil, nil
}

// TestSanitizePath tests the path sanitization function
func TestSanitizePath(t *testing.T) {
	tests := []struct {
		name    string
		base    string
		path    string
		want    string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "normal file",
			base:    "/dest",
			path:    "file.txt",
			want:    "/dest/file.txt",
			wantErr: false,
		},
		{
			name:    "subdirectory file",
			base:    "/dest",
			path:    "sub/dir/file.txt",
			want:    "/dest/sub/dir/file.txt",
			wantErr: false,
		},
		{
			name:    "path traversal attack",
			base:    "/dest",
			path:    "../../../etc/passwd",
			wantErr: true,
			errMsg:  "path escapes destination",
		},
		{
			name:    "absolute path attack",
			base:    "/dest",
			path:    "/etc/passwd",
			wantErr: true,
			errMsg:  "absolute paths not allowed",
		},
		{
			name:    "dot-dot in middle",
			base:    "/dest",
			path:    "sub/../../../etc/passwd",
			wantErr: true,
			errMsg:  "path escapes destination",
		},
		{
			name:    "current dir reference",
			base:    "/dest",
			path:    "./file.txt",
			want:    "/dest/file.txt",
			wantErr: false,
		},
		{
			name:    "empty path",
			base:    "/dest",
			path:    "",
			want:    "/dest",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := sanitizePath(tt.base, tt.path)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// TestCpToInstance_SingleFile tests copying a single file
func TestCpToInstance_SingleFile(t *testing.T) {
	// Create a temp file to copy
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "test.txt")
	err := os.WriteFile(srcFile, []byte("hello world"), 0644)
	require.NoError(t, err)

	// Create mock that returns success
	successResult, _ := json.Marshal(cpResult{Type: "result", Success: true, BytesWritten: 11})
	mockConn := &MockWsConn{
		readQueue: []wsMessage{
			{Type: websocket.TextMessage, Data: successResult},
		},
	}

	mockDialer := &MockWsDialer{conn: mockConn}

	err = CpToInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpToInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    srcFile,
		DstPath:    "/app/test.txt",
		Dialer:     mockDialer,
	})

	require.NoError(t, err)
	assert.True(t, mockConn.closed)

	// Verify messages were sent
	require.GreaterOrEqual(t, len(mockConn.writtenMessages), 2) // request + data + end

	// First message should be JSON request
	var req cpRequest
	err = json.Unmarshal(mockConn.writtenMessages[0].Data, &req)
	require.NoError(t, err)
	assert.Equal(t, "to", req.Direction)
	assert.Equal(t, "/app/test.txt", req.GuestPath)
	assert.False(t, req.IsDir)
}

// TestCpFromInstance_PathTraversal tests that path traversal is rejected
func TestCpFromInstance_PathTraversal(t *testing.T) {
	tmpDir := t.TempDir()

	// Create mock that sends a malicious header
	maliciousHeader, _ := json.Marshal(cpFileHeader{
		Type:   "header",
		Path:   "../../../etc/passwd",
		Mode:   0644,
		IsDir:  false,
		Size:   100,
	})

	mockConn := &MockWsConn{
		readQueue: []wsMessage{
			{Type: websocket.TextMessage, Data: maliciousHeader},
		},
	}

	mockDialer := &MockWsDialer{conn: mockConn}

	err := CpFromInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpFromInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    "/app/file.txt",
		DstPath:    tmpDir,
		Dialer:     mockDialer,
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid path from server")
}

// TestCpFromInstance_AbsoluteSymlinkTarget tests that absolute symlink targets are rejected
func TestCpFromInstance_AbsoluteSymlinkTarget(t *testing.T) {
	tmpDir := t.TempDir()

	// Create mock that sends a symlink with absolute target
	maliciousHeader, _ := json.Marshal(cpFileHeader{
		Type:       "header",
		Path:       "link",
		Mode:       0777,
		IsSymlink:  true,
		LinkTarget: "/etc/passwd",
	})

	mockConn := &MockWsConn{
		readQueue: []wsMessage{
			{Type: websocket.TextMessage, Data: maliciousHeader},
		},
	}

	mockDialer := &MockWsDialer{conn: mockConn}

	err := CpFromInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpFromInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    "/app/",
		DstPath:    tmpDir,
		Dialer:     mockDialer,
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid symlink target")
}

// TestCpFromInstance_TraversingSymlinkTarget tests that traversing symlink targets are rejected
func TestCpFromInstance_TraversingSymlinkTarget(t *testing.T) {
	tmpDir := t.TempDir()

	// Create mock that sends a symlink with traversing target
	maliciousHeader, _ := json.Marshal(cpFileHeader{
		Type:       "header",
		Path:       "link",
		Mode:       0777,
		IsSymlink:  true,
		LinkTarget: "../../../etc/passwd",
	})

	mockConn := &MockWsConn{
		readQueue: []wsMessage{
			{Type: websocket.TextMessage, Data: maliciousHeader},
		},
	}

	mockDialer := &MockWsDialer{conn: mockConn}

	err := CpFromInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpFromInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    "/app/",
		DstPath:    tmpDir,
		Dialer:     mockDialer,
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid symlink target")
}

// TestCpFromInstance_NormalFile tests successful file copy from instance
func TestCpFromInstance_NormalFile(t *testing.T) {
	tmpDir := t.TempDir()

	// Create mock that sends a valid file
	header, _ := json.Marshal(cpFileHeader{
		Type:  "header",
		Path:  "output.txt",
		Mode:  0644,
		IsDir: false,
		Size:  11,
		Mtime: 1234567890,
	})
	endMarker, _ := json.Marshal(cpEndMarker{Type: "end", Final: true})

	mockConn := &MockWsConn{
		readQueue: []wsMessage{
			{Type: websocket.TextMessage, Data: header},
			{Type: websocket.BinaryMessage, Data: []byte("hello world")},
			{Type: websocket.TextMessage, Data: endMarker},
		},
	}

	mockDialer := &MockWsDialer{conn: mockConn}

	err := CpFromInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpFromInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    "/app/output.txt",
		DstPath:    tmpDir,
		Dialer:     mockDialer,
	})

	require.NoError(t, err)

	// Verify file was created
	content, err := os.ReadFile(filepath.Join(tmpDir, "output.txt"))
	require.NoError(t, err)
	assert.Equal(t, "hello world", string(content))
}

// TestCpCallbacks tests that callbacks are invoked correctly
func TestCpCallbacks(t *testing.T) {
	// Create a temp file to copy
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "test.txt")
	err := os.WriteFile(srcFile, []byte("hello world"), 0644)
	require.NoError(t, err)

	// Track callback invocations
	var fileStartCalled bool
	var progressCalled bool
	var fileEndCalled bool
	var progressBytes int64

	callbacks := &CpCallbacks{
		OnFileStart: func(path string, size int64) {
			fileStartCalled = true
			assert.Equal(t, srcFile, path)
			assert.Equal(t, int64(11), size)
		},
		OnProgress: func(bytesCopied int64) {
			progressCalled = true
			progressBytes = bytesCopied
		},
		OnFileEnd: func(path string) {
			fileEndCalled = true
		},
	}

	// Create mock that returns success
	successResult, _ := json.Marshal(cpResult{Type: "result", Success: true, BytesWritten: 11})
	mockConn := &MockWsConn{
		readQueue: []wsMessage{
			{Type: websocket.TextMessage, Data: successResult},
		},
	}

	mockDialer := &MockWsDialer{conn: mockConn}

	err = CpToInstance(context.Background(), CpConfig{
		BaseURL: "http://localhost:8080",
		APIKey:  "test-key",
	}, CpToInstanceOptions{
		InstanceID: "inst_123",
		SrcPath:    srcFile,
		DstPath:    "/app/test.txt",
		Callbacks:  callbacks,
		Dialer:     mockDialer,
	})

	require.NoError(t, err)
	assert.True(t, fileStartCalled, "OnFileStart should be called")
	assert.True(t, progressCalled, "OnProgress should be called")
	assert.True(t, fileEndCalled, "OnFileEnd should be called")
	assert.Equal(t, int64(11), progressBytes)
}

// TestBuildWsURL tests WebSocket URL construction
func TestBuildWsURL(t *testing.T) {
	tests := []struct {
		name       string
		baseURL    string
		instanceID string
		want       string
		wantErr    bool
	}{
		{
			name:       "https to wss",
			baseURL:    "https://api.example.com",
			instanceID: "inst_123",
			want:       "wss://api.example.com/instances/inst_123/cp",
		},
		{
			name:       "http to ws",
			baseURL:    "http://localhost:8080",
			instanceID: "inst_456",
			want:       "ws://localhost:8080/instances/inst_456/cp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildWsURL(tt.baseURL, tt.instanceID)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// guestEntry is one entry in a copy-from-guest stream. Paths are relative to
// the source's parent, as the guest agent sends them: a file source arrives as
// its own name, a directory source as "d", "d/a.txt", and so on.
type guestEntry struct {
	path    string
	isDir   bool
	content string
	gid     uint32
}

const guestMtime = 1234567890

func guestStream(t *testing.T, entries ...guestEntry) []wsMessage {
	t.Helper()
	var msgs []wsMessage
	for i, e := range entries {
		header, err := json.Marshal(cpFileHeader{
			Type:  "header",
			Path:  e.path,
			Mode:  0755,
			IsDir: e.isDir,
			Size:  int64(len(e.content)),
			Mtime: guestMtime,
			Uid:   uint32(os.Getuid()),
			Gid:   e.gid,
		})
		require.NoError(t, err)
		msgs = append(msgs, wsMessage{Type: websocket.TextMessage, Data: header})
		if !e.isDir {
			msgs = append(msgs, wsMessage{Type: websocket.BinaryMessage, Data: []byte(e.content)})
		}
		end, err := json.Marshal(cpEndMarker{Type: "end", Final: i == len(entries)-1})
		require.NoError(t, err)
		msgs = append(msgs, wsMessage{Type: websocket.TextMessage, Data: end})
	}
	return msgs
}

// readTree maps each path under root to its file content; directories map to
// "/" so they show up in comparisons.
func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			tree[rel] = "/"
			return nil
		}
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		tree[rel] = string(content)
		info, err := d.Info()
		require.NoError(t, err)
		assert.Equal(t, time.Unix(guestMtime, 0), info.ModTime(), "mtime of %s", rel)
		return nil
	})
	require.NoError(t, err)
	return tree
}

// TestCpFromInstance_DstPath checks that DstPath is the final path of the
// source, as in the CpFromInstance example, with one exception kept for
// compatibility: a file copied to an existing directory lands inside it.
func TestCpFromInstance_DstPath(t *testing.T) {
	file := []guestEntry{{path: "a.txt", content: "a"}}
	dir := []guestEntry{
		{path: "d", isDir: true},
		{path: "d/a.txt", content: "a"},
		{path: "d/sub", isDir: true},
		{path: "d/sub/b.txt", content: "b"},
	}

	tests := []struct {
		name    string
		srcPath string
		entries []guestEntry
		setup   func(t *testing.T, root string)
		dstPath string
		want    map[string]string
	}{
		{
			name:    "file to new path",
			srcPath: "/root/d/a.txt",
			entries: file,
			dstPath: "new.txt",
			want:    map[string]string{"new.txt": "a"},
		},
		{
			name:    "file over existing file",
			srcPath: "/root/d/a.txt",
			entries: file,
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.WriteFile(filepath.Join(root, "f.txt"), []byte("old"), 0644))
			},
			dstPath: "f.txt",
			want:    map[string]string{"f.txt": "a"},
		},
		{
			name:    "file into existing directory",
			srcPath: "/root/d/a.txt",
			entries: file,
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.Mkdir(filepath.Join(root, "dir"), 0755))
			},
			dstPath: "dir",
			want:    map[string]string{"dir": "/", "dir/a.txt": "a"},
		},
		{
			name:    "directory to new path",
			srcPath: "/root/d",
			entries: dir,
			dstPath: "new",
			want:    map[string]string{"new": "/", "new/a.txt": "a", "new/sub": "/", "new/sub/b.txt": "b"},
		},
		{
			name:    "directory to a new path inside an existing directory",
			srcPath: "/root/d",
			entries: dir,
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.Mkdir(filepath.Join(root, "exist"), 0755))
			},
			dstPath: "exist/d",
			want: map[string]string{
				"exist": "/", "exist/d": "/", "exist/d/a.txt": "a",
				"exist/d/sub": "/", "exist/d/sub/b.txt": "b",
			},
		},
		{
			name:    "directory contents into existing directory",
			srcPath: "/root/d",
			entries: dir,
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.Mkdir(filepath.Join(root, "exist"), 0755))
			},
			dstPath: "exist",
			want:    map[string]string{"exist": "/", "exist/a.txt": "a", "exist/sub": "/", "exist/sub/b.txt": "b"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if tt.setup != nil {
				tt.setup(t, root)
			}

			err := CpFromInstance(context.Background(), CpConfig{
				BaseURL: "http://localhost:8080",
				APIKey:  "test-key",
			}, CpFromInstanceOptions{
				InstanceID: "inst_123",
				SrcPath:    tt.srcPath,
				DstPath:    filepath.Join(root, tt.dstPath),
				Dialer:     &MockWsDialer{conn: &MockWsConn{readQueue: guestStream(t, tt.entries...)}},
			})

			require.NoError(t, err)
			assert.Equal(t, tt.want, readTree(t, root))
		})
	}
}

// TestCpFromInstance_DstPathErrors checks that a file is never written to a
// DstPath ending in a separator unless that path is an existing directory.
func TestCpFromInstance_DstPathErrors(t *testing.T) {
	sep := string(filepath.Separator)
	tests := []struct {
		name    string
		dstPath string
		wantErr string
		want    map[string]string
	}{
		{
			name:    "separator after an existing file",
			dstPath: "f.txt" + sep,
			wantErr: "not a directory",
			want:    map[string]string{"f.txt": "old"},
		},
		{
			name:    "separator after a missing path",
			dstPath: "missing" + sep,
			wantErr: "does not exist",
			want:    map[string]string{"f.txt": "old"},
		},
		{
			name:    "dot after a missing path",
			dstPath: "missing" + sep + ".",
			wantErr: "does not exist",
			want:    map[string]string{"f.txt": "old"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, "f.txt"), []byte("old"), 0644))

			err := CpFromInstance(context.Background(), CpConfig{
				BaseURL: "http://localhost:8080",
				APIKey:  "test-key",
			}, CpFromInstanceOptions{
				InstanceID: "inst_123",
				SrcPath:    "/root/d/a.txt",
				DstPath:    root + sep + tt.dstPath,
				Dialer:     &MockWsDialer{conn: &MockWsConn{readQueue: guestStream(t, guestEntry{path: "a.txt", content: "a"})}},
			})

			require.ErrorContains(t, err, tt.wantErr)
			got := map[string]string{}
			entries, readErr := os.ReadDir(root)
			require.NoError(t, readErr)
			for _, e := range entries {
				content, readErr := os.ReadFile(filepath.Join(root, e.Name()))
				require.NoError(t, readErr)
				got[e.Name()] = string(content)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
