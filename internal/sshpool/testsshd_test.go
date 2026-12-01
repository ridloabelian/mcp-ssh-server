package sshpool

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testSSHServer struct {
	Addr           string
	Host           string
	Port           int
	HostSigner     ssh.Signer
	ClientPub      ssh.PublicKey
	ClientKeyPath  string
	KnownHostsPath string
	WorkDir        string
	ExecCount      atomic.Int64
	ConnCount      atomic.Int64

	extraMu   sync.Mutex
	extraKeys []ssh.PublicKey
	listener  net.Listener
	wg        sync.WaitGroup
}

func (s *testSSHServer) AllowKey(pub ssh.PublicKey) {
	s.extraMu.Lock()
	defer s.extraMu.Unlock()
	s.extraKeys = append(s.extraKeys, pub)
}

func startTestSSHServer(t *testing.T, workDir string) *testSSHServer {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientSSHPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("client pubkey: %v", err)
	}

	privBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(privBlock), 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(clientSSHPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized public key")
		},
		PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if string(password) == "test-password" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad password")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	khPath := filepath.Join(tmpDir, "known_hosts")
	khLine := knownhosts.Line([]string{addr}, hostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khPath, []byte(khLine), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	s := &testSSHServer{
		Addr:           addr,
		Host:           host,
		Port:           port,
		HostSigner:     hostSigner,
		ClientPub:      clientSSHPub,
		ClientKeyPath:  keyPath,
		KnownHostsPath: khPath,
		WorkDir:        workDir,
		listener:       ln,
	}

	srvCfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		marshaled := string(key.Marshal())
		if marshaled == string(clientSSHPub.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		s.extraMu.Lock()
		defer s.extraMu.Unlock()
		for _, k := range s.extraKeys {
			if marshaled == string(k.Marshal()) {
				return &ssh.Permissions{}, nil
			}
		}
		return nil, fmt.Errorf("unauthorized public key")
	}

	s.wg.Add(1)
	go s.serve(srvCfg)
	t.Cleanup(s.Close)
	return s
}

func (s *testSSHServer) Close() {
	_ = s.listener.Close()
	s.wg.Wait()
}

func (s *testSSHServer) serve(cfg *ssh.ServerConfig) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c, cfg)
		}(conn)
	}
}

func (s *testSSHServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	s.ConnCount.Add(1)

	go func() {
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handleSession(ch, requests)
			}()
		case "direct-tcpip":
			s.handleDirectTCPIP(newChan)
		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel")
		}
	}
}

func (s *testSSHServer) handleDirectTCPIP(newChan ssh.NewChannel) {
	var payload struct {
		DestAddr string
		DestPort uint32
		OrigAddr string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
		_ = newChan.Reject(ssh.Prohibited, err.Error())
		return
	}
	target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
	upstream, err := net.Dial("tcp", target)
	if err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := newChan.Accept()
	if err != nil {
		_ = upstream.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = ch.Close()
			_ = upstream.Close()
		})
	}
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		_, _ = io.Copy(upstream, ch)
		closeBoth()
	}()
	go func() {
		defer s.wg.Done()
		_, _ = io.Copy(ch, upstream)
		closeBoth()
	}()
}

func (s *testSSHServer) handleSession(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()

	var cmdMu sync.Mutex
	var runningCmd *exec.Cmd

	for req := range requests {
		switch req.Type {
		case "exec":
			var p struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			s.ExecCount.Add(1)
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

			cmd := exec.Command("/bin/sh", "-c", p.Command)
			if s.WorkDir != "" {
				cmd.Dir = s.WorkDir
			}
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

			if err := cmd.Start(); err != nil {
				sendExitStatus(ch, 127)
				return
			}
			cmdMu.Lock()
			runningCmd = cmd
			cmdMu.Unlock()

			go func() {
				waitErr := cmd.Wait()
				exitCode := 0
				if waitErr != nil {
					var ee *exec.ExitError
					if errors.As(waitErr, &ee) {
						exitCode = ee.ExitCode()
					} else {
						exitCode = 1
					}
				}
				sendExitStatus(ch, exitCode)
				_ = ch.CloseWrite()
				_ = ch.Close()
			}()

		case "signal":
			var p struct {
				Signal string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err == nil {
				cmdMu.Lock()
				rc := runningCmd
				cmdMu.Unlock()
				if rc != nil && rc.Process != nil {
					sig := syscall.SIGTERM
					if p.Signal == "KILL" {
						sig = syscall.SIGKILL
					}
					_ = syscall.Kill(-rc.Process.Pid, sig)
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "subsystem":
			var p struct {
				Name string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err != nil || p.Name != "sftp" {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			var opts []sftp.ServerOption
			if s.WorkDir != "" {
				opts = append(opts, sftp.WithServerWorkingDirectory(s.WorkDir))
			}
			srv, err := sftp.NewServer(ch, opts...)
			if err == nil {
				_ = srv.Serve()
				_ = srv.Close()
			}
			return

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func sendExitStatus(ch ssh.Channel, status int) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(status))
	_, _ = ch.SendRequest("exit-status", false, buf[:])
}
