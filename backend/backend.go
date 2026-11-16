// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package backend

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/version"
)

// ClientInfo is the client implementation the proxy reports to back ends
// unless the caller supplies its own.
var ClientInfo = &mcp.Implementation{Name: "mcp-secproxy", Version: version.Version}

// Backend is a configured back-end MCP server (DESIGN.md §0). It starts
// back-end instances; when and for whom is decided by the proxy core (§4.9).
type Backend struct {
	cfg      *config.Backend
	launcher Launcher
	logger   *slog.Logger
	events   func(inspect.BackendEvent)
}

// Options configure a Backend.
type Options struct {
	// Launcher creates the processes. Default: ExecLauncher.
	Launcher Launcher
	Logger   *slog.Logger
	// Events receives operational events (instance start and exit). It may
	// be nil.
	Events func(inspect.BackendEvent)
}

// New returns the back end described by cfg.
func New(cfg *config.Backend, opts Options) *Backend {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Launcher == nil {
		opts.Launcher = ExecLauncher{Logger: opts.Logger}
	}
	return &Backend{cfg: cfg, launcher: opts.Launcher, logger: opts.Logger, events: opts.Events}
}

// Name returns the back end's configured name.
func (b *Backend) Name() string { return b.cfg.Name }

// Config returns the back end's configuration.
func (b *Backend) Config() *config.Backend { return b.cfg }

// OpenOptions configure a new back-end instance.
type OpenOptions struct {
	// ProtocolVersion is the version to request from the back end
	// (D21/D45). Empty means the SDK's latest.
	ProtocolVersion string
	// ClientInfo is reported to the back end. Default: ClientInfo.
	ClientInfo *mcp.Implementation
	// ClientOptions carry the handlers and the capabilities announced to the
	// back end; they are set by the proxy core.
	ClientOptions *mcp.ClientOptions
	// Middleware installed on the back-end client.
	ReceivingMiddleware []mcp.Middleware
	SendingMiddleware   []mcp.Middleware
}

// Instance is a running back-end process with its MCP client session.
type Instance struct {
	backend string
	client  *mcp.Client
	session *mcp.ClientSession
	barrier *notificationBarrier

	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// Open starts a back-end process and performs the MCP handshake
// (initialize, or server/discover for 2026-07-28).
func (b *Backend) Open(ctx context.Context, opts OpenOptions) (*Instance, error) {
	cmd, err := b.launcher.Command(ctx, b.cfg.Name, b.cfg.Process)
	if err != nil {
		return nil, fmt.Errorf("back end %s: %w", b.cfg.Name, err)
	}
	transport := &mcp.CommandTransport{
		Command:           cmd,
		TerminateDuration: b.cfg.Process.TerminateAfter,
		MaxLineLength:     int(b.cfg.Process.MaxLineLength),
	}
	info := opts.ClientInfo
	if info == nil {
		info = ClientInfo
	}
	client := mcp.NewClient(info, opts.ClientOptions)
	barrier := newNotificationBarrier()
	// The barrier's middleware is added last, so it runs first (outermost).
	client.AddReceivingMiddleware(opts.ReceivingMiddleware...)
	client.AddReceivingMiddleware(barrier.middleware)
	client.AddSendingMiddleware(opts.SendingMiddleware...)

	session, err := client.Connect(ctx, &countingTransport{Transport: transport, barrier: barrier},
		&mcp.ClientSessionOptions{ProtocolVersion: opts.ProtocolVersion})
	if err != nil {
		return nil, fmt.Errorf("back end %s: connecting: %w", b.cfg.Name, err)
	}
	inst := &Instance{backend: b.cfg.Name, client: client, session: session, barrier: barrier, done: make(chan struct{})}
	b.emit(inspect.BackendEvent{Kind: inspect.InstanceStarted, Message: "back-end instance started",
		Details: map[string]string{"protocol_version": inst.ProtocolVersion()}})
	go func() {
		// The session ends when the process exits or the instance is
		// closed; the SDK then reaps the process.
		err := session.Wait()
		close(inst.done)
		b.emit(inspect.BackendEvent{Kind: inspect.InstanceExited, Message: "back-end instance exited", Err: err})
	}()
	return inst, nil
}

func (b *Backend) emit(e inspect.BackendEvent) {
	if b.events != nil {
		b.events(e)
	}
}

// AwaitNotifications blocks until all notifications the back end sent so far
// have been handled by the receiving middleware. Call it after a request
// returns, before answering the client: the SDK may deliver a response
// before notifications that preceded it (see notificationBarrier).
// SDK workaround S1 (go-sdk c15e86b, docs/sdk-notes.md).
func (i *Instance) AwaitNotifications(ctx context.Context) { i.barrier.Wait(ctx) }

// Client returns the MCP client of the instance.
func (i *Instance) Client() *mcp.Client { return i.client }

// Session returns the MCP client session to the back end.
func (i *Instance) Session() *mcp.ClientSession { return i.session }

// InitializeResult returns the back end's handshake result.
func (i *Instance) InitializeResult() *mcp.InitializeResult { return i.session.InitializeResult() }

// ProtocolVersion returns the negotiated protocol version.
func (i *Instance) ProtocolVersion() string {
	if r := i.session.InitializeResult(); r != nil {
		return r.ProtocolVersion
	}
	return ""
}

// Done is closed when the back-end process has exited.
func (i *Instance) Done() <-chan struct{} { return i.done }

// Close shuts the instance down: it closes the process's stdin, then sends
// SIGTERM and SIGKILL after the configured grace (terminate_after). It
// waits until the process has exited and may be called repeatedly.
func (i *Instance) Close() error {
	i.closeOnce.Do(func() {
		i.closeErr = i.session.Close()
		<-i.done
	})
	return i.closeErr
}
