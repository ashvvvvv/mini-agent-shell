package xray

import (
	"context"
	"sync/atomic"
	"time"

	"mini-xray-agent/core"
	"mini-xray-agent/counter"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

// defaultPipeBufferLimit bounds per-pipe buffered MultiBuffers to 16 KB
// (2 x 8 KB Xray buf.Buffer chunks) instead of Xray's 512 KB amd64 default,
// cutting worst-case per-connection in-flight pipe memory by 32x while keeping
// backpressure responsive under rate limiting.
const defaultPipeBufferLimit = 16 * 1024

// HookedDispatcher wraps Xray's upstream *dispatcher.DefaultDispatcher without
// forking or duplicating its internal routing/sniffing logic. It intercepts
// Dispatch and DispatchLink to wrap each session's transport.Link with atomic
// traffic counters and dual-layer directional token-bucket rate limiters.
type HookedDispatcher struct {
	inner *dispatcher.DefaultDispatcher
	hook  *core.TrafficHook
}

func NewHookedDispatcher(inner *dispatcher.DefaultDispatcher, hook *core.TrafficHook) *HookedDispatcher {
	return &HookedDispatcher{
		inner: inner,
		hook:  hook,
	}
}

func (d *HookedDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

func (d *HookedDispatcher) Start() error {
	return d.inner.Start()
}

func (d *HookedDispatcher) Close() error {
	return d.inner.Close()
}

func (d *HookedDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	ctx, inboundTag, userEmail := prepareSessionContext(ctx)
	inboundLink, err := d.inner.Dispatch(ctx, dest)
	if err != nil || inboundLink == nil || userEmail == "" || d.hook == nil {
		return inboundLink, err
	}
	storage := d.hook.Storage(inboundTag, userEmail)
	nodeRx, nodeTx, userRx, userTx := d.hook.DirectionalLimiters(userEmail)
	isUDP := dest.Network == net.Network_UDP

	// In Dispatch(ctx, dest), the returned inboundLink is used by the inbound handler:
	// - inboundLink.Writer is written by the inbound (uplink: client -> outbound)
	// - inboundLink.Reader is read by the inbound (downlink: outbound -> client)
	inboundLink.Writer = newHookedWriter(inboundLink.Writer, &storage.UpCounter, nodeRx, userRx, isUDP)
	inboundLink.Reader = newHookedReader(inboundLink.Reader, &storage.DownCounter, nodeTx, userTx, isUDP)
	return inboundLink, nil
}

func (d *HookedDispatcher) DispatchLink(ctx context.Context, dest net.Destination, outboundLink *transport.Link) error {
	ctx, inboundTag, userEmail := prepareSessionContext(ctx)
	if outboundLink != nil && userEmail != "" && d.hook != nil {
		storage := d.hook.Storage(inboundTag, userEmail)
		nodeRx, nodeTx, userRx, userTx := d.hook.DirectionalLimiters(userEmail)
		isUDP := dest.Network == net.Network_UDP

		// In DispatchLink(ctx, dest, outboundLink), outboundLink is passed to the outbound handler:
		// - outboundLink.Reader is read by the outbound (uplink: client -> outbound)
		// - outboundLink.Writer is written by the outbound (downlink: outbound -> client)
		outboundLink.Reader = newHookedReader(outboundLink.Reader, &storage.UpCounter, nodeRx, userRx, isUDP)
		outboundLink.Writer = newHookedWriter(outboundLink.Writer, &storage.DownCounter, nodeTx, userTx, isUDP)
	}
	return d.inner.DispatchLink(ctx, dest, outboundLink)
}

func prepareSessionContext(ctx context.Context) (context.Context, string, string) {
	ctx = policy.ContextWithBufferPolicy(ctx, policy.Buffer{PerConnection: defaultPipeBufferLimit})
	in := session.InboundFromContext(ctx)
	if in == nil {
		return ctx, "", ""
	}
	// Disable raw TCP splice copy (CanSpliceCopy = 3) so XTLS Vision never
	// bypasses our userland traffic counters and rate limiters.
	in.CanSpliceCopy = 3
	inboundTag := in.Tag
	var userEmail string
	if in.User != nil {
		userEmail = in.User.Email
	}
	return ctx, inboundTag, userEmail
}

type hookedReader struct {
	inner   buf.Reader
	counter *atomic.Int64
	nodeLim *counter.RateLimiter
	userLim *counter.RateLimiter
	isUDP   bool
}

func newHookedReader(inner buf.Reader, c *atomic.Int64, nodeLim, userLim *counter.RateLimiter, isUDP bool) buf.Reader {
	if inner == nil {
		return nil
	}
	return &hookedReader{
		inner:   inner,
		counter: c,
		nodeLim: nodeLim,
		userLim: userLim,
		isUDP:   isUDP,
	}
}

func (r *hookedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.inner.ReadMultiBuffer()
	return r.accountAndLimit(mb, err)
}

func (r *hookedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	tr, ok := r.inner.(buf.TimeoutReader)
	if !ok {
		return nil, buf.ErrNotTimeoutReader
	}
	mb, err := tr.ReadMultiBufferTimeout(timeout)
	return r.accountAndLimit(mb, err)
}

func (r *hookedReader) accountAndLimit(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if mb.IsEmpty() {
		return mb, err
	}
	n := int(mb.Len())
	if r.counter != nil && n > 0 {
		r.counter.Add(int64(n))
	}
	if r.isUDP {
		if r.nodeLim != nil {
			if ok, lerr := r.nodeLim.Allow(n); lerr != nil || !ok {
				buf.ReleaseMulti(mb)
				return nil, err
			}
		}
		if r.userLim != nil {
			if ok, lerr := r.userLim.Allow(n); lerr != nil || !ok {
				buf.ReleaseMulti(mb)
				return nil, err
			}
		}
		return mb, err
	}
	if r.nodeLim != nil {
		if lerr := r.nodeLim.Wait(n); lerr != nil {
			buf.ReleaseMulti(mb)
			return nil, lerr
		}
	}
	if r.userLim != nil {
		if lerr := r.userLim.Wait(n); lerr != nil {
			buf.ReleaseMulti(mb)
			return nil, lerr
		}
	}
	return mb, err
}

func (r *hookedReader) Interrupt() {
	common.Interrupt(r.inner)
}

func (r *hookedReader) Close() error {
	return common.Close(r.inner)
}

type hookedWriter struct {
	inner   buf.Writer
	counter *atomic.Int64
	nodeLim *counter.RateLimiter
	userLim *counter.RateLimiter
	isUDP   bool
}

func newHookedWriter(inner buf.Writer, c *atomic.Int64, nodeLim, userLim *counter.RateLimiter, isUDP bool) buf.Writer {
	if inner == nil {
		return nil
	}
	return &hookedWriter{
		inner:   inner,
		counter: c,
		nodeLim: nodeLim,
		userLim: userLim,
		isUDP:   isUDP,
	}
}

func (w *hookedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		return w.inner.WriteMultiBuffer(mb)
	}
	n := int(mb.Len())
	if w.isUDP {
		if w.userLim != nil {
			if ok, lerr := w.userLim.Allow(n); lerr != nil || !ok {
				buf.ReleaseMulti(mb)
				return nil
			}
		}
		if w.nodeLim != nil {
			if ok, lerr := w.nodeLim.Allow(n); lerr != nil || !ok {
				buf.ReleaseMulti(mb)
				return nil
			}
		}
	} else {
		if w.userLim != nil {
			if err := w.userLim.Wait(n); err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
		}
		if w.nodeLim != nil {
			if err := w.nodeLim.Wait(n); err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
		}
	}
	err := w.inner.WriteMultiBuffer(mb)
	if err == nil && w.counter != nil && n > 0 {
		w.counter.Add(int64(n))
	}
	return err
}

func (w *hookedWriter) Interrupt() {
	common.Interrupt(w.inner)
}

func (w *hookedWriter) Close() error {
	return common.Close(w.inner)
}
