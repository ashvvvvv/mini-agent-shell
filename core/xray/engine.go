package xray

import (
	"context"
	"fmt"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	"github.com/xtls/xray-core/app/dispatcher"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
)

// Engine implements core.Engine backed by Xray-core.
type Engine struct {
	instance           *xrayCore.Instance
	inboundManager     inbound.Manager
	inboundTags        []string
	inboundDefaultFlow map[string]string
}

var _ core.Engine = (*Engine)(nil)

func NewEngineFromFile(path string, tuning core.HY2Tuning, hook *core.TrafficHook) (*Engine, error) {
	built, err := LoadConfigFile(path, tuning)
	if err != nil {
		return nil, err
	}
	return NewEngine(built, hook)
}

func NewEngineFromBytes(data []byte, tuning core.HY2Tuning, hook *core.TrafficHook) (*Engine, error) {
	built, err := LoadConfigBytes(data, tuning)
	if err != nil {
		return nil, err
	}
	return NewEngine(built, hook)
}

func NewEngine(built *BuiltConfig, hook *core.TrafficHook) (*Engine, error) {
	if built == nil {
		return nil, fmt.Errorf("built config is nil")
	}

	// Step 1: Create Xray Instance with App features only (no DefaultDispatcher yet,
	// and no Inbounds/Outbounds yet so InboundHandlers bind to our HookedDispatcher).
	instance, err := xrayCore.New(&xrayCore.Config{
		App: built.AppConfigs,
	})
	if err != nil {
		return nil, fmt.Errorf("create xray instance: %w", err)
	}

	// Step 2: Initialize upstream DefaultDispatcher and wrap it in HookedDispatcher.
	defaultDisp := new(dispatcher.DefaultDispatcher)
	if err := instance.RequireFeatures(func(om outbound.Manager, r routing.Router, pm policy.Manager, sm stats.Manager) error {
		return defaultDisp.Init(&dispatcher.Config{}, om, r, pm, sm)
	}, false); err != nil {
		_ = instance.Close()
		return nil, fmt.Errorf("init default dispatcher: %w", err)
	}
	hookedDisp := NewHookedDispatcher(defaultDisp, hook)
	if err := instance.AddFeature(hookedDisp); err != nil {
		_ = instance.Close()
		return nil, fmt.Errorf("register hooked dispatcher: %w", err)
	}

	// Step 3: Register Outbound and Inbound handlers now that HookedDispatcher is active.
	for _, outCfg := range built.OutboundConfigs {
		if err := xrayCore.AddOutboundHandler(instance, outCfg); err != nil {
			_ = instance.Close()
			return nil, fmt.Errorf("add outbound %q: %w", outCfg.Tag, err)
		}
	}
	for _, inCfg := range built.InboundConfigs {
		if err := xrayCore.AddInboundHandler(instance, inCfg); err != nil {
			_ = instance.Close()
			return nil, fmt.Errorf("add inbound %q: %w", inCfg.Tag, err)
		}
	}

	ihm, ok := instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok || ihm == nil {
		_ = instance.Close()
		return nil, fmt.Errorf("xray inbound.Manager feature not found")
	}

	tags := make([]string, len(built.InboundTags))
	copy(tags, built.InboundTags)
	flows := make(map[string]string, len(built.InboundDefaultFlow))
	for k, v := range built.InboundDefaultFlow {
		flows[k] = v
	}

	return &Engine{
		instance:           instance,
		inboundManager:     ihm,
		inboundTags:        tags,
		inboundDefaultFlow: flows,
	}, nil
}

func (e *Engine) Start() error {
	return e.instance.Start()
}

func (e *Engine) Close() error {
	return e.instance.Close()
}

func (e *Engine) InboundTags() []string {
	out := make([]string, len(e.inboundTags))
	copy(out, e.inboundTags)
	return out
}

func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	ctx := context.Background()
	for _, tag := range e.inboundTags {
		handler, err := e.inboundManager.GetHandler(ctx, tag)
		if err != nil {
			return fmt.Errorf("get inbound handler %q: %w", tag, err)
		}
		gi, ok := handler.(proxy.GetInbound)
		if !ok {
			continue
		}
		rawProxy := gi.GetInbound()
		next := usersByInbound[tag]
		old := oldByInbound[tag]
		if old == nil {
			old = map[int]panelapi.User{}
		}

		handled, err := applyVLESSUsers(ctx, rawProxy, tag, e.inboundDefaultFlow[tag], next, old)
		if err != nil {
			return err
		}
		if handled {
			continue
		}
		if _, err := applyHysteria2Users(ctx, rawProxy, tag, next, old); err != nil {
			return err
		}
	}
	return nil
}

var _ = (*session.Context)(nil)
