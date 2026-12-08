package route

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type staticDefaultInterfaceMonitor struct {
	tun.DefaultInterfaceMonitor
	defaultInterface *control.Interface
}

func (m *staticDefaultInterfaceMonitor) DefaultInterface() *control.Interface {
	return m.defaultInterface
}

// A server that binds default_interface keeps the network up while that
// interface is missing, as long as the host has a default interface.
func TestMissingBindInterfaceDoesNotPauseNetwork(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		defaultInterface *control.Interface
		pausedBefore     bool
		wantPaused       bool
	}{
		{name: "default interface present", defaultInterface: &control.Interface{Index: 2, Name: "eth0"}, wantPaused: false},
		{name: "wakes a paused network", defaultInterface: &control.Interface{Index: 2, Name: "eth0"}, pausedBefore: true, wantPaused: false},
		// Control: without any default interface the network still pauses.
		{name: "no default interface", wantPaused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := pause.WithDefaultManager(context.Background())
			manager := &NetworkManager{
				logger:           logger.NOP(),
				pauseManager:     pause.ManagerFromContext(ctx),
				interfaceMonitor: &staticDefaultInterfaceMonitor{defaultInterface: tc.defaultInterface},
				defaultOptions:   adapter.NetworkOptions{BindInterface: "wg0"},
				startedCtx:       ctx,
			}
			if tc.pausedBefore {
				manager.pauseManager.NetworkPause()
			}
			manager.interfaceUpdateAccess.Lock()
			manager.dispatchInterfaceUpdateLocked()
			manager.interfaceUpdateAccess.Unlock()
			require.Equal(t, tc.wantPaused, manager.pauseManager.IsNetworkPaused())
		})
	}
}
