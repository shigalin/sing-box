package rule

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type handoverTestCache struct {
	adapter.CacheFile
	saved *adapter.SavedBinary
}

func (c *handoverTestCache) LoadRuleSet(string) *adapter.SavedBinary {
	if c.saved == nil {
		return nil
	}
	snapshot := *c.saved
	return &snapshot
}

func (c *handoverTestCache) SaveRuleSet(_ string, saved *adapter.SavedBinary) error {
	snapshot := *saved
	c.saved = &snapshot
	return nil
}

type handoverTestHTTPManager struct{ adapter.HTTPClientManager }

func (handoverTestHTTPManager) DefaultTransport() adapter.HTTPTransport {
	return handoverTestTransport{}
}

type handoverTestTransport struct{ adapter.HTTPTransport }

func (handoverTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, E.New("unexpected fetch")
}

func (handoverTestTransport) CloseIdleConnections() {}

func TestRemoteRuleSetCacheHandoverKeepsValidatedContent(t *testing.T) {
	const validated = `{"version":1,"rules":[{"domain":["expected.test"]}]}`
	const previousUpdate = `{"version":1,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`
	for _, fromCache := range []bool{true, false} {
		name := "initial path"
		if fromCache {
			name = "warm cache"
		}
		t.Run(name, func(t *testing.T) {
			cache := &handoverTestCache{}
			ctx := service.ContextWith[adapter.CacheFile](t.Context(), cache)
			ctx = service.ContextWith[adapter.HTTPClientManager](ctx, handoverTestHTTPManager{})
			options := option.RuleSet{
				Type: C.RuleSetTypeRemote, Format: C.RuleSetFormatSource,
				RemoteOptions: option.RemoteRuleSet{URL: "https://source.test/rules.json"},
			}
			if !fromCache {
				options.RemoteOptions.InitialPath = filepath.Join(t.TempDir(), "initial.json")
				require.NoError(t, os.WriteFile(options.RemoteOptions.InitialPath, []byte(validated), 0o600))
			}
			candidate, err := NewRemoteRuleSet(ctx, logger.NOP(), "shared", options)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, candidate.Close()) })
			if fromCache {
				cache.saved = &adapter.SavedBinary{Content: []byte(validated), LastEtag: "validated", LastUpdated: time.Now(), URLHash: candidate.urlHash[:]}
			}
			candidate.SetCacheWritesEnabled(false)
			start := adapter.NewHTTPStartContext()
			defer start.Close()
			require.NoError(t, candidate.StartContext(context.Background(), start))
			require.True(t, candidate.Match(&adapter.InboundContext{Domain: "expected.test"}))
			require.False(t, candidate.Metadata().ContainsIPCIDRRule)

			// Simulate the previous owner refreshing the same URL while
			// the replacement is prepared but has not taken over the tag.
			require.NoError(t, cache.SaveRuleSet("shared", &adapter.SavedBinary{
				Content: []byte(previousUpdate), LastEtag: "other", LastUpdated: time.Now(), URLHash: candidate.urlHash[:],
			}))
			candidate.SetCacheWritesEnabled(true)
			saved := cache.LoadRuleSet("shared")
			require.NotNil(t, saved)
			require.JSONEq(t, validated, string(saved.Content))
			require.Equal(t, candidate.urlHash[:], saved.URLHash)

			if !fromCache {
				require.True(t, saved.LastUpdated.IsZero())
				require.NoError(t, os.Remove(options.RemoteOptions.InitialPath))
				restarted, err := NewRemoteRuleSet(ctx, logger.NOP(), "shared", options)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, restarted.Close()) })
				require.NoError(t, restarted.StartContext(context.Background(), start))
				require.True(t, restarted.Match(&adapter.InboundContext{Domain: "expected.test"}))
				require.True(t, restarted.lastUpdated.IsZero(), "the scheduler must still refresh a seeded cache immediately")
			}
		})
	}
}
