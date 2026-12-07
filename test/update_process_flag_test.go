package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// blockingRuleSetCache holds a rule-set cache write until released.
type blockingRuleSetCache struct {
	adapter.CacheFile
	saving  chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *blockingRuleSetCache) StoreFakeIP() bool                       { return false }
func (c *blockingRuleSetCache) StoreRDRC() bool                         { return false }
func (c *blockingRuleSetCache) StoreDNS() bool                          { return false }
func (c *blockingRuleSetCache) LoadRuleSet(string) *adapter.SavedBinary { return nil }

func (c *blockingRuleSetCache) SaveRuleSet(string, *adapter.SavedBinary) error {
	c.once.Do(func() { close(c.saving) })
	<-c.release
	return nil
}

// TestRouterUpdateRulesProcessFlagPublishedWithRules checks that processes
// are looked up as soon as rules that need them are published, also while
// UpdateRules hands the remote rule-set cache over.
func TestRouterUpdateRulesProcessFlagPublishedWithRules(t *testing.T) {
	for _, inRuleSet := range []bool{false, true} {
		name := "process rule"
		if inRuleSet {
			name = "process rule-set"
		}
		t.Run(name, func(t *testing.T) {
			testProcessFlagPublishedWithRules(t, inRuleSet)
		})
	}
}

func testProcessFlagPublishedWithRules(t *testing.T, inRuleSet bool) {
	localPath := filepath.Join(t.TempDir(), "local.json")
	require.NoError(t, os.WriteFile(localPath, []byte(`{"version":1,"rules":[{"port":[1]}]}`), 0o600))
	remoteContent := `{"version":1,"rules":[{"port":[1]}]}`
	if inRuleSet {
		remoteContent = `{"version":1,"rules":[{"process_name":["sing-box-test"]}]}`
	}
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, remoteContent)
	}))
	t.Cleanup(remote.Close)
	cache := &blockingRuleSetCache{saving: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(cache.release) })
	defer release()
	ctx := include.Context(service.ContextWithDefaultRegistry(t.Context()))
	service.MustRegister[adapter.CacheFile](ctx, cache)
	sets := []option.RuleSet{localRuleSet("local", localPath)}
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log:       &option.LogOptions{Level: "warning"},
		Outbounds: []option.Outbound{{Type: C.TypeDirect}},
		Route:     &option.RouteOptions{Rules: rejectRuleSetRules("local"), RuleSet: sets},
	}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	require.NoError(t, instance.Start())
	router := instance.Router()
	require.False(t, router.NeedFindProcess())

	rules := rejectRuleSetRules("local", "remote")
	if !inRuleSet {
		processRule := rejectRuleSetRules()[0]
		processRule.DefaultOptions.ProcessName = []string{"sing-box-test"}
		rules = append([]option.Rule{processRule}, rules...)
	}
	sets = append(sets, option.RuleSet{
		Type: C.RuleSetTypeRemote, Tag: []string{"remote"}, Format: C.RuleSetFormatSource,
		RemoteOptions: option.RemoteRuleSet{URL: remote.URL},
	})
	done := make(chan error, 1)
	go func() { done <- router.UpdateRules(rules, sets) }()
	select {
	case <-cache.saving:
	case err := <-done:
		t.Fatalf("update finished without saving the remote rule-set cache: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("remote rule-set cache was not saved")
	}
	require.Len(t, router.Rules(), len(rules), "the new rules are published")
	require.True(t, router.NeedFindProcess(), "published process rules must be matched")
	release()
	require.NoError(t, <-done)
	require.True(t, router.NeedFindProcess())
}
