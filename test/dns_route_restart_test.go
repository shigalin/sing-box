package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestRouterUpdateRulesRejectsRestartIncompatibleDNSRuleSet(t *testing.T) {
	const tag = "shared"
	const domainContent = `{"version":1,"rules":[{"domain":["example.test"]}]}`
	const cidrContent = `{"version":1,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`
	var incompatible atomic.Bool
	var attemptedRefresh atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, etag := domainContent, "initial"
		switch r.URL.Path {
		case "/incompatible":
			content, etag = cidrContent, "incompatible"
		case "/replacement":
			etag = "replacement"
			if incompatible.Load() {
				content, etag = cidrContent, "refreshed"
				attemptedRefresh.Add(1)
			}
		}
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, content)
	}))
	t.Cleanup(source.Close)
	remote := func(path string) option.RuleSet {
		return option.RuleSet{
			Type: C.RuleSetTypeRemote, Tag: []string{tag}, Format: C.RuleSetFormatSource,
			RemoteOptions: option.RemoteRuleSet{URL: source.URL + path, UpdateInterval: badoption.Duration(40 * time.Millisecond)},
		}
	}
	dnsOptions := dnsRuleSetOptions(tag)
	dnsOptions.Rules[0].DefaultOptions.QueryType = []option.DNSQueryType{1}
	ctx := include.Context(service.ContextWithDefaultRegistry(t.Context()))
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		DNS:       dnsOptions,
		Outbounds: []option.Outbound{{Type: C.TypeDirect}},
		Route:     &option.RouteOptions{RuleSet: []option.RuleSet{remote("/original")}},
		Log:       &option.LogOptions{Disabled: true},
		Experimental: &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{
			Enabled: true, Path: filepath.Join(t.TempDir(), "rules.db"),
		}},
	}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	require.NoError(t, instance.Start())
	router := instance.Router()
	initial := routerRuleSet(t, router, tag)
	cache := service.FromContext[adapter.CacheFile](ctx)
	require.NotNil(t, cache)

	t.Run("incompatible replacement is rejected before publication", func(t *testing.T) {
		err := router.UpdateRules(rejectRuleSetRules(tag), []option.RuleSet{remote("/incompatible")})
		require.ErrorContains(t, err, "Legacy Address Filter")
		require.Same(t, initial, routerRuleSet(t, router, tag))
		saved := cache.LoadRuleSet(tag)
		require.NotNil(t, saved)
		require.Equal(t, "initial", saved.LastEtag)
	})

	t.Run("accepted replacement rejects later incompatible refresh", func(t *testing.T) {
		require.NoError(t, router.UpdateRules(rejectRuleSetRules(tag), []option.RuleSet{remote("/replacement")}))
		current := routerRuleSet(t, router, tag)
		require.NotSame(t, initial, current)
		incompatible.Store(true)
		require.Eventually(t, func() bool { return attemptedRefresh.Load() >= 2 }, 2*time.Second, 10*time.Millisecond)
		require.False(t, current.Metadata().ContainsIPCIDRRule)
		saved := cache.LoadRuleSet(tag)
		require.NotNil(t, saved)
		require.Equal(t, "replacement", saved.LastEtag)
		require.JSONEq(t, domainContent, string(saved.Content))
	})
}
