package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestRouterUpdateRulesLocalWatch(t *testing.T) {
	for _, missingSibling := range []bool{false, true} {
		name := "file changed during download"
		if missingSibling {
			name = "sibling directory lost during download"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "local.json")
			otherPath := filepath.Join(t.TempDir(), "other.json")
			writeWatchRule(t, path, "old.example")
			writeWatchRule(t, otherPath, "other.example")
			fetching, resume := make(chan struct{}), make(chan struct{})
			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(fetching)
				<-resume
				_, _ = io.WriteString(w, `{"version":1,"rules":[{"domain":["remote.example"]}]}`)
			}))
			t.Cleanup(remote.Close)
			unblock := sync.OnceFunc(func() { close(resume) })
			defer unblock()

			instance := startInstance(t, option.Options{Outbounds: []option.Outbound{{Type: C.TypeDirect}}})
			router := instance.Router()
			sets := []option.RuleSet{
				localRuleSet("local", path),
				localRuleSet("other", otherPath),
				{Type: C.RuleSetTypeRemote, Tag: []string{"remote"}, Format: C.RuleSetFormatSource, RemoteOptions: option.RemoteRuleSet{URL: remote.URL}},
			}
			done := make(chan error, 1)
			go func() { done <- router.UpdateRules(rejectRuleSetRules("local", "other", "remote"), sets) }()
			select {
			case <-fetching:
			case err := <-done:
				t.Fatalf("update finished before downloading the remote rule-set: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("remote rule-set download did not start")
			}
			if missingSibling {
				require.NoError(t, os.RemoveAll(filepath.Dir(otherPath)))
			} else {
				writeWatchRule(t, path, "new.example")
			}
			unblock()
			require.NoError(t, <-done)
			local := routerRuleSet(t, router, "local")
			if missingSibling {
				writeWatchRule(t, path, "new.example")
			}
			require.Eventually(t, func() bool {
				return local.Match(&adapter.InboundContext{Domain: "new.example"})
			}, 2*time.Second, 10*time.Millisecond)
			if missingSibling {
				// A later UpdateRules keeps the same object and should retry its watch.
				held := routerRuleSet(t, router, "other")
				require.NoError(t, os.Mkdir(filepath.Dir(otherPath), 0o700))
				writeWatchRule(t, otherPath, "restored.example")
				require.NoError(t, router.UpdateRules(rejectRuleSetRules("other", "local", "remote"), sets))
				require.Same(t, held, routerRuleSet(t, router, "other"))
				writeWatchRule(t, otherPath, "edited.example")
				require.Eventually(t, func() bool {
					return held.Match(&adapter.InboundContext{Domain: "edited.example"})
				}, 2*time.Second, 10*time.Millisecond)
			}
		})
	}
}

func TestRouterUpdateRulesReleasesRetiredWatch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux inotify accounting")
	}
	count := func() int {
		files, err := filepath.Glob("/proc/self/fdinfo/*")
		require.NoError(t, err)
		n := 0
		for _, file := range files {
			data, _ := os.ReadFile(file)
			n += strings.Count(string(data), "inotify wd:")
		}
		return n
	}
	a, b := filepath.Join(t.TempDir(), "a.json"), filepath.Join(t.TempDir(), "b.json")
	writeWatchRule(t, a, "a.example")
	writeWatchRule(t, b, "b.example")
	initial := count()
	instance := startInstance(t, option.Options{
		Outbounds: []option.Outbound{{Type: C.TypeDirect}},
		Route:     &option.RouteOptions{Rules: rejectRuleSetRules("a", "b"), RuleSet: []option.RuleSet{localRuleSet("a", a), localRuleSet("b", b)}},
	})
	router := instance.Router()
	require.Equal(t, initial+2, count())
	require.NoError(t, router.UpdateRules(rejectRuleSetRules("a"), []option.RuleSet{localRuleSet("a", a)}))
	require.Eventually(t, func() bool {
		return count() == initial+1
	}, 35*time.Second, 100*time.Millisecond)
}

func writeWatchRule(t *testing.T, path string, domain string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(`{"version":1,"rules":[{"domain":["`+domain+`"]}]}`), 0o600))
}
