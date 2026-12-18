package rule

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/sing/service/pause"

	"go4.org/netipx"
)

var _ adapter.RuleSet = (*RemoteRuleSet)(nil)

type RemoteRuleSet struct {
	ctx            context.Context
	cancel         context.CancelFunc
	logger         logger.ContextLogger
	outbound       adapter.OutboundManager
	tag            string
	url            string
	urlHash        [32]byte
	initialPath    string
	options        option.RuleSet
	updateInterval time.Duration
	transport      adapter.HTTPTransport
	httpClient     *http.Client
	content        atomic.Pointer[ruleSetContent]
	// updateAccess serializes fetches and guards lastUpdated and lastEtag:
	// after UpdateRules a reused rule-set can briefly be driven by both the
	// retiring updater and its replacement.
	updateAccess sync.Mutex
	lastUpdated  time.Time
	lastEtag     string
	cacheFile    adapter.CacheFile
	// A remote set owns the cache for its tag only while it is the active
	// route set. DNS can keep refreshing a retired set without saving it.
	cacheAccess          sync.Mutex
	cacheWritesSuspended bool
	stagedCache          *adapter.SavedBinary
	pauseManager         pause.Manager
	access               sync.Mutex
	callbacks            list.List[adapter.RuleSetUpdateCallback]
	refs                 atomic.Int32
}

func NewRemoteRuleSet(ctx context.Context, logger logger.ContextLogger, tag string, options option.RuleSet) (*RemoteRuleSet, error) {
	err := adapter.BindOutboundReference(ctx, options.RemoteOptions.DownloadDetour, nil) //nolint:staticcheck
	if err != nil {
		return nil, err
	}
	if client := options.RemoteOptions.HTTPClient; client != nil {
		err = adapter.BindOutboundReference(ctx, client.Detour, nil)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	var updateInterval time.Duration
	if options.RemoteOptions.UpdateInterval > 0 {
		updateInterval = time.Duration(options.RemoteOptions.UpdateInterval)
	} else {
		updateInterval = 24 * time.Hour
	}
	var initialPath string
	if options.RemoteOptions.InitialPath != "" {
		initialPath = filemanager.BasePath(ctx, strings.ReplaceAll(options.RemoteOptions.InitialPath, C.RuleSetTagPlaceholder, tag))
		initialPath, _ = filepath.Abs(initialPath)
	}
	url := strings.ReplaceAll(options.RemoteOptions.URL, C.RuleSetTagPlaceholder, tag)
	ruleSet := &RemoteRuleSet{
		ctx:            ctx,
		cancel:         cancel,
		outbound:       service.FromContext[adapter.OutboundManager](ctx),
		logger:         logger,
		tag:            tag,
		url:            url,
		urlHash:        sha256.Sum256([]byte(url)),
		initialPath:    initialPath,
		options:        options,
		updateInterval: updateInterval,
		pauseManager:   service.FromContext[pause.Manager](ctx),
	}
	ruleSet.content.Store(&ruleSetContent{})
	return ruleSet, nil
}

func (s *RemoteRuleSet) Name() string {
	return s.tag
}

func (s *RemoteRuleSet) String() string {
	return s.content.Load().String()
}

func (s *RemoteRuleSet) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	s.cacheFile = service.FromContext[adapter.CacheFile](s.ctx)
	transport, err := s.resolveTransport()
	if err != nil {
		return E.Cause(err, "create rule-set http client")
	}
	startContext.Register(transport)
	s.transport = transport
	s.httpClient = &http.Client{Transport: transport}
	// A cached seed can have a zero lastUpdated and still be usable at
	// startup. The zero timestamp schedules an immediate refresh.
	loaded := false
	if s.cacheFile != nil {
		savedSet := s.cacheFile.LoadRuleSet(s.tag)
		if savedSet != nil {
			if len(savedSet.URLHash) > 0 && !bytes.Equal(savedSet.URLHash, s.urlHash[:]) {
				s.logger.Info("cached rule-set was downloaded from another URL, will refetch")
			} else {
				err = s.loadBytes(savedSet.Content, func() {
					s.lastUpdated = savedSet.LastUpdated
					s.lastEtag = savedSet.LastEtag
					s.stageLoadedCache(savedSet.Content)
				})
				if err != nil {
					s.logger.Warn(E.Cause(err, "restore cached rule-set, will refetch"))
				} else {
					loaded = true
				}
			}
		}
	}
	if !loaded && s.initialPath != "" {
		var content []byte
		content, err = filemanager.ReadFile(s.ctx, s.initialPath)
		if err == nil {
			err = s.loadBytes(content, func() {
				s.lastEtag = ""
				s.stageLoadedCache(content)
			})
		}
		if err != nil {
			s.logger.Warn(E.Cause(err, "load initial rule-set from ", s.initialPath))
		} else {
			loaded = true
		}
	}
	if !loaded {
		err = s.fetch(ctx, true)
		if err != nil {
			s.releaseTransport()
			return E.Cause(err, "initial rule-set: ", s.tag)
		}
	}
	return nil
}

func (s *RemoteRuleSet) Metadata() adapter.RuleSetMetadata {
	return s.content.Load().metadata
}

func (s *RemoteRuleSet) ExtractIPSet() []*netipx.IPSet {
	return common.FlatMap(s.content.Load().rules, extractIPSetFromRule)
}

func (s *RemoteRuleSet) IncRef() {
	s.refs.Add(1)
}

func (s *RemoteRuleSet) DecRef() {
	if s.refs.Add(-1) < 0 {
		panic("rule-set: negative refs")
	}
}

func (s *RemoteRuleSet) Cleanup() {
	if s.refs.Load() == 0 {
		discardRuleSetRules(&s.content)
	}
}

func (s *RemoteRuleSet) RegisterCallback(callback adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	s.access.Lock()
	defer s.access.Unlock()
	return s.callbacks.PushBack(callback)
}

func (s *RemoteRuleSet) UnregisterCallback(element *list.Element[adapter.RuleSetUpdateCallback]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.callbacks.Remove(element)
}

func (s *RemoteRuleSet) loadBytes(content []byte, accepted func()) error {
	var (
		ruleSet option.PlainRuleSetCompat
		err     error
	)
	switch s.options.Format {
	case C.RuleSetFormatSource:
		ruleSet, err = json.UnmarshalExtended[option.PlainRuleSetCompat](content)
		if err != nil {
			return err
		}
	case C.RuleSetFormatBinary:
		ruleSet, err = srs.Read(bytes.NewReader(content), false)
		if err != nil {
			return err
		}
	default:
		return E.New("unknown rule-set format: ", s.options.Format)
	}
	ruleSet, err = mmapRuleSet(s.ctx, s.logger, s.tag, ruleSet)
	if err != nil {
		return err
	}
	plainRuleSet, err := ruleSet.Upgrade()
	if err != nil {
		return err
	}
	rules := make([]adapter.HeadlessRule, len(plainRuleSet.Rules))
	for i, ruleOptions := range plainRuleSet.Rules {
		rules[i], err = NewHeadlessRule(s.ctx, ruleOptions)
		if err != nil {
			return E.Cause(err, "parse rule_set.rules.[", i, "]")
		}
	}
	metadata := buildRuleSetMetadata(plainRuleSet.Rules)
	err = publishRuleSetUpdate(s.ctx, s, metadata, func() {
		s.content.Store(&ruleSetContent{rules: rules, metadata: metadata})
		if accepted != nil {
			accepted()
		}
	})
	if err != nil {
		return err
	}
	s.access.Lock()
	callbacks := s.callbacks.Array()
	s.access.Unlock()
	for _, callback := range callbacks {
		callback(s)
	}
	return nil
}

// StartRetainedDNSRefresh keeps the DNS rule-set refreshing until it is closed,
// without letting a slow retired source delay active route rule-set updates.
func (s *RemoteRuleSet) StartRetainedDNSRefresh() {
	NewRuleSetUpdater(s.ctx, []adapter.RuleSet{s}).Start()
}

func (s *RemoteRuleSet) nextUpdate() time.Time {
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()
	return s.lastUpdated.Add(s.updateInterval)
}

func (s *RemoteRuleSet) updateOnce() {
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()
	if s.ctx.Err() != nil || s.transport == nil {
		return
	}
	err := s.fetch(s.ctx, false)
	if err != nil {
		s.logger.Error("fetch rule-set ", s.tag, ": ", err)
	} else {
		s.Cleanup()
	}
}

func (s *RemoteRuleSet) fetch(ctx context.Context, isStart bool) error {
	s.logger.Debug("updating rule-set ", s.tag, " from URL: ", s.url)
	request, err := http.NewRequest("GET", s.url, nil)
	if err != nil {
		return err
	}
	if s.lastEtag != "" {
		request.Header.Set("If-None-Match", s.lastEtag)
	}
	if !isStart {
		defer s.httpClient.CloseIdleConnections()
	}
	response, err := s.httpClient.Do(request.WithContext(ctx))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		s.lastUpdated = time.Now()
		s.refreshCacheTimestamp()
		s.logger.Info("update rule-set ", s.tag, ": not modified")
		return nil
	default:
		return E.New("unexpected status: ", response.Status)
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	err = s.loadBytes(content, func() {
		if eTagHeader := response.Header.Get("Etag"); eTagHeader != "" {
			s.lastEtag = eTagHeader
		}
		s.lastUpdated = time.Now()
		if s.cacheFile == nil {
			return
		}
		s.cacheAccess.Lock()
		defer s.cacheAccess.Unlock()
		if s.cacheWritesSuspended {
			if isStart {
				s.stagedCache = s.cacheSnapshot(content)
			}
		} else {
			s.saveCache(s.cacheSnapshot(content))
		}
	})
	if err != nil {
		return err
	}
	s.logger.Info("updated rule-set ", s.tag)
	return nil
}

func (s *RemoteRuleSet) stageLoadedCache(content []byte) {
	s.cacheAccess.Lock()
	defer s.cacheAccess.Unlock()
	if s.cacheFile != nil && s.cacheWritesSuspended {
		s.stagedCache = s.cacheSnapshot(content)
	}
}

func (s *RemoteRuleSet) cacheSnapshot(content []byte) *adapter.SavedBinary {
	return &adapter.SavedBinary{
		LastUpdated: s.lastUpdated,
		Content:     content,
		LastEtag:    s.lastEtag,
		URLHash:     s.urlHash[:],
	}
}

// SetCacheWritesEnabled controls which instance owns the cache for this tag.
// Content loaded while preparing a route change is saved only on publication.
func (s *RemoteRuleSet) SetCacheWritesEnabled(enabled bool) {
	s.cacheAccess.Lock()
	defer s.cacheAccess.Unlock()
	s.cacheWritesSuspended = !enabled
	if enabled && s.stagedCache != nil {
		s.saveCache(s.stagedCache)
		s.stagedCache = nil
	}
}

func (s *RemoteRuleSet) refreshCacheTimestamp() {
	s.cacheAccess.Lock()
	defer s.cacheAccess.Unlock()
	if s.cacheFile == nil || s.cacheWritesSuspended {
		return
	}
	saved := s.cacheFile.LoadRuleSet(s.tag)
	if saved == nil || saved.LastEtag != s.lastEtag ||
		(len(saved.URLHash) > 0 && !bytes.Equal(saved.URLHash, s.urlHash[:])) {
		return
	}
	saved.LastUpdated = s.lastUpdated
	saved.URLHash = s.urlHash[:]
	s.saveCache(saved)
}

func (s *RemoteRuleSet) saveCache(saved *adapter.SavedBinary) {
	if err := s.cacheFile.SaveRuleSet(s.tag, saved); err != nil {
		s.logger.Error("save rule-set cache: ", err)
	}
}

func (s *RemoteRuleSet) resolveTransport() (adapter.HTTPTransport, error) {
	httpClientManager := service.FromContext[adapter.HTTPClientManager](s.ctx)
	if s.options.RemoteOptions.HTTPClient != nil && !s.options.RemoteOptions.HTTPClient.IsEmpty() {
		if s.options.RemoteOptions.DownloadDetour.Tag != "" { //nolint:staticcheck
			return nil, E.New("http_client is conflict with deprecated download_detour field")
		}
		return httpClientManager.ResolveTransport(s.ctx, s.logger, *s.options.RemoteOptions.HTTPClient)
	}
	if s.options.RemoteOptions.DownloadDetour.Tag != "" { //nolint:staticcheck
		deprecated.Report(s.ctx, deprecated.OptionLegacyRuleSetDownloadDetour)
		return httpClientManager.ResolveTransport(s.ctx, s.logger, option.HTTPClientOptions{
			DialerOptions: option.DialerOptions{
				Detour: s.options.RemoteOptions.DownloadDetour, //nolint:staticcheck
			},
			DisableEmptyDirectCheck: true,
		})
	}
	defaultTransport := httpClientManager.DefaultTransport()
	if defaultTransport == nil {
		return nil, E.New("default http client transport is not initialized")
	}
	return defaultTransport, nil
}

func (s *RemoteRuleSet) releaseTransport() {
	s.updateAccess.Lock()
	transport := s.transport
	s.transport = nil
	s.updateAccess.Unlock()
	if transport == nil {
		return
	}
	if releaser, ok := service.FromContext[adapter.HTTPClientManager](s.ctx).(interface {
		ReleaseTransport(adapter.HTTPTransport)
	}); ok {
		releaser.ReleaseTransport(transport)
	} else {
		transport.CloseIdleConnections()
	}
}

func (s *RemoteRuleSet) Close() error {
	s.content.Store(&ruleSetContent{})
	s.cancel()
	s.releaseTransport()
	return nil
}

func (s *RemoteRuleSet) Match(metadata *adapter.InboundContext) bool {
	return s.content.Load().Match(metadata)
}

func (s *RemoteRuleSet) loadContent() *ruleSetContent {
	return s.content.Load()
}
