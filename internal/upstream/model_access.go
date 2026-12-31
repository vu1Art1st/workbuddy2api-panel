package upstream

import (
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// ModelAccessCatalog 企业版 / 个人版模型目录缓存：区分同域（cn）下企业版账号与个人版
// 账号各自的模型配置差异（例如企业号 knvqaqis7j4m 未配置部分个人版模型，直接请求会
// 收到 400 code=11136 model not allowed）。
//
// Supports 只在已缓存的目录上做纯内存判断，绝不阻塞调用方做网络请求；目录缺失时
// 返回 true（未知先放行，交由 (账号, 模型) 11136 负缓存兜底）并触发一次后台刷新。
type ModelAccessCatalog struct {
	fetch func(*auth.Auth) ([]ModelInfo, error)
	ttl   time.Duration

	mu         sync.Mutex
	buckets    map[string]modelAccessBucket
	refreshing map[string]bool
}

type modelAccessBucket struct {
	models  map[string]bool
	fetched time.Time
}

// modelAccessTTL 模型目录缓存时长：与动态模型目录缓存一致，避免频繁打上游目录端点。
const modelAccessTTL = 10 * time.Minute

// NewModelAccessCatalog 构造目录缓存；fetch 通常传 client.FetchModels。
func NewModelAccessCatalog(fetch func(*auth.Auth) ([]ModelInfo, error)) *ModelAccessCatalog {
	return &ModelAccessCatalog{
		fetch:      fetch,
		ttl:        modelAccessTTL,
		buckets:    make(map[string]modelAccessBucket),
		refreshing: make(map[string]bool),
	}
}

func modelAccessKey(a *auth.Auth) string {
	if a == nil {
		return ""
	}
	if a.IsEnterprise() {
		ent := a.EnterpriseID
		if len(ent) > 12 {
			ent = ent[:12]
		}
		return "ent:" + ent
	}
	return "personal:" + a.Realm()
}

// Supports 报告账号所属分组（个人版 / 具体企业 ID 的企业版）是否配置了该模型。
// 未缓存或缓存尚未就绪时返回 true（不阻塞新模型冷启动）；确认不在目录内才返回 false。
func (c *ModelAccessCatalog) Supports(a *auth.Auth, model string) bool {
	if c == nil || a == nil || model == "" || c.fetch == nil {
		return true
	}
	key := modelAccessKey(a)
	c.mu.Lock()
	b, ok := c.buckets[key]
	fresh := ok && time.Since(b.fetched) < c.ttl
	needRefresh := !fresh && !c.refreshing[key]
	if needRefresh {
		c.refreshing[key] = true
	}
	c.mu.Unlock()

	if needRefresh {
		go func() {
			infos, err := c.fetch(a)
			c.mu.Lock()
			delete(c.refreshing, key)
			if err == nil && len(infos) > 0 {
				set := make(map[string]bool, len(infos))
				for _, mi := range infos {
					if mi.ID != "" {
						set[mi.ID] = true
					}
				}
				c.buckets[key] = modelAccessBucket{models: set, fetched: time.Now()}
			}
			c.mu.Unlock()
		}()
	}

	if !ok || len(b.models) == 0 {
		return true
	}
	return b.models[model]
}
