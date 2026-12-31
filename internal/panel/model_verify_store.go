package panel

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// modelVerifyStore 服务端 global 模型验证结果存储：
// 一旦某模型验证过，结果持久保留在服务端（跨重启、跨浏览器、跨刷新保持），
// 只有用户再次验证该模型时才覆盖对应条目；未出现过的新模型不在 map 中，前端显示「待验证」。
type modelVerifyStore struct {
	once sync.Once
	mu   sync.RWMutex
	path string
	data map[string]modelVerifyResult
}

func (s *modelVerifyStore) init() {
	s.once.Do(func() {
		s.data = make(map[string]modelVerifyResult)
		if s.path == "" {
			return // 未配置路径：纯内存（测试默认走这里，不写工作区文件）
		}
		raw, err := os.ReadFile(s.path)
		if err != nil {
			return
		}
		var m map[string]modelVerifyResult
		if json.Unmarshal(raw, &m) == nil && m != nil {
			s.data = m
		}
	})
}

func (s *modelVerifyStore) snapshot() map[string]modelVerifyResult {
	s.init()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]modelVerifyResult, len(s.data))
	for k, v := range s.data {
		out[k] = v
	}
	return out
}

func (s *modelVerifyStore) put(r modelVerifyResult) {
	if r.Model == "" {
		return
	}
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[r.Model] = r
	if s.path == "" {
		return
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		log.Printf("panel: model verify store marshal failed: %v", err)
		return
	}
	if dir := filepath.Dir(s.path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("panel: model verify store write failed: %v", err)
		return
	}
	if err := os.Rename(tmp, s.path); err != nil {
		log.Printf("panel: model verify store rename failed: %v", err)
	}
}
