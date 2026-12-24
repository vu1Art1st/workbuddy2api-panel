// Package credithist 积分历史：把「每次真实查到的余额」与上一次比对，变动即留痕。
//
// 为什么需要：签到 / 活跃上报 / 猫猫旅行 / 成长任务都会让余额增加，但上游只在少数
// 渠道留下可读金额；面板「用量」折算的是**消耗**，此前没有任何逐账号的余额时间线。
// 把余额当观测量逐次比对，就能覆盖全部获取渠道（做法与 workbuddy-manager 的
// 「积分变动流水」一致）。
//
// 与参考实现的有意差异：参考实现只记增加（减少属"消耗"，已有用量视图覆盖）。本
// 实现两个方向都留痕（Delta 带符号），因为本面板缺的正是"什么时候变成多少"这条
// 时间线；展示层用正负号区分获取与消耗。
//
// 首次见到某个 uid 只建立基线、不记流水——否则会把历史余额误报成"刚获得"。
package credithist

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxDelta 单次变动的留痕上限（对齐参考实现的 _MAX_DELTA）：超过它基本可断定是
// 上游脏数据或口径切换（如企业版"不限量"哨兵值），只更新基线、不留痕，避免一条
// 假流水污染整段历史。
const maxDelta = 1_000_000

// defaultMaxEntries 流水条数上限（超出丢最旧）：按每日数十条估计可留数月。
const defaultMaxEntries = 2000

// 域常量。历史文件没有域字段时统一记为 unknown，绝不猜测为 cn。
const (
	RealmCN      = "cn"
	RealmGlobal  = "global"
	RealmUnknown = "unknown"
)

const dayLayout = "2006-01-02"

// Entry 一条积分变动流水。Before/After 是变动前后余额，Delta = After - Before
// （正 = 获取，负 = 消耗）。
type Entry struct {
	Time   time.Time `json:"time"`
	UID    string    `json:"uid"`
	Realm  string    `json:"realm,omitempty"`
	Delta  int64     `json:"delta"`
	Before int64     `json:"before"`
	After  int64     `json:"after"`
}

// DailyTotal 按本地自然日与域聚合的正向积分变动。它独立于条数有限的
// entries 保留，供 90 日及更长的积分趋势查询使用。
type DailyTotal struct {
	Date  string `json:"date"`
	Realm string `json:"realm"`
	Added int64  `json:"added"`
}

// fileVersion 落盘格式版本（与 usage.json 同风格，便于将来迁移）。
// 版本 2 增加流水域字段与永久日汇总；版本 1 缺失字段按零值迁移。
const fileVersion = 2

// diskFile 落盘结构：余额快照（uid → 最近余额）与流水同文件——重启后基线不丢，
// 不会把"上次进程结束时的余额"当成新增。
type diskFile struct {
	Version  int              `json:"version"`
	Saved    string           `json:"saved,omitempty"`
	Snapshot map[string]int64 `json:"snapshot"`
	Entries  []Entry          `json:"entries"`
	Daily    []DailyTotal     `json:"daily,omitempty"`
}

// Ledger 并发安全的积分账本。path 为空 = 纯内存（不落盘）。
type Ledger struct {
	mu            sync.Mutex
	path          string
	max           int
	snapshot      map[string]int64
	entries       []Entry          // 时间升序
	daily         map[string]int64 // "YYYY-MM-DD|realm" → 正向新增合计
	realmResolver func(string) string
	legacyDaily   bool // 版本 1 无 daily，解析器就位后可按当前域重建
}

// New 创建账本；path 非空且文件存在时加载既有快照与流水。加载失败只记日志、
// 从空账本开始——丢历史好过让面板起不来。maxEntries <= 0 回落默认上限。
func New(path string, maxEntries int) *Ledger {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	l := &Ledger{
		path:     path,
		max:      maxEntries,
		snapshot: map[string]int64{},
		daily:    map[string]int64{},
	}
	l.load()
	return l
}

// load 读回快照与流水（无文件 = 空账本，不是错误）。
func (l *Ledger) load() {
	if l.path == "" {
		return
	}
	raw, err := os.ReadFile(l.path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[credithist] 读取 %s 失败（从空账本开始）: %v", l.path, err)
		}
		return
	}
	var f diskFile
	if err := json.Unmarshal(raw, &f); err != nil {
		log.Printf("[credithist] 解析 %s 失败（从空账本开始）: %v", l.path, err)
		return
	}
	if f.Snapshot != nil {
		l.snapshot = f.Snapshot
	}
	l.entries = f.Entries
	for i := range l.entries {
		l.entries[i].Realm = normalizeRealm(l.entries[i].Realm)
	}
	if len(l.entries) > l.max {
		l.entries = append([]Entry(nil), l.entries[len(l.entries)-l.max:]...)
	}
	if f.Daily != nil {
		for _, d := range f.Daily {
			if d.Added <= 0 || strings.TrimSpace(d.Date) == "" {
				continue
			}
			l.addDailyLocked(d.Date, normalizeRealm(d.Realm), d.Added)
		}
	} else {
		// 版本 1 没有日汇总：从仍保留的流水重建；无法归属域的旧流水记 unknown。
		l.legacyDaily = true
		for _, e := range l.entries {
			if e.Delta > 0 {
				l.addDailyLocked(e.Time.In(time.Local).Format(dayLayout), e.Realm, e.Delta)
			}
		}
	}
	log.Printf("[credithist] 已恢复 %d 条积分流水 / %d 个日汇总 / %d 个余额基线（%s）",
		len(l.entries), len(l.daily), len(l.snapshot), l.path)
}

// SetRealmResolver 设置 uid → 域解析器。服务装配层用当前账号池映射；
// 解析器返回空或非法值时按 unknown 处理。对于版本 1 文件，本方法会一次性
// 回填能识别的历史流水域，并据回填后的流水重建日汇总。
func (l *Ledger) SetRealmResolver(fn func(string) string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.realmResolver = fn
	legacy := l.legacyDaily
	if !legacy || fn == nil {
		l.mu.Unlock()
		return
	}
	uids := make(map[string]struct{})
	for _, e := range l.entries {
		if e.Realm == RealmUnknown {
			uids[e.UID] = struct{}{}
		}
	}
	l.mu.Unlock()

	resolved := make(map[string]string, len(uids))
	for uid := range uids {
		resolved[uid] = normalizeRealm(fn(uid))
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.entries {
		if l.entries[i].Realm != RealmUnknown {
			continue
		}
		if realm := resolved[l.entries[i].UID]; realm != "" {
			l.entries[i].Realm = realm
		}
	}
	l.daily = map[string]int64{}
	for _, e := range l.entries {
		if e.Delta > 0 {
			l.addDailyLocked(e.Time.In(time.Local).Format(dayLayout), e.Realm, e.Delta)
		}
	}
	l.legacyDaily = false
	l.writeLocked()
}

func normalizeRealm(realm string) string {
	switch strings.ToLower(strings.TrimSpace(realm)) {
	case RealmCN:
		return RealmCN
	case RealmGlobal:
		return RealmGlobal
	case RealmUnknown:
		return RealmUnknown
	default:
		return RealmUnknown
	}
}

func (l *Ledger) addDailyLocked(date, realm string, added int64) {
	if added <= 0 || date == "" {
		return
	}
	l.daily[date+"|"+normalizeRealm(realm)] += added
}

// Observe 记录一次真实查到的余额（uid + 余额绝对值）。
//
// 语义：
//   - 首次见到该 uid：只建基线，不记流水；
//   - 余额与基线相同：直接返回（不落盘）；
//   - 余额变化且 |Delta| <= maxDelta：追加一条流水；
//   - 余额变化但 |Delta| > maxDelta：只更新基线（脏数据不留痕）。
//
// 同步落盘：留痕频率是"每次余额刷新"级（分钟级），文件很小，无需防抖队列。
func (l *Ledger) Observe(uid string, credits int64) {
	// 纯空白 uid 与空 uid 一样无效：放进去只会留下一个面板永远筛不到的幽灵基线
	// （uid 过滤参数为空 = 不过滤，所以这种条目既无用也删不掉）。
	if l == nil || strings.TrimSpace(uid) == "" {
		return
	}
	l.mu.Lock()
	resolver := l.realmResolver
	l.mu.Unlock()
	realm := RealmUnknown
	if resolver != nil {
		realm = normalizeRealm(resolver(uid))
	}
	l.ObserveRealm(uid, realm, credits)
}

// ObserveRealm 与 Observe 相同，但由调用方直接提供域。空/非法域按 unknown
// 保留，不混入 cn 或 global。
func (l *Ledger) ObserveRealm(uid, realm string, credits int64) {
	l.observeAt(uid, realm, credits, time.Now())
}

func (l *Ledger) observeAt(uid, realm string, credits int64, now time.Time) {
	if l == nil || strings.TrimSpace(uid) == "" {
		return
	}
	realm = normalizeRealm(realm)
	l.mu.Lock()
	prev, seen := l.snapshot[uid]
	if seen && prev == credits {
		l.mu.Unlock()
		return
	}
	l.snapshot[uid] = credits
	if seen {
		if delta := credits - prev; delta >= -maxDelta && delta <= maxDelta {
			l.entries = append(l.entries, Entry{
				Time:   now,
				UID:    uid,
				Realm:  realm,
				Delta:  delta,
				Before: prev,
				After:  credits,
			})
			if delta > 0 {
				l.addDailyLocked(now.In(time.Local).Format(dayLayout), realm, delta)
			}
			if len(l.entries) > l.max {
				// 丢最旧：copy 到新底层数组，避免 append 复用旧数组导致内存不释放。
				l.entries = append([]Entry(nil), l.entries[len(l.entries)-l.max:]...)
			}
		}
	}
	raw, err := json.Marshal(diskFile{
		Version:  fileVersion,
		Saved:    time.Now().Format(time.RFC3339),
		Snapshot: l.snapshot,
		Entries:  l.entries,
		Daily:    l.dailySnapshotLocked(),
	})
	if err != nil {
		l.mu.Unlock()
		log.Printf("[credithist] 序列化失败: %v", err)
		return
	}
	// 落盘仍在锁内：多个账号并发刷新余额时，"快照+流水"必须按同一顺序写盘，
	// 否则慢的那次会把新的文件内容覆盖成旧的（内存正确、重启后少一条）。
	// 留痕频率是分钟级且仅在余额变化时触发，锁内小文件原子写无性能顾虑。
	l.write(raw)
	l.mu.Unlock()
}

func (l *Ledger) writeLocked() {
	raw, err := json.Marshal(diskFile{
		Version:  fileVersion,
		Saved:    time.Now().Format(time.RFC3339),
		Snapshot: l.snapshot,
		Entries:  l.entries,
		Daily:    l.dailySnapshotLocked(),
	})
	if err != nil {
		log.Printf("[credithist] 序列化失败: %v", err)
		return
	}
	l.write(raw)
}

func (l *Ledger) dailySnapshotLocked() []DailyTotal {
	out := make([]DailyTotal, 0, len(l.daily))
	for key, added := range l.daily {
		if added <= 0 {
			continue
		}
		date, realm, ok := strings.Cut(key, "|")
		if !ok {
			continue
		}
		out = append(out, DailyTotal{Date: date, Realm: normalizeRealm(realm), Added: added})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].Realm < out[j].Realm
	})
	return out
}

// DailyAdded 返回 [fromDay, toDay]（YYYY-MM-DD，闭区间）内的正向新增日汇总。
// since 是整个账本最早有新增记录的日期，不受本次查询区间影响；空串表示尚无记录。
func (l *Ledger) DailyAdded(fromDay, toDay string) (rows []DailyTotal, since string) {
	if l == nil {
		return []DailyTotal{}, ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	rows = make([]DailyTotal, 0, len(l.daily))
	for key, added := range l.daily {
		if added <= 0 {
			continue
		}
		date, realm, ok := strings.Cut(key, "|")
		if !ok {
			continue
		}
		if since == "" || date < since {
			since = date
		}
		if fromDay != "" && date < fromDay {
			continue
		}
		if toDay != "" && date > toDay {
			continue
		}
		rows = append(rows, DailyTotal{Date: date, Realm: normalizeRealm(realm), Added: added})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Date != rows[j].Date {
			return rows[i].Date < rows[j].Date
		}
		return rows[i].Realm < rows[j].Realm
	})
	return rows, since
}

// Read 返回最近 limit 条流水（新的在前）；limit <= 0 = 全部。
func (l *Ledger) Read(limit int) []Entry {
	if l == nil {
		return []Entry{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.entries)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Entry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, l.entries[i])
	}
	return out
}

// write 原子写盘（临时文件 + rename，与 usage.Recorder 同口径）。失败只记日志：
// 留痕是旁路观测，不能反过来影响余额刷新主流程。
func (l *Ledger) write(raw []byte) {
	if l.path == "" {
		return
	}
	if dir := filepath.Dir(l.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			log.Printf("[credithist] 建目录失败: %v", err)
			return
		}
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("[credithist] 写临时文件失败: %v", err)
		return
	}
	if err := os.Rename(tmp, l.path); err != nil {
		log.Printf("[credithist] 原子替换失败: %v", err)
	}
}
