package scheduler

import (
	"bufio"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
)

const (
	taskKindCheckin   = "checkin"
	taskKindActivity  = "activity"
	taskKindKeepalive = "keepalive"
)

// taskDoneToday 返回该账号今天是否已有对应任务的成功日志。
func (s *Scheduler) taskDoneToday(kind, uid string) bool {
	s.taskDoneMu.Lock()
	defer s.taskDoneMu.Unlock()
	s.ensureTaskDoneDayLocked(time.Now())
	return s.taskDone[taskDoneKey(kind, uid)]
}

// markTaskDoneToday 在本次成功写入日志后登记，避免同进程后续时点重复扫描。
func (s *Scheduler) markTaskDoneToday(kind, uid string) {
	s.taskDoneMu.Lock()
	defer s.taskDoneMu.Unlock()
	s.ensureTaskDoneDayLocked(time.Now())
	s.taskDone[taskDoneKey(kind, uid)] = true
}

func (s *Scheduler) ensureTaskDoneDayLocked(now time.Time) {
	day := now.Format("060102")
	if s.taskDoneDay == day {
		return
	}
	s.taskDoneDay = day
	s.taskDone = make(map[string]bool)
	if strings.TrimSpace(s.cfg.TaskLogDir) == "" {
		return
	}

	path := filepath.Join(s.cfg.TaskLogDir, day+".log")
	f, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("WARN: [scheduler] task log scan %s: %v", path, err)
		}
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		kind, uid, ok := parseTaskSuccessLine(sc.Text())
		if ok {
			s.taskDone[taskDoneKey(kind, uid)] = true
		}
	}
	if err := sc.Err(); err != nil {
		log.Printf("WARN: [scheduler] task log scan %s: %v", path, err)
	}
}

func taskDoneKey(kind, uid string) string {
	return kind + "\x00" + logfmt.UID8(uid)
}

// parseTaskSuccessLine 只认 scheduler 自己写出的成功行。失败行、余额 WARN、
// chat 流水中的同 UID 都不会被误判。
func parseTaskSuccessLine(line string) (kind, uid string, ok bool) {
	line = strings.TrimSpace(line)
	// log 包默认前缀：2026/11/16 10:00:00。
	if len(line) >= 20 && line[4] == '/' && line[7] == '/' && line[10] == ' ' {
		line = strings.TrimSpace(line[20:])
	}

	switch {
	case strings.HasPrefix(line, taskKindCheckin+" "):
		kind = taskKindCheckin
		line = strings.TrimPrefix(line, taskKindCheckin+" ")
	case strings.HasPrefix(line, taskKindActivity+" "):
		kind = taskKindActivity
		line = strings.TrimPrefix(line, taskKindActivity+" ")
	case strings.HasPrefix(line, taskKindKeepalive+" "):
		kind = taskKindKeepalive
		line = strings.TrimPrefix(line, taskKindKeepalive+" ")
	default:
		return "", "", false
	}

	head, msg, ok := strings.Cut(line, ": ")
	if !ok {
		return "", "", false
	}
	uid = taskLogUID(head)
	if uid == "" {
		return "", "", false
	}

	switch kind {
	case taskKindCheckin:
		ok = strings.Contains(msg, "签到成功") || strings.Contains(msg, "今天已签到")
	case taskKindActivity:
		ok = strings.Contains(msg, "report ok") ||
			strings.Contains(msg, "streak days=") ||
			strings.Contains(msg, "report OK but streak.days=0")
	case taskKindKeepalive:
		ok = strings.Contains(msg, "token refresh ok")
	}
	if !ok {
		return "", "", false
	}
	return kind, uid, true
}

func taskLogUID(label string) string {
	label = strings.TrimSpace(label)
	if i := strings.LastIndex(label, "("); i >= 0 && strings.HasSuffix(label, ")") {
		label = label[i+1 : len(label)-1]
	}
	return logfmt.UID8(strings.TrimSpace(label))
}
