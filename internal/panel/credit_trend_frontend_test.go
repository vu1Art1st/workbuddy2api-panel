package panel

import (
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// 积分趋势的前端纯逻辑：范围查询、带符号格式、图表文本转义与空数据提示。
func TestAppJSCreditTrendHelpers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; credit trend frontend test skipped")
	}
	script := `const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');
const escSrc = src.slice(src.indexOf('function esc'), src.indexOf('function ago'));
const fmtSrc = src.slice(src.indexOf('function trimFixed'), src.indexOf('function fmtCreditRatio'));
const start = src.indexOf('function ptDateValue');
const end = src.indexOf('function renderCreditTrend(');
if (start < 0 || end < 0) throw new Error('credit trend helpers not found');
const nodes = { host: { innerHTML: '' }, note: { textContent: '' } };
const ctx = {
  Number, String, Math, Set, RegExp, encodeURIComponent, isNaN,
  matchMedia: () => ({ matches: false }),
  $: id => nodes[id] || { innerHTML: '', textContent: '' },
};
vm.createContext(ctx);
vm.runInContext(
  escSrc + '\n' + fmtSrc + '\nlet ptPreset=30,ptFrom="",ptTo="";\n' +
  src.slice(start, end) +
  '\nthis.setRange=(p,f,t)=>{ptPreset=p;ptFrom=f;ptTo=t};' +
  'this.ptRangeQuery=ptRangeQuery;this.ptBucket=ptBucket;this.ptSigned=ptSigned;' +
  'this.renderChart=renderCreditTrendChart;',
  ctx
);
ctx.setRange(30, '', '');
const presetQ = ctx.ptRangeQuery();
ctx.setRange('custom', '2026-12-01', '2026-12-31');
const customQ = ctx.ptRangeQuery();
ctx.renderChart('host', 'note', [{ date: '<img src=x>', cn: { added: 12.5, consumed: 2 } }], 'cn');
process.stdout.write(JSON.stringify({
  presetQ,
  customQ,
  bucket: ctx.ptBucket({ added: '10', consumed: '2.5' }),
  signed: ctx.ptSigned(-2.5),
  html: nodes.host.innerHTML,
  note: nodes.note.textContent,
}));`
	f, err := os.CreateTemp(t.TempDir(), "credit-trend-*.cjs")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(script); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out, err := exec.Command(node, f.Name(), "app.js").CombinedOutput()
	if err != nil {
		t.Fatalf("credit trend frontend test failed: %v\n%s", err, out)
	}
	var got struct {
		PresetQ string `json:"presetQ"`
		CustomQ string `json:"customQ"`
		Bucket  struct {
			Added    float64 `json:"added"`
			Consumed float64 `json:"consumed"`
			Net      float64 `json:"net"`
		} `json:"bucket"`
		Signed string `json:"signed"`
		HTML   string `json:"html"`
		Note   string `json:"note"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("bad node output %q: %v", out, err)
	}
	if got.PresetQ != "days=30" || got.CustomQ != "from=2026-12-01&to=2026-12-31" {
		t.Fatalf("range query mismatch: %+v", got)
	}
	if got.Bucket.Added != 10 || got.Bucket.Consumed != 2.5 || got.Bucket.Net != 7.5 || got.Signed != "−2.5" {
		t.Fatalf("bucket/sign mismatch: %+v", got)
	}
	if strings.Contains(got.HTML, "<img") || !strings.Contains(got.HTML, "&lt;img") {
		t.Fatalf("chart date must be escaped: %s", got.HTML)
	}
	if got.Note != "新增 "+strconv.FormatFloat(12.5, 'f', -1, 64)+" · 消耗 2" {
		t.Fatalf("chart note=%q", got.Note)
	}
}
