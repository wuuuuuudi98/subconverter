package server_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"subconverter/internal/emit"
	"subconverter/internal/profile"
)

func TestIncludeExpandImportLimitsHTTP(t *testing.T) {
	// emit 组数上限常量必须与 profile.MaxGroups 一致（emit 不能反向 import profile）。
	if emit.ImportMaxGroups != profile.MaxGroups {
		t.Fatalf("emit.ImportMaxGroups (%d) != profile.MaxGroups (%d)", emit.ImportMaxGroups, profile.MaxGroups)
	}

	env, _ := expertNewEnv(t, "SUBCONVERTER_ALLOW_PRIVATE_FETCH=true\nSUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	key, _ := expertCreateSpace(t, env, "exp", 200)
	callImport := func(raw string, wantStatus int) map[string]any {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"content": raw, "filename": "exp.conf", "target": "surge"})
		st := time.Now()
		rec := env.do("POST", "/api/expert/import", body, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
		if time.Since(st) > 3*time.Second {
			t.Fatalf("HTTP import took too long (>3s), elapsed=%v", time.Since(st))
		}
		if rec.Code != wantStatus {
			t.Fatalf("HTTP import status = %d, want %d, body=%s", rec.Code, wantStatus, rec.Body.String())
		}
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// 1) 2000 组累加链：ImportFullConfig 因组数 >100 跳过展开，服务端现有检查返回 413 与组数提示。
	var sb2000 strings.Builder
	sb2000.WriteString("[Proxy]\nHK-1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sb2000, "G%d = select, HK-1", i)
		if i+1 < 2000 {
			fmt.Fprintf(&sb2000, ", include-other-group=G%d", i+1)
		}
		sb2000.WriteByte('\n')
	}
	sb2000.WriteString("[Rule]\nFINAL,G0\n")
	out413 := callImport(sb2000.String(), 413)
	msg413, _ := out413["error"].(string)
	if !strings.Contains(msg413, "配置有 2000 个节点组") || !strings.Contains(msg413, "超过 100 个上限") {
		t.Fatalf("413 error message = %q, want group count hint", msg413)
	}

	// 2) 100 组以内但成员放大超过 50 万工作量预算：ImportFullConfig 返回明确中文错误，HTTP 422。
	// 组 A 含 20000 个显式节点名（20000 个 [Proxy] 节点行，文件 < 4MB），99 个 Gi 各 include A 一次（共 100 组）。
	const nNodes = 20000
	var sbWork strings.Builder
	sbWork.WriteString("[Proxy]\n")
	groupAMembers := make([]string, 0, nNodes)
	for i := 0; i < nNodes; i++ {
		nm := fmt.Sprintf("n%d", i)
		groupAMembers = append(groupAMembers, nm)
		fmt.Fprintf(&sbWork, "%s = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n", nm)
	}
	sbWork.WriteString("[Proxy Group]\n")
	sbWork.WriteString("A = select, " + strings.Join(groupAMembers, ", ") + "\n")
	for i := 0; i < 99; i++ {
		fmt.Fprintf(&sbWork, "W%d = select, include-other-group=A\n", i)
	}
	sbWork.WriteString("[Rule]\nFINAL,W0\n")
	rawWork := sbWork.String()
	if len(rawWork) >= 4<<20 {
		t.Fatalf("work-limit fixture size %d must stay below 4MB upload limit", len(rawWork))
	}
	out422 := callImport(rawWork, 422)
	msg422, _ := out422["error"].(string)
	wantMsg := "include-other-group 展开后的成员过多，请精简节点组后再导入"
	if msg422 != wantMsg {
		t.Fatalf("422 error = %q, want exact %q", msg422, wantMsg)
	}
}
