package server

// =====================================================================
// OSV.dev 数据源客户端（SCA CVE 映射，见 docs/SCA能力建设实施方案.md Phase 1 第 1 项）
//
// 模式三态（环境变量 ARTEX_SCA_MODE）：
//   online  —— 默认。走 https://api.osv.dev（querybatch 拿命中 id → /v1/vulns/{id} 拿详情）。
//   offline —— 预留：离线快照库尚未接入，行为等同 off 但提示语不同（诚实告知未启用）。
//   off     —— 数据源关闭：不做任何网络请求，组件 cve_state 保持原样，UI 显示未启用。
//
// 与 javadeps「jar 处理全程无网络」红线不冲突：本文件是独立模块，只在匹配阶段
// 出网，且用户可通过 ARTEX_SCA_MODE=off 完全关闭。
//
// 限流与超时：单请求 30s 超时；batch 每请求 ≤100 条 query；详情拉取 4 并发 +
// 进程内缓存（按 OSV id，进程生命周期内不重复拉）。失败重试 1 次；持续失败时
// 返回错误，调用方降级为「部分匹配已入库」并诚实记录同步状态。
// =====================================================================

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	osvBaseURL      = "https://api.osv.dev"
	osvBatchSize    = 100
	osvReqTimeout   = 30 * time.Second
	osvDetailWorker = 4
	osvMatchTotal   = 10 * time.Minute // 单项目匹配总预算，超时降级「部分入库」
)

// scaMode 读取数据源模式（默认 online）。
func scaMode() string {
	m := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SCA_MODE")))
	switch m {
	case "", "online":
		return "online"
	case "offline":
		return "offline"
	case "off":
		return "off"
	default:
		log.Printf("[sca] 未知 ARTEX_SCA_MODE=%q，按 off 处理", m)
		return "off"
	}
}

// ---- 请求/响应结构（只取本模块用到的字段） ---------------------------------

// osvQuery 一个组件的匹配请求；OSV 协议要求 package 包装层
// （{"package":{"name","ecosystem"},"version"}）。
type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type osvQueryRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQueryResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
	} `json:"results"`
}

// osvRange 一条版本范围；events 是有序事件（introduced/fixed/last_affected）。
type osvRange struct {
	Type   string              `json:"type"` // ECOSYSTEM | SEMVER | GIT | FREEFORM
	Events []map[string]string `json:"events"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []osvRange `json:"ranges"`
}

// osvVuln 是 /v1/vulns/{id} 的详情子集。
type osvVuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []osvAffected `json:"affected"`
	Modified string        `json:"modified"`
}

// firstCVE 返回首个 CVE-* 别名（可能为空）。
func (v *osvVuln) firstCVE() string {
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return ""
}

// ---- 客户端 -----------------------------------------------------------------

type osvClient struct {
	http   *http.Client
	base   string
	mu     sync.RWMutex
	vcache map[string]*osvVuln // 详情缓存（进程生命周期）
}

func newOSVClient() *osvClient {
	return &osvClient{
		http:   &http.Client{Timeout: osvReqTimeout},
		base:   osvBaseURL,
		vcache: map[string]*osvVuln{},
	}
}

var errOSVDisabled = errors.New("SCA 数据源未启用（ARTEX_SCA_MODE=off/offline）")

func (c *osvClient) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ { // 失败重试 1 次
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path,
			strings.NewReader(string(body)))
		if rerr != nil {
			return rerr
		}
		req.Header.Set("Content-Type", "application/json")
		resp, rerr := c.http.Do(req)
		if rerr != nil {
			lastErr = rerr
			continue
		}
		func() {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				lastErr = fmt.Errorf("OSV %s: HTTP %d", path, resp.StatusCode)
				return
			}
			lastErr = json.NewDecoder(resp.Body).Decode(out)
		}()
		if lastErr == nil {
			return nil
		}
	}
	return lastErr
}

// queryBatch 批量查询，返回与 queries 等长的命中 id 列表。分块 ≤100。
func (c *osvClient) queryBatch(ctx context.Context, queries []osvQuery) ([][]string, error) {
	out := make([][]string, len(queries))
	for start := 0; start < len(queries); start += osvBatchSize {
		end := min(start+osvBatchSize, len(queries))
		var resp osvQueryResponse
		if err := c.post(ctx, "/v1/querybatch",
			osvQueryRequest{Queries: queries[start:end]}, &resp); err != nil {
			return nil, err
		}
		if len(resp.Results) != end-start {
			return nil, fmt.Errorf("OSV querybatch: 请求 %d 条，响应 %d 条", end-start, len(resp.Results))
		}
		for i, r := range resp.Results {
			ids := make([]string, 0, len(r.Vulns))
			for _, v := range r.Vulns {
				ids = append(ids, v.ID)
			}
			out[start+i] = ids
		}
	}
	return out, nil
}

// getVuln 拉取漏洞详情（带进程内缓存）。
func (c *osvClient) getVuln(ctx context.Context, id string) (*osvVuln, error) {
	c.mu.RLock()
	if v, ok := c.vcache[id]; ok {
		c.mu.RUnlock()
		return v, nil
	}
	c.mu.RUnlock()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v1/vulns/"+id, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var v osvVuln
		func() {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				lastErr = fmt.Errorf("OSV /v1/vulns/%s: HTTP %d", id, resp.StatusCode)
				return
			}
			lastErr = json.NewDecoder(resp.Body).Decode(&v)
		}()
		if lastErr == nil {
			c.mu.Lock()
			c.vcache[id] = &v
			c.mu.Unlock()
			return &v, nil
		}
	}
	return nil, lastErr
}

// getVulns 并发拉取一组详情（缓存命中直接返回）。
func (c *osvClient) getVulns(ctx context.Context, ids []string) (map[string]*osvVuln, error) {
	out := map[string]*osvVuln{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, osvDetailWorker)
	var firstErr error
	var errMu sync.Mutex
	for _, id := range ids {
		if v := func() *osvVuln {
			c.mu.RLock()
			defer c.mu.RUnlock()
			return c.vcache[id]
		}(); v != nil {
			out[id] = v
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			v, err := c.getVuln(ctx, id)
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			mu.Lock()
			out[id] = v
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	// 部分失败不整体失败：拿到多少用多少（诚实降级），有命中才报错于上层无感。
	return out, nil
}
