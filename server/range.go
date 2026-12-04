package server

// 代码审计 · 自动靶场编排（Phase C 第 1 步，Crucible「自动搭靶场并复用」的
// 可落地版本）：从本地镜像拉起隔离靶场容器，作为重放/沙箱验证的攻击目标。
//
//	GET  /api/audit/range          列出运行中的靶场容器（artex-range-*）
//	GET  /api/audit/range/images   探测本地可用靶场镜像（含 EXPOSE 端口）
//	POST /api/audit/range/up       拉起靶场：{image?, port?, env?} → 容器 IP:port
//	                               （镜像/端口可留空：唯一镜像自动选、端口按
//	                               EXPOSE 自动识别并逐一健康探测）
//	POST /api/audit/range/down     销毁靶场：{name}
//
// 边界：
//   ① 靶场容器固定挂在专用网络 artex-sandbox（DOCKER-USER 仅放行 RFC1918
//      出联），地址为容器内网 IP（天然通过 isSandboxTarget 内网守卫）；
//   ② 资源限额与沙箱同级（512m / 1 核 / pids 128）+ no-new-privileges；
//   ③ 镜像默认只允许本地已存在（docker image inspect），公网拉取需显式
//      ARTEX_RANGE_ALLOW_PULL=1（供应链风险收敛，评估文档 3.8 节）；
//   ④ 容器名固定前缀 artex-range-，down 只接受该前缀（防误删其他容器）；
//   ⑤ 健康等待：宿主 TCP 探测容器 IP:port，30s 超时。
//   ⑥ 源码构建拉起（Phase C 增量，rangesrc.go）：上传源码包 → 语言检测 →
//      生成 Dockerfile → docker build → 复用 rangeStartContainer 拉起。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	rangePrefix     = "artex-range-"
	rangeNetTimeout = 30 * time.Second
	rangePortMax    = 65535
)

// rangeUp POST /api/audit/range/up
// 镜像留空：唯一候选自动选择；多候选/无候选返回明确提示（前端已展示点选列表）。
// 端口留空：按镜像 EXPOSE 自动识别，多个 EXPOSE 端口按升序逐一健康探测。
func (s *Server) rangeUp(w http.ResponseWriter, r *http.Request) {
	if verifyMode() == "off" {
		writeErr(w, 403, "动态验证已关闭（ARTEX_VERIFY_MODE=off），靶场无需拉起")
		return
	}
	var in struct {
		VulnID int64             `json:"vuln_id"`
		Image  string            `json:"image"`
		Port   int               `json:"port"`
		Env    map[string]string `json:"env"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	image := strings.TrimSpace(in.Image)
	port := in.Port
	// V-04 加固：额外拒绝 "-" 前缀——image 作为最后一个 argv 追加进 docker run，
	// 以 "-" 开头会被 docker 解析成自身选项（参数注入面）。单 token 约束下当前
	// 不可利用，此处是防御深度：未来参数顺序重构时不再依赖「image 在末尾」。
	if image != "" && (strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \t;&|$`")) {
		writeErr(w, 400, "image 必须为本地镜像名（不含 shell 元字符，且不能以 - 开头）")
		return
	}
	if port < 0 || port > rangePortMax {
		writeErr(w, 400, "port 必须为 1-65535 的容器服务端口（留空可自动识别）")
		return
	}
	if !sbDockerAvailable() {
		writeErr(w, 503, "宿主 Docker 守护进程不可用")
		return
	}
	if !sbNetworkReady() {
		writeErr(w, 503, "专用内网网络 artex-sandbox 未配置（运行 /opt/artex-sandbox/net-setup.sh）")
		return
	}
	// 镜像自动匹配：留空时探测本地候选，唯一则自动选用。
	if image == "" {
		cands := rangeLocalCandidates()
		switch {
		case len(cands) == 0:
			writeErr(w, 400, "本地未检测到可用靶场镜像：请先导入（docker load -i 靶场镜像.tar）或手动填写镜像名")
			return
		case len(cands) == 1:
			image = cands[0]
		default:
			lim := cands
			if len(lim) > 5 {
				lim = lim[:5]
			}
			writeErr(w, 400, "检测到多个本地镜像（"+strings.Join(lim, "、")+"…），请点选下方镜像列表后拉起")
			return
		}
	}
	if os.Getenv("ARTEX_RANGE_ALLOW_PULL") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, "docker", "image", "inspect", image).Run(); err != nil {
			writeErr(w, 400, "镜像不在本地（默认禁止公网拉取，如需开放请设置 ARTEX_RANGE_ALLOW_PULL=1）："+image)
			return
		}
	}
	// 拉起与健康等待收敛到共用通道（源码构建自动拉起复用同一函数）。
	name, target, usedPort, err := s.rangeStartContainer(image, port, in.Env, in.VulnID)
	if err != nil {
		writeErr(w, 500, "靶场拉起失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"name": name, "image": image, "target": target, "port": usedPort})
}

// rangeStartContainer 在 artex-sandbox 专用网络上以沙箱同级资源限额拉起靶场
// 容器并等待健康；vulnID>0 时回填漏洞记录的靶场字段。
// port<=0 时按镜像 EXPOSE 自动识别（升序逐一健康探测）。手动镜像拉起（rangeUp）
// 与源码构建自动拉起（rangesrc.go）共用，保证安全边界完全一致。
func (s *Server) rangeStartContainer(image string, port int, env map[string]string, vulnID int64) (string, string, int, error) {
	ports := []int{port}
	if port <= 0 {
		ports = rangeExposedPorts(image)
		if len(ports) == 0 {
			return "", "", 0, fmt.Errorf("无法自动识别服务端口：镜像未声明 EXPOSE，请手动指定端口后重试")
		}
	}
	name := rangePrefix + strconv.FormatInt(time.Now().UnixNano()%1_000_000, 10)
	args := []string{
		"run", "-d", "--name", name,
		"--network", sbNetwork,
		"--memory=512m", "--memory-swap=512m", "--cpus=1", "--pids-limit=128",
		"--security-opt", "no-new-privileges",
	}
	// env：白名单式注入（值不进 argv 之外的部分——docker run --env K=V 形式，
	// K/V 均来自结构化输入，exec.Command 不经 shell，无注入面）。
	for k, v := range env {
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, " \t\n") {
			continue
		}
		args = append(args, "--env", k+"="+v)
	}
	args = append(args, image)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("容器启动失败：%s", sbFirstLine(string(out)))
	}
	// 健康等待：宿主直连容器内网 IP 的服务端口（自动模式下逐一尝试候选端口）。
	target, usedPort, waitErr := rangeWaitHealthy(name, ports)
	if waitErr != nil {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		return "", "", 0, fmt.Errorf("健康等待失败（已清理容器）：%s", waitErr.Error())
	}
	if vulnID > 0 {
		_ = sbUpdateSandboxFields(s.auditStore(), vulnID, map[string]any{
			"range_name": name, "range_image": image, "range_target": target,
		})
	}
	log.Printf("[range] 靶场就绪 %s（%s → %s）", name, image, target)
	return name, target, usedPort, nil
}

// rangeLocalCandidates 列出本地可用靶场镜像候选（排除 <none>、沙箱镜像等）。
func rangeLocalCandidates() []string {
	out, err := exec.Command("docker", "images", "--format", "{{.Repository}}:{{.Tag}}").Output()
	if err != nil {
		return nil
	}
	var cands []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		n := strings.TrimSpace(line)
		if n == "" || strings.Contains(n, "<none>") || n == "artex-sandbox:1.0" || seen[n] {
			continue
		}
		seen[n] = true
		cands = append(cands, n)
		if len(cands) >= 40 { // 防异常宿主海量镜像拖垮列表
			break
		}
	}
	return cands
}

// rangeExposedPorts 读取镜像 EXPOSE 声明的 TCP 端口（升序）。
func rangeExposedPorts(image string) []int {
	out, err := exec.Command("docker", "image", "inspect", image).Output()
	if err != nil {
		return nil
	}
	var imgs []struct {
		Config *struct {
			ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		} `json:"Config"`
	}
	if json.Unmarshal(out, &imgs) != nil || len(imgs) == 0 || imgs[0].Config == nil {
		return nil
	}
	set := map[int]bool{}
	for k := range imgs[0].Config.ExposedPorts {
		p := strings.SplitN(k, "/", 2)
		n, e := strconv.Atoi(p[0])
		if e != nil || n <= 0 || n > rangePortMax || (len(p) == 2 && p[1] != "tcp") {
			continue
		}
		set[n] = true
	}
	ports := make([]int, 0, len(set))
	for n := range set {
		ports = append(ports, n)
	}
	for i := 1; i < len(ports); i++ { // 少量元素插入排序即可
		for j := i; j > 0 && ports[j] < ports[j-1]; j-- {
			ports[j], ports[j-1] = ports[j-1], ports[j]
		}
	}
	return ports
}

// rangeWaitHealthy 轮询容器 IP 服务端口直到可建连（或超时）；
// 自动模式下 ports 为候选列表，返回实际探测成功的端口。
func rangeWaitHealthy(name string, ports []int) (string, int, error) {
	deadline := time.Now().Add(rangeNetTimeout)
	var ip string
	for time.Now().Before(deadline) {
		if ip == "" {
			out, err := exec.Command("docker", "inspect", "-f",
				"{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
			if err == nil {
				ip = strings.TrimSpace(string(out))
			}
		}
		if ip != "" {
			for _, p := range ports {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), time.Second)
				if err == nil {
					conn.Close()
					return "http://" + ip + ":" + strconv.Itoa(p), p, nil
				}
			}
		}
		time.Sleep(time.Second)
	}
	return "", 0, fmt.Errorf("候选端口 %v 在 %s 内均未开放（IP=%s）", ports, rangeNetTimeout, ip)
}

// rangeImages GET /api/audit/range/images：本地可用镜像 + EXPOSE 端口（批量 inspect）。
// 可选 ?project_id=：项目任务视图过滤——只返回该项目自身的镜像（build_image +
// 漏洞沙箱引用过的 range_image）与非 artex-src- 前缀的通用镜像（如手工 docker
// load 导入的业务镜像）；其它项目的源码构建镜像一律不出现（项目间隔离）。
func (s *Server) rangeImages(w http.ResponseWriter, r *http.Request) {
	if !sbDockerAvailable() {
		writeErr(w, 503, "宿主 Docker 守护进程不可用")
		return
	}
	cands := rangeLocalCandidates()
	if q := strings.TrimSpace(r.URL.Query().Get("project_id")); q != "" {
		if pid, e := strconv.ParseInt(q, 10, 64); e == nil && pid > 0 && s.auditStore() != nil {
			cands = s.filterProjectImages(s.auditStore(), pid, cands)
		}
	}
	type imageInfo struct {
		Name  string `json:"name"`
		Ports []int  `json:"ports"`
	}
	images := make([]imageInfo, 0, len(cands))
	if len(cands) > 0 {
		args := append([]string{"image", "inspect"}, cands...)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", args...).Output()
		if err == nil {
			var imgs []struct {
				RepoTags []string `json:"RepoTags"`
				Config   *struct {
					ExposedPorts map[string]struct{} `json:"ExposedPorts"`
				} `json:"Config"`
			}
			if json.Unmarshal(out, &imgs) == nil {
				byTag := map[string]*struct {
					RepoTags []string `json:"RepoTags"`
					Config   *struct {
						ExposedPorts map[string]struct{} `json:"ExposedPorts"`
					} `json:"Config"`
				}{}
				for i := range imgs {
					for _, t := range imgs[i].RepoTags {
						byTag[t] = &imgs[i]
					}
				}
				for _, n := range cands {
					info := imageInfo{Name: n, Ports: []int{}}
					if im, ok := byTag[n]; ok && im.Config != nil {
						for k := range im.Config.ExposedPorts {
							p := strings.SplitN(k, "/", 2)
							if num, e := strconv.Atoi(p[0]); e == nil && num > 0 && num <= rangePortMax && (len(p) == 1 || p[1] == "tcp") {
								info.Ports = append(info.Ports, num)
							}
						}
					}
					images = append(images, info)
				}
			}
		}
		if len(images) == 0 { // inspect 失败时退化为仅名字列表（端口留待手动）
			for _, n := range cands {
				images = append(images, imageInfo{Name: n, Ports: []int{}})
			}
		}
	}
	writeJSON(w, 200, map[string]any{"images": images})
}

// filterProjectImages 项目任务视图的镜像过滤：保留通用镜像（非 artex-src-
// 前缀，如手工导入的业务镜像）与本项目构建/引用的镜像；剔除其它项目的
// artex-src-* 构建镜像。buildImage/漏洞 range_image 查询失败时安全降级为
// 「剔除全部 artex-src-*」（宁少勿串）。
func (s *Server) filterProjectImages(st *db.AuditStore, projectID int64, cands []string) []string {
	own := map[string]bool{}
	if buildImage, vulnImgs, err := st.ListProjectImages(projectID); err == nil {
		if buildImage != "" {
			own[buildImage] = true
		}
		for _, n := range vulnImgs {
			own[n] = true
		}
	}
	out := make([]string, 0, len(cands))
	for _, n := range cands {
		if !strings.HasPrefix(n, "artex-src-") || own[n] {
			out = append(out, n)
		}
	}
	return out
}

// rangeImageDelete DELETE /api/audit/range/images?name=<镜像>[&exclude_project=<id>]
// 删除镜像前的强制引用检查（三道闸，任一命中即 400 并返回明细）：
//
//	① 保护名单：artex-sandbox:1.0 为沙箱执行镜像，一律拒绝；
//	② 容器引用：docker ps -a --filter ancestor（含已停止容器）；
//	③ 数据库引用：其它项目 build_image / 其它项目漏洞 range_image
//	  （exclude_project>0 用于「删除项目同时删镜像」路径，忽略该项目自身引用）。
func (s *Server) rangeImageDelete(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	// V-04 加固：与 range/up 同口径，拒绝 "-" 前缀（docker rmi 选项注入面）。
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\n;&|") {
		writeErr(w, 400, "缺少或非法的镜像名参数 name")
		return
	}
	if name == sbImage || strings.HasPrefix(name, "artex-sandbox") {
		writeErr(w, 400, "镜像 "+name+" 是沙箱执行器镜像，删除将导致动态验证整体瘫痪，禁止删除")
		return
	}
	if _, err := exec.Command("docker", "image", "inspect", name).Output(); err != nil {
		writeErr(w, 404, "镜像不存在或已删除："+name)
		return
	}
	// 闸 ②：容器引用（含停止态——停止容器也 pin 住镜像层）。
	var containers []string
	if out, err := exec.Command("docker", "ps", "-a", "--filter", "ancestor="+name,
		"--format", "{{.Names}}").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if n := strings.TrimSpace(line); n != "" {
				containers = append(containers, n)
			}
		}
	}
	if len(containers) > 0 {
		writeJSON(w, 400, map[string]any{
			"error":      "镜像被 " + strconv.Itoa(len(containers)) + " 个容器引用（含停止态），请先销毁容器：可调用靶场销毁接口或 docker rm -f",
			"containers": containers,
		})
		return
	}
	// 闸 ③：数据库引用（其它项目/其它项目漏洞）。
	var exclude int64
	if q := strings.TrimSpace(r.URL.Query().Get("exclude_project")); q != "" {
		exclude, _ = strconv.ParseInt(q, 10, 64)
	}
	refs, _ := st.ListImageRefs(name, exclude)
	if len(refs) > 0 {
		writeJSON(w, 400, map[string]any{
			"error": "镜像被其他项目或漏洞验证记录引用，不允许删除；请先处理引用（重新扫描替换靶场或人工确认）",
			"refs":  refs,
		})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "rmi", name).CombinedOutput(); err != nil {
		writeErr(w, 500, "镜像删除失败："+sbFirstLine(string(out)))
		return
	}
	log.Printf("[range] 镜像已删除 %s（引用检查通过）", name)
	writeJSON(w, 200, map[string]any{"ok": true, "removed": name})
}

// rangeList GET /api/audit/range
func (s *Server) rangeList(w http.ResponseWriter, r *http.Request) {
	if !sbDockerAvailable() {
		writeErr(w, 503, "宿主 Docker 守护进程不可用")
		return
	}
	out, err := exec.Command("docker", "ps", "--filter", "name="+rangePrefix,
		"--format", "{{.Names}}\t{{.Image}}\t{{.Status}}").Output()
	if err != nil {
		writeErr(w, 500, "查询靶场容器失败")
		return
	}
	type rangeItem struct {
		Name   string `json:"name"`
		Image  string `json:"image"`
		Status string `json:"status"`
		Target string `json:"target"`
	}
	var items []rangeItem
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		it := rangeItem{Name: parts[0], Image: parts[1], Status: parts[2]}
		if ipb, err := exec.Command("docker", "inspect", "-f",
			"{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", it.Name).Output(); err == nil {
			if ip := strings.TrimSpace(string(ipb)); ip != "" {
				it.Target = "http://" + ip
			}
		}
		items = append(items, it)
	}
	if items == nil {
		items = []rangeItem{}
	}
	writeJSON(w, 200, map[string]any{"ranges": items})
}

// rangeDown POST /api/audit/range/down
func (s *Server) rangeDown(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	name := strings.TrimSpace(in.Name)
	if !strings.HasPrefix(name, rangePrefix) {
		writeErr(w, 400, "仅允许销毁 artex-range- 前缀的靶场容器")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "rm", "-f", name).CombinedOutput(); err != nil {
		writeErr(w, 500, "销毁失败："+sbFirstLine(string(out)))
		return
	}
	log.Printf("[range] 靶场已销毁 %s", name)
	writeJSON(w, 200, map[string]any{"removed": name})
}
