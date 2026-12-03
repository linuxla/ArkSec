package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// =====================================================================
// GET /api/companies/{id}/asset-summary
//
// 企业资产全景汇总：一次返回清单明细、拓扑图、地理聚合与暴露面维度，
// 供「点击企业名 → 资产汇总」的三视图直接渲染。
//
// 查询参数：
//
//	limit  明细返回上限（默认 5000，上限 20000）；超出部分仍计入统计与暴露面。
// =====================================================================

func (s *Server) companyAssetSummary(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	sum, err := as.BuildCompanySummary(id, limit)
	if err != nil {
		if errors.Is(err, db.ErrCompanyNotFound) {
			writeErr(w, 404, "company not found")
			return
		}
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, sum)
}
