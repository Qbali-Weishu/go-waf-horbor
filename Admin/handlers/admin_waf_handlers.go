package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"waf-firewall/Admin/services"
	"waf-firewall/Common/models"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// AdminWafHandlers WAF规则管理处理器结构体
type AdminWafHandlers struct {
	DB          *gorm.DB
	RedisClient *redis.Client
}

// NewAdminWafHandlers 创建新的WAF规则管理处理器
func NewAdminWafHandlers(db *gorm.DB, redisClient *redis.Client) *AdminWafHandlers {
	return &AdminWafHandlers{DB: db, RedisClient: redisClient}
}

// clearWafRulesCache 清除所有WAF规则缓存
func (h *AdminWafHandlers) clearWafRulesCache() {
	ctx := context.Background()
	// 清除所有WAF规则相关的缓存
	keys, err := h.RedisClient.Keys(ctx, "waf:rules:*").Result()
	if err == nil && len(keys) > 0 {
		h.RedisClient.Del(ctx, keys...)
	}
}

// GetBuiltInRules 获取内置WAF规则
func (h *AdminWafHandlers) GetBuiltInRules(w http.ResponseWriter, r *http.Request) {
	var rules []models.WafRule
	result := h.DB.Where("is_built_in = ?", true).Order("category, severity").Find(&rules)
	if result.Error != nil {
		http.Error(w, "获取内置规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"rules":   rules,
		"total":   len(rules),
	})
}

// UpdateBuiltInRuleStatus 修改内置WAF规则状态
func (h *AdminWafHandlers) UpdateBuiltInRuleStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        uint `json:"id" binding:"required"`
		IsEnabled bool `json:"is_enabled"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 检查是否为内置规则
	var rule models.WafRule
	result := h.DB.Where("id = ? AND is_built_in = ?", req.ID, true).First(&rule)
	if result.Error != nil {
		http.Error(w, "内置规则不存在: "+result.Error.Error(), http.StatusNotFound)
		return
	}

	// 更新规则状态
	result = h.DB.Model(&rule).Update("is_enabled", req.IsEnabled)
	if result.Error != nil {
		http.Error(w, "更新内置规则状态失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "更新内置规则状态成功",
		"rule":    rule,
	})
}

// GetCustomRules 获取自定义WAF规则
func (h *AdminWafHandlers) GetCustomRules(w http.ResponseWriter, r *http.Request) {
	var rules []models.WafRule
	result := h.DB.Where("is_built_in = ?", false).Order("category, severity").Find(&rules)
	if result.Error != nil {
		http.Error(w, "获取自定义规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"rules":   rules,
		"total":   len(rules),
	})
}

// AddCustomRule 添加自定义WAF规则
func (h *AdminWafHandlers) AddCustomRule(w http.ResponseWriter, r *http.Request) {
	var req models.WafRule

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 确保是自定义规则
	req.IsBuiltIn = false
	// 默认启用
	if req.IsEnabled == false {
		req.IsEnabled = true
	}

	// 创建规则
	result := h.DB.Create(&req)
	if result.Error != nil {
		http.Error(w, "添加自定义规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "添加自定义规则成功",
		"rule":    req,
	})
}

// UpdateCustomRule 修改自定义WAF规则
func (h *AdminWafHandlers) UpdateCustomRule(w http.ResponseWriter, r *http.Request) {
	var req models.WafRule

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 检查是否为自定义规则
	var existingRule models.WafRule
	result := h.DB.Where("id = ? AND is_built_in = ?", req.ID, false).First(&existingRule)
	if result.Error != nil {
		http.Error(w, "自定义规则不存在: "+result.Error.Error(), http.StatusNotFound)
		return
	}

	// 更新规则
	result = h.DB.Model(&existingRule).Updates(req)
	if result.Error != nil {
		http.Error(w, "更新自定义规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 获取更新后的规则
	h.DB.First(&existingRule, req.ID)

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "更新自定义规则成功",
		"rule":    existingRule,
	})
}

// DeleteCustomRule 删除自定义WAF规则
func (h *AdminWafHandlers) DeleteCustomRule(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		http.Error(w, "规则ID不能为空", http.StatusBadRequest)
		return
	}

	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		http.Error(w, "无效的规则ID", http.StatusBadRequest)
		return
	}

	// 检查是否为自定义规则
	var rule models.WafRule
	result := h.DB.Where("id = ? AND is_built_in = ?", id, false).First(&rule)
	if result.Error != nil {
		http.Error(w, "自定义规则不存在: "+result.Error.Error(), http.StatusNotFound)
		return
	}

	// 删除规则
	result = h.DB.Delete(&rule)
	if result.Error != nil {
		http.Error(w, "删除自定义规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "删除自定义规则成功",
	})
}

// EnableCustomRule 启用自定义WAF规则
func (h *AdminWafHandlers) EnableCustomRule(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		http.Error(w, "规则ID不能为空", http.StatusBadRequest)
		return
	}

	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		http.Error(w, "无效的规则ID", http.StatusBadRequest)
		return
	}

	// 检查是否为自定义规则
	var rule models.WafRule
	result := h.DB.Where("id = ? AND is_built_in = ?", id, false).First(&rule)
	if result.Error != nil {
		http.Error(w, "自定义规则不存在: "+result.Error.Error(), http.StatusNotFound)
		return
	}

	// 启用规则
	result = h.DB.Model(&rule).Update("is_enabled", true)
	if result.Error != nil {
		http.Error(w, "启用自定义规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "启用自定义规则成功",
		"rule":    rule,
	})
}

// DisableCustomRule 禁用自定义WAF规则
func (h *AdminWafHandlers) DisableCustomRule(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		http.Error(w, "规则ID不能为空", http.StatusBadRequest)
		return
	}

	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		http.Error(w, "无效的规则ID", http.StatusBadRequest)
		return
	}

	// 检查是否为自定义规则
	var rule models.WafRule
	result := h.DB.Where("id = ? AND is_built_in = ?", id, false).First(&rule)
	if result.Error != nil {
		http.Error(w, "自定义规则不存在: "+result.Error.Error(), http.StatusNotFound)
		return
	}

	// 禁用规则
	result = h.DB.Model(&rule).Update("is_enabled", false)
	if result.Error != nil {
		http.Error(w, "禁用自定义规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "禁用自定义规则成功",
		"rule":    rule,
	})
}

// GetAllWafRules 获取所有WAF规则（内置和自定义）
func (h *AdminWafHandlers) GetAllWafRules(w http.ResponseWriter, r *http.Request) {
	var rules []models.WafRule
	result := h.DB.Order("is_built_in DESC, category, severity").Find(&rules)
	if result.Error != nil {
		http.Error(w, "获取所有规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"rules":   rules,
		"total":   len(rules),
	})
}

// ImportCVERules 导入CVE规则
func (h *AdminWafHandlers) ImportCVERules(w http.ResponseWriter, r *http.Request) {
	// 定义请求结构体，支持两种入参形式：URL下载或直接传入规则数组
	var req struct {
		URL   string             `json:"url"`
		Rules []services.CVERule `json:"rules"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	var rules []services.CVERule
	var err error

	// 根据请求参数决定处理方式
	if req.URL != "" {
		// 1. URL模式：从指定URL下载规则
		rules, err = services.DownloadCVERules(req.URL)
		if err != nil {
			http.Error(w, "下载CVE规则失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if len(req.Rules) > 0 {
		// 2. 直接传入规则数组模式
		rules = req.Rules
	} else {
		// 3. 参数错误：必须提供URL或规则数组
		http.Error(w, "请求参数错误: 必须提供URL或规则数组", http.StatusBadRequest)
		return
	}

	// 导入规则到数据库
	importedCount, err := services.ImportCVERules(h.DB, rules)
	if err != nil {
		http.Error(w, "导入CVE规则失败: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// 清除WAF规则缓存
	h.clearWafRulesCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":        true,
		"message":        "CVE规则导入成功",
		"imported_count": importedCount,
		"total_count":    len(rules),
	})
}

// GetWafLogByRequestID 根据requestId查询日志主表，获取请求的详细内容
func (h *AdminWafHandlers) GetWafLogByRequestID(w http.ResponseWriter, r *http.Request) {
	// 从查询参数中获取requestId
	requestId := r.URL.Query().Get("requestId")
	if requestId == "" {
		http.Error(w, "requestId参数不能为空", http.StatusBadRequest)
		return
	}

	// 查询日志主表
	var log models.WafLog
	result := h.DB.Where("uuid = ?", requestId).First(&log)
	if result.Error != nil {
		http.Error(w, "未找到对应requestId的日志记录: "+result.Error.Error(), http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    log,
	})
}

// GetWafLogTimestampsByRequestID 根据requestId查询时间戳表，支持分页
func (h *AdminWafHandlers) GetWafLogTimestampsByRequestID(w http.ResponseWriter, r *http.Request) {
	// 从查询参数中获取requestId
	requestId := r.URL.Query().Get("requestId")
	if requestId == "" {
		http.Error(w, "requestId参数不能为空", http.StatusBadRequest)
		return
	}

	// 获取分页参数
	pageStr := r.URL.Query().Get("page")
	pageSizeStr := r.URL.Query().Get("pageSize")

	// 默认值
	page := 1
	pageSize := 10

	// 解析分页参数
	if pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			page = p
		}
	}

	if pageSizeStr != "" {
		if ps, err := strconv.Atoi(pageSizeStr); err == nil && ps > 0 {
			pageSize = ps
		}
	}

	// 计算偏移量
	offset := (page - 1) * pageSize

	// 查询时间戳表，带分页
	var timestamps []models.WafLogTimestamp
	var total int64

	// 获取总数
	result := h.DB.Model(&models.WafLogTimestamp{}).Where("log_uuid = ?", requestId).Count(&total)
	if result.Error != nil {
		http.Error(w, "查询时间戳总数失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 获取分页数据
	result = h.DB.Where("log_uuid = ?", requestId).Order("timestamp DESC").Offset(offset).Limit(pageSize).Find(&timestamps)
	if result.Error != nil {
		http.Error(w, "查询时间戳记录失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data": map[string]interface{}{
			"timestamps": timestamps,
			"page":       page,
			"pageSize":   pageSize,
			"total":      total,
			"totalPages": (int(total) + pageSize - 1) / pageSize,
		},
	})
}
