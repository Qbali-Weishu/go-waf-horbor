package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"waf-firewall/Common/models"
	"waf-firewall/Common/utils"

	"github.com/gorilla/mux"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// AdminHandlers 管理处理器结构体
type AdminHandlers struct {
	DB          *gorm.DB
	RedisClient *redis.Client
}

// StopProxyServer 停止Proxy服务器
func (h *AdminHandlers) StopProxyServer(w http.ResponseWriter, r *http.Request) {
	if utils.GlobalProxyControlFunctions == nil {
		http.Error(w, "Proxy control functions not initialized", http.StatusInternalServerError)
		return
	}

	err := utils.GlobalProxyControlFunctions.StopFunc()
	if err != nil {
		http.Error(w, "停止Proxy服务器失败: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Proxy服务器已停止",
	})
}

// StartProxyServer 启动Proxy服务器
func (h *AdminHandlers) StartProxyServer(w http.ResponseWriter, r *http.Request) {
	if utils.GlobalProxyControlFunctions == nil {
		http.Error(w, "Proxy control functions not initialized", http.StatusInternalServerError)
		return
	}

	err := utils.GlobalProxyControlFunctions.StartFunc()
	if err != nil {
		http.Error(w, "启动Proxy服务器失败: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Proxy服务器已启动",
	})
}

// RestartProxyServer 重启Proxy服务器
func (h *AdminHandlers) RestartProxyServer(w http.ResponseWriter, r *http.Request) {
	if utils.GlobalProxyControlFunctions == nil {
		http.Error(w, "Proxy control functions not initialized", http.StatusInternalServerError)
		return
	}

	err := utils.GlobalProxyControlFunctions.RestartFunc()
	if err != nil {
		http.Error(w, "重启Proxy服务器失败: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Proxy服务器已重启",
	})
}

// NewAdminHandlers 创建新的管理处理器
func NewAdminHandlers(db *gorm.DB, redisClient *redis.Client) *AdminHandlers {
	return &AdminHandlers{DB: db, RedisClient: redisClient}
}

// 白名单管理

// GetWhitelist 获取白名单列表
func (h *AdminHandlers) GetWhitelist(w http.ResponseWriter, r *http.Request) {
	var whitelist []models.Whitelist
	result := h.DB.Find(&whitelist)
	if result.Error != nil {
		http.Error(w, "获取白名单失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    whitelist,
		"total":   len(whitelist),
	})
}

// AddWhitelist 添加IP到白名单
func (h *AdminHandlers) AddWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP          string `json:"ip" binding:"required"`
		Description string `json:"description"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 检查是否已存在
	var count int64
	h.DB.Model(&models.Whitelist{}).Where("ip = ?", req.IP).Count(&count)
	if count > 0 {
		http.Error(w, "IP已在白名单中", http.StatusConflict)
		return
	}

	// 创建新的白名单记录
	whitelist := models.Whitelist{
		IP:          req.IP,
		Description: req.Description,
	}

	result := h.DB.Create(&whitelist)
	if result.Error != nil {
		http.Error(w, "添加白名单失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "添加白名单成功",
		"data":    whitelist,
	})
}

// RemoveWhitelist 从白名单中移除IP
func (h *AdminHandlers) RemoveWhitelist(w http.ResponseWriter, r *http.Request) {
	// 从查询参数中获取IP，这样更合理且避免了URL path中的特殊字符问题
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		// 为了保持向后兼容性，尝试从路径参数中获取（如果使用了兼容层）
		if vars, ok := r.Context().Value("muxVars").(map[string]string); ok {
			ip = vars["ip"]
		}
		// 如果仍然没有IP，则返回错误
		if ip == "" {
			http.Error(w, "IP参数不能为空，请使用查询参数: ?ip=xxx.xxx.xxx.xxx", http.StatusBadRequest)
			return
		}
	}

	fmt.Printf("IP IS %s", ip)

	result := h.DB.Where("ip = ?", ip).Delete(&models.Whitelist{})
	if result.Error != nil {
		http.Error(w, "移除白名单失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	if result.RowsAffected == 0 {
		http.Error(w, "IP不在白名单中", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "移除白名单成功",
	})
}

// 封禁条件管理

// GetBanConditions 获取封禁条件列表
func (h *AdminHandlers) GetBanConditions(w http.ResponseWriter, r *http.Request) {
	var conditions []models.BanCondition
	result := h.DB.Find(&conditions)
	if result.Error != nil {
		http.Error(w, "获取封禁条件失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    conditions,
		"total":   len(conditions),
	})
}

// AddBanCondition 添加封禁条件
func (h *AdminHandlers) AddBanCondition(w http.ResponseWriter, r *http.Request) {
	var req models.BanCondition

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	result := h.DB.Create(&req)
	if result.Error != nil {
		http.Error(w, "添加封禁条件失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "添加封禁条件成功",
		"data":    req,
	})
}

// RemoveBanCondition 移除封禁条件
func (h *AdminHandlers) RemoveBanCondition(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	idStr := vars["id"]
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		http.Error(w, "无效的ID", http.StatusBadRequest)
		return
	}

	result := h.DB.Delete(&models.BanCondition{}, id)
	if result.Error != nil {
		http.Error(w, "移除封禁条件失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	if result.RowsAffected == 0 {
		http.Error(w, "封禁条件不存在", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "移除封禁条件成功",
	})
}

// 封禁IP管理

// GetBannedIPs 获取封禁IP列表
func (h *AdminHandlers) GetBannedIPs(w http.ResponseWriter, r *http.Request) {
	var bannedIPs []models.BannedIP
	result := h.DB.Find(&bannedIPs)
	if result.Error != nil {
		http.Error(w, "获取封禁IP失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    bannedIPs,
		"total":   len(bannedIPs),
	})
}

// UnbanIP 解除IP封禁
func (h *AdminHandlers) UnbanIP(w http.ResponseWriter, r *http.Request) {
	// 从查询参数中获取IP，这样更合理且避免了URL path中的特殊字符问题
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		// 为了保持向后兼容性，尝试从路径参数中获取（如果使用了兼容层）
		if vars, ok := r.Context().Value("muxVars").(map[string]string); ok {
			ip = vars["ip"]
		}
		// 如果仍然没有IP，则返回错误
		if ip == "" {
			http.Error(w, "IP参数不能为空，请使用查询参数: ?ip=xxx.xxx.xxx.xxx", http.StatusBadRequest)
			return
		}
	}

	log.Printf("开始解除IP封禁: %s", ip)

	// 使用模式匹配删除所有与该IP相关的缓存键
	ctx := r.Context()
	// 删除基本的封禁记录
	if err := utils.UnbanIPInRedis(h.RedisClient, ctx, ip); err != nil {
		log.Printf("从Redis解除IP封禁失败 %s: %v", ip, err)
	} else {
		log.Printf("成功从Redis解除IP封禁: %s", ip)
	}

	// 使用多个模式匹配所有与IP相关的缓存键，包括限流计数器
	patterns := []string{
		fmt.Sprintf("*:%s:*", ip),                // 匹配包含IP作为中间部分的键
		fmt.Sprintf("ratelimit:*:%s", ip),        // 匹配API和页面路由的限流计数器
		fmt.Sprintf("ratelimit:static:%s:*", ip), // 匹配静态文件的限流计数器
	}
	var totalDeleted int64

	// 遍历所有模式，删除匹配的键
	for _, pattern := range patterns {
		var cursor uint64
		for {
			var keys []string
			var err error
			keys, cursor, err = h.RedisClient.Scan(ctx, cursor, pattern, 100).Result()
			if err != nil {
				log.Printf("Redis扫描键失败 %s: %v", pattern, err)
				break
			}

			if len(keys) > 0 {
				affected, err := h.RedisClient.Del(ctx, keys...).Result()
				if err != nil {
					log.Printf("Redis删除键失败 %v: %v", keys, err)
				} else {
					totalDeleted += affected
					log.Printf("删除了 %d 个与IP相关的缓存键: %v", affected, keys)
				}
			}

			if cursor == 0 {
				break
			}
		}
	}

	log.Printf("总共删除了 %d 个与IP %s 相关的缓存键", totalDeleted, ip)

	// 从数据库中移除封禁记录
	// 直接使用SQL语句确保删除操作执行
	result := h.DB.Exec("DELETE FROM banned_ips WHERE ip = ?", ip)
	if result.Error != nil {
		log.Printf("数据库解除封禁失败 %s: %v", ip, result.Error)
		http.Error(w, "解除封禁失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("数据库删除结果 - 影响行数: %d", result.RowsAffected)

	// 即使没有影响到行数，也返回成功，避免因为数据库和缓存不一致导致的问题
	// 因为我们已经成功从Redis中移除了封禁

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":       true,
		"message":       "解除封禁成功",
		"affected_rows": result.RowsAffected,
	})

}

// BanIP 封禁IP
func (h *AdminHandlers) BanIP(w http.ResponseWriter, r *http.Request) {
	// TODO: 实现BanIP功能
}

// TODO: 实现BanIP功能

// 路径特定限流规则管理

// 路径特定限流规则管理

// GetPathSpecificRateLimits 获取特定主机的路径特定限流规则
func (h *AdminHandlers) GetPathSpecificRateLimits(w http.ResponseWriter, r *http.Request) {
	// 从URL参数中获取主机名
	host := r.URL.Query().Get("host")
	if host == "" {
		// 尝试从路径参数中获取
		if vars, ok := r.Context().Value("muxVars").(map[string]string); ok {
			host = vars["host"]
		}
		if host == "" {
			http.Error(w, "主机名参数不能为空", http.StatusBadRequest)
			return
		}
	}

	// 从数据库获取该主机的路径特定限流规则
	var rules []models.PathSpecificRateLimit
	result := h.DB.Where("host = ?", host).Find(&rules)
	if result.Error != nil {
		http.Error(w, "获取路径特定限流规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    rules,
		"total":   len(rules),
	})
}

// AddPathSpecificRateLimit 添加路径特定限流规则
func (h *AdminHandlers) AddPathSpecificRateLimit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host               string `json:"host" binding:"required"`
		PathPattern        string `json:"path_pattern" binding:"required"`
		RequestsPerMinute  int    `json:"requests_per_minute"` // 0或负数表示不限流
		BanDurationMinutes int    `json:"ban_duration_minutes"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 检查是否已存在相同的规则
	var count int64
	h.DB.Model(&models.PathSpecificRateLimit{}).Where("host = ? AND path_pattern = ?", req.Host, req.PathPattern).Count(&count)
	if count > 0 {
		http.Error(w, "该主机的路径特定限流规则已存在", http.StatusConflict)
		return
	}

	// 创建新的限流规则
	newRule := models.PathSpecificRateLimit{
		Host:               req.Host,
		PathPattern:        req.PathPattern,
		RequestsPerMinute:  req.RequestsPerMinute,
		BanDurationMinutes: req.BanDurationMinutes,
	}

	result := h.DB.Create(&newRule)
	if result.Error != nil {
		http.Error(w, "添加路径特定限流规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("添加路径特定限流规则 - 主机: %s, 路径: %s, 限制: %d/分钟", req.Host, req.PathPattern, req.RequestsPerMinute)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "添加路径特定限流规则成功",
		"data":    newRule,
	})
}

// UpdatePathSpecificRateLimit 更新路径特定限流规则
func (h *AdminHandlers) UpdatePathSpecificRateLimit(w http.ResponseWriter, r *http.Request) {
	// 从URL参数中获取主机名
	host := r.URL.Query().Get("host")
	if host == "" {
		// 尝试从路径参数中获取
		if vars, ok := r.Context().Value("muxVars").(map[string]string); ok {
			host = vars["host"]
		}
		if host == "" {
			http.Error(w, "主机名参数不能为空", http.StatusBadRequest)
			return
		}
	}

	var req struct {
		PathPattern        string `json:"path_pattern" binding:"required"`
		RequestsPerMinute  int    `json:"requests_per_minute"` // 0或负数表示不限流
		BanDurationMinutes int    `json:"ban_duration_minutes"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 更新数据库中的规则
	result := h.DB.Model(&models.PathSpecificRateLimit{}).Where("host = ? AND path_pattern = ?", host, req.PathPattern).Updates(map[string]interface{}{
		"requests_per_minute":  req.RequestsPerMinute,
		"ban_duration_minutes": req.BanDurationMinutes,
		"updated_at":           time.Now(),
	})

	if result.Error != nil {
		http.Error(w, "更新路径特定限流规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	if result.RowsAffected == 0 {
		http.Error(w, "该主机的路径特定限流规则不存在", http.StatusNotFound)
		return
	}

	log.Printf("更新路径特定限流规则 - 主机: %s, 路径: %s, 限制: %d/分钟", host, req.PathPattern, req.RequestsPerMinute)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "更新路径特定限流规则成功",
		"data":    req,
	})
}

// RemovePathSpecificRateLimit 移除路径特定限流规则
func (h *AdminHandlers) RemovePathSpecificRateLimit(w http.ResponseWriter, r *http.Request) {
	// 从URL参数中获取主机名和路径模式
	host := r.URL.Query().Get("host")
	pathPattern := r.URL.Query().Get("pathPattern")
	if host == "" || pathPattern == "" {
		// 尝试从路径参数中获取
		if vars, ok := r.Context().Value("muxVars").(map[string]string); ok {
			if host == "" {
				host = vars["host"]
			}
			if pathPattern == "" {
				pathPattern = vars["pathPattern"]
			}
		}
		if host == "" {
			http.Error(w, "主机名参数不能为空", http.StatusBadRequest)
			return
		}
		if pathPattern == "" {
			http.Error(w, "路径模式参数不能为空", http.StatusBadRequest)
			return
		}
	}

	// 从数据库中移除规则
	result := h.DB.Where("host = ? AND path_pattern = ?", host, pathPattern).Delete(&models.PathSpecificRateLimit{})
	if result.Error != nil {
		http.Error(w, "移除路径特定限流规则失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	if result.RowsAffected == 0 {
		http.Error(w, "该主机的路径特定限流规则不存在", http.StatusNotFound)
		return
	}

	log.Printf("移除路径特定限流规则 - 主机: %s, 路径: %s", host, pathPattern)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "移除路径特定限流规则成功",
	})
}

// 静态文件处理

// ServeStaticFiles 处理静态文件请求
func (h *AdminHandlers) ServeStaticFiles(w http.ResponseWriter, r *http.Request) {
	log.Printf("处理静态请求: %s %s", r.Method, r.URL.Path)

	// 获取请求的host，移除端口号
	host := r.Host
	if colonIndex := strings.LastIndex(host, ":"); colonIndex != -1 {
		host = host[:colonIndex]
	}

	// 设置缓存头
	duration := time.Duration(30) * time.Minute // 默认缓存30分钟
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(duration.Seconds())))
	w.Header().Set("Expires", time.Now().Add(duration).Format(http.TimeFormat))

	// 确定静态文件目录
	staticDir := fmt.Sprintf("resources/%s/build", host)

	// 检查配置中是否有自定义静态目录（如果需要的话可以从配置中读取）
	// if h.Config != nil && h.Config.StaticDir != "" {
	// 	staticDir = h.Config.StaticDir
	// }

	// 调整URL路径，移除/admin前缀
	path := r.URL.Path
	if strings.HasPrefix(path, "/admin") {
		path = path[len("/admin"):]
	}
	// 如果路径为空，设置为根路径
	if path == "" {
		path = "/"
	}
	r.URL.Path = path

	// 获取请求的文件路径
	filePath := r.URL.Path
	// 移除查询参数
	if queryIndex := strings.Index(filePath, "?"); queryIndex != -1 {
		filePath = filePath[:queryIndex]
	}

	// 构建完整的文件路径
	fullPath := filepath.Join(staticDir, filePath)

	// 检查文件是否存在
	if _, err := os.Stat(fullPath); err == nil {
		// 文件存在，提供文件
		fileServer := http.FileServer(http.Dir(staticDir))
		fileServer.ServeHTTP(w, r)
	} else {
		// 文件不存在，对于React应用，返回index.html（支持路由）
		indexPath := filepath.Join(staticDir, "index.html")
		if _, err := os.Stat(indexPath); err == nil {
			http.ServeFile(w, r, indexPath)
		} else {
			// 如果index.html也不存在，返回404
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("文件不存在"))
		}
	}
}
