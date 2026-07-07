package handlers

import (
	"encoding/json"
	"net/http"
	"time"

	"waf-firewall/Common/models"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// AdminHostHandlers 主机配置管理处理器结构体
type AdminHostHandlers struct {
	DB          *gorm.DB
	RedisClient *redis.Client
}

// NewAdminHostHandlers 创建新的主机配置管理处理器
func NewAdminHostHandlers(db *gorm.DB, redisClient *redis.Client) *AdminHostHandlers {
	return &AdminHostHandlers{DB: db, RedisClient: redisClient}
}

// GetHostConfigs 获取所有主机配置
func (h *AdminHostHandlers) GetHostConfigs(w http.ResponseWriter, r *http.Request) {
	var hostConfigs []models.HostConfig
	result := h.DB.Find(&hostConfigs)
	if result.Error != nil {
		http.Error(w, "获取主机配置失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    hostConfigs,
		"total":   len(hostConfigs),
	})
}

// GetHostConfigByHost 根据主机名获取特定主机配置
func (h *AdminHostHandlers) GetHostConfigByHost(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		http.Error(w, "主机名参数不能为空", http.StatusBadRequest)
		return
	}

	var hostConfig models.HostConfig
	result := h.DB.Where("host = ?", host).First(&hostConfig)
	if result.Error != nil {
		http.Error(w, "获取主机配置失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    hostConfig,
	})
}

// UpdateHostConfig 更新主机配置（增量更新）
func (h *AdminHostHandlers) UpdateHostConfig(w http.ResponseWriter, r *http.Request) {
	// 解析请求体为 map，以便获取增量更新的字段
	var reqMap map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&reqMap); err != nil {
		http.Error(w, "请求格式错误: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 获取主机名
	host, ok := reqMap["host"].(string)
	if !ok || host == "" {
		// 尝试使用驼峰命名法获取主机名
		host, ok = reqMap["Host"].(string)
		if !ok || host == "" {
			http.Error(w, "主机名不能为空", http.StatusBadRequest)
			return
		}
	}

	// 从请求中移除主机名字段，因为我们不需要更新它
	delete(reqMap, "host")
	delete(reqMap, "Host")

	// 开始事务
	tx := h.DB.Begin()
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		}
	}()

	// 查找主机配置
	var hostConfig models.HostConfig
	result := tx.Where("host = ?", host).First(&hostConfig)

	if result.Error != nil {
		// 配置项不存在，创建新的
		// 处理 path_specific_rate_limit 字段，将其从 map 结构转换为 JSON 字符串
		if pathRateLimit, ok := reqMap["path_specific_rate_limit"]; ok {
			// 将 map 序列化为 JSON 字符串
			jsonData, err := json.Marshal(pathRateLimit)
			if err != nil {
				tx.Rollback()
				http.Error(w, "创建主机配置失败: "+err.Error(), http.StatusInternalServerError)
				return
			}
			// 用 JSON 字符串替换原有的 map 结构
			reqMap["path_specific_rate_limit"] = string(jsonData)
		}

		// 将 map 转换为 HostConfig 结构体
		reqData, err := json.Marshal(reqMap)
		if err != nil {
			tx.Rollback()
			http.Error(w, "创建主机配置失败: "+err.Error(), http.StatusInternalServerError)
			return
		}

		var newConfig models.HostConfig
		if err := json.Unmarshal(reqData, &newConfig); err != nil {
			tx.Rollback()
			http.Error(w, "创建主机配置失败: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// 设置主机名
		newConfig.Host = host
		newConfig.IsActive = false  // 新配置默认不生效
		newConfig.IsModified = true // 标记为已修改但未生效
		newConfig.CreatedAt = time.Now()
		newConfig.UpdatedAt = time.Now()

		if err := tx.Create(&newConfig).Error; err != nil {
			tx.Rollback()
			http.Error(w, "创建主机配置失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		// 配置项存在，增量更新
		// 添加更新状态字段
		reqMap["is_active"] = false  // 标记为未生效
		reqMap["is_modified"] = true // 标记为已修改
		reqMap["updated_at"] = time.Now()

		// 处理 path_specific_rate_limit 字段，将其从 map 结构转换为 JSON 字符串
		if pathRateLimit, ok := reqMap["path_specific_rate_limit"]; ok {
			// 将 map 序列化为 JSON 字符串
			jsonData, err := json.Marshal(pathRateLimit)
			if err != nil {
				tx.Rollback()
				http.Error(w, "更新主机配置失败: "+err.Error(), http.StatusInternalServerError)
				return
			}
			// 用 JSON 字符串替换原有的 map 结构
			reqMap["path_specific_rate_limit"] = string(jsonData)
		}

		// 使用 GORM 的 Updates 方法进行增量更新
		if err := tx.Model(&hostConfig).Updates(reqMap).Error; err != nil {
			tx.Rollback()
			http.Error(w, "更新主机配置失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	// 提交事务
	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		http.Error(w, "保存主机配置失败: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "主机配置更新成功，需要重启服务才能生效",
	})
}
