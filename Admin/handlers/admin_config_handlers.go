package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"waf-firewall/Common/models"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// AdminConfigHandlers 配置管理处理器结构体
type AdminConfigHandlers struct {
	DB          *gorm.DB
	RedisClient *redis.Client
}

// NewAdminConfigHandlers 创建新的配置管理处理器
func NewAdminConfigHandlers(db *gorm.DB, redisClient *redis.Client) *AdminConfigHandlers {
	return &AdminConfigHandlers{DB: db, RedisClient: redisClient}
}

// GetSystemConfig 获取系统配置
func (h *AdminConfigHandlers) GetSystemConfig(w http.ResponseWriter, r *http.Request) {
	var configs []models.SystemConfig
	result := h.DB.Find(&configs)
	if result.Error != nil {
		http.Error(w, "获取配置失败: "+result.Error.Error(), http.StatusInternalServerError)
		return
	}

	// 将配置转换为map格式返回
	configMap := make(map[string]interface{})
	for _, config := range configs {
		configMap[config.ConfigKey] = map[string]interface{}{
			"value":       config.ConfigValue,
			"description": config.Description,
			"is_active":   config.IsActive,
			"is_modified": config.IsModified,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"configs": configMap,
	})
}

// UpdateSystemConfig 更新系统配置
func (h *AdminConfigHandlers) UpdateSystemConfig(w http.ResponseWriter, r *http.Request) {
	var requestData map[string]map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
		http.Error(w, "请求参数无效: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 解析配置更新数据
	configUpdates, ok := requestData["configs"]
	if !ok {
		http.Error(w, "请求参数无效，缺少configs字段", http.StatusBadRequest)
		return
	}

	// 开始事务
	tx := h.DB.Begin()
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		}
	}()

	for key, valueMapInterface := range configUpdates {
		// 将valueMapInterface转换为map[string]interface{}
		valueMap, ok := valueMapInterface.(map[string]interface{})
		if !ok {
			tx.Rollback()
			http.Error(w, "配置项"+key+"格式无效", http.StatusBadRequest)
			return
		}

		// 获取配置值
		value, ok := valueMap["value"]
		if !ok {
			tx.Rollback()
			http.Error(w, "配置项"+key+"缺少value字段", http.StatusBadRequest)
			return
		}

		// 转换为字符串
		var valueStr string
		switch v := value.(type) {
		case string:
			valueStr = v
		case float64:
			valueStr = strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			valueStr = strconv.FormatBool(v)
		default:
			jsonBytes, err := json.Marshal(v)
			if err != nil {
				tx.Rollback()
				http.Error(w, "配置项"+key+"值类型不支持", http.StatusBadRequest)
				return
			}
			valueStr = string(jsonBytes)
		}

		// 查找配置项
		var config models.SystemConfig
		result := tx.Where("config_key = ?", key).First(&config)

		if result.Error != nil {
			// 配置项不存在，创建新的
			newConfig := models.SystemConfig{
				ConfigKey:   key,
				ConfigValue: valueStr,
				IsActive:    false, // 新配置默认不生效
				IsModified:  true,  // 标记为已修改但未生效
			}

			// 添加描述（如果有）
			if desc, ok := valueMap["description"].(string); ok {
				newConfig.Description = desc
			}

			if err := tx.Create(&newConfig).Error; err != nil {
				tx.Rollback()
				http.Error(w, "创建配置项"+key+"失败: "+err.Error(), http.StatusInternalServerError)
				return
			}
		} else {
			// 配置项存在，更新
			config.ConfigValue = valueStr
			config.IsActive = false  // 标记为未生效
			config.IsModified = true // 标记为已修改

			// 更新描述（如果有）
			if desc, ok := valueMap["description"].(string); ok {
				config.Description = desc
			}

			if err := tx.Save(&config).Error; err != nil {
				tx.Rollback()
				http.Error(w, "更新配置项"+key+"失败: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}

	// 提交事务
	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		http.Error(w, "保存配置失败: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "配置更新成功，需要重启服务才能生效",
	})
}
