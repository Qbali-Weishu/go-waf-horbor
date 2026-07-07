package services

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"waf-firewall/Common/models"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// CVERule CVE规则结构

// CVERule CVE规则结构 (同时支持 JSON 和 XML 标签)
type CVERule struct {
	ID           string   `json:"id" xml:"id"`
	Name         string   `json:"name" xml:"name"`
	Description  string   `json:"description" xml:"description"`
	RuleType     string   `json:"rule_type" xml:"rule_type"`
	Pattern      string   `json:"pattern" xml:"pattern"`
	Severity     string   `json:"severity" xml:"severity"`
	Category     string   `json:"category" xml:"category"`
	Reference    string   `json:"reference" xml:"reference"`
	ExcludePaths []string `json:"exclude_paths" xml:"exclude_paths"`
}

// CVERulesXMLWrapper 用于解析 XML 列表的辅助结构
// 期望的 XML 结构:
// <rules>
//
//	<rule>...</rule>
//	<rule>...</rule>
//
// </rules>
type CVERulesXMLWrapper struct {
	Rules []CVERule `xml:"rule"`
}

// DownloadCVERules 从指定URL下载CVE规则
// 支持 JSON 数组格式 和 XML 列表格式
func DownloadCVERules(url string) ([]CVERule, error) {
	// 1. 发送HTTP请求
	// 设置 Accept 头，告诉服务器我们需要什么格式
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}
	req.Header.Set("User-Agent", "WAF-Firewall-Updater/1.0")
	req.Header.Set("Accept", "application/json, application/xml, text/xml, */*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载规则失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("服务器返回错误状态码: %d", resp.StatusCode)
	}

	// 2. 读取内容
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取内容失败: %v", err)
	}

	if len(body) == 0 {
		return nil, fmt.Errorf("规则文件内容为空")
	}

	// 3. 格式检测与解析
	// 优先检查 Content-Type，如果通用则检查文件内容的第一个非空字符
	contentType := resp.Header.Get("Content-Type")
	trimmedBody := bytes.TrimSpace(body)
	isXML := false

	if strings.Contains(contentType, "xml") {
		isXML = true
	} else if strings.Contains(contentType, "json") {
		isXML = false
	} else {
		// 如果 Content-Type 不明确 (如 text/plain)，通过内容特征判断
		if len(trimmedBody) > 0 && trimmedBody[0] == '<' {
			isXML = true
		}
	}

	// 4. 执行反序列化
	var rules []CVERule

	if isXML {
		// 解析 XML
		var wrapper CVERulesXMLWrapper
		if err := xml.Unmarshal(body, &wrapper); err != nil {
			// 尝试直接解析(如果没有root tag的情况，虽然少见)
			return nil, fmt.Errorf("解析XML规则失败: %v", err)
		}
		rules = wrapper.Rules
	} else {
		// 解析 JSON
		// 检查是否是 JSON 数组 [...]
		if len(trimmedBody) > 0 && trimmedBody[0] != '[' {
			return nil, fmt.Errorf("无效的 JSON 格式: 期望是一个数组 [...]")
		}
		if err := json.Unmarshal(body, &rules); err != nil {
			return nil, fmt.Errorf("解析JSON规则失败: %v", err)
		}
	}

	return rules, nil
}

// ImportCVERules 将CVE规则导入数据库
// 核心逻辑：验证规则 -> 将原始正则包装为JSON配置 -> 存入数据库
func ImportCVERules(db *gorm.DB, rules []CVERule) (int, error) {
	importedCount := 0

	// 预编译一个简单的检查正则，防止空规则
	if len(rules) == 0 {
		return 0, nil
	}

	for _, cveRule := range rules {
		// 1. 基础验证
		if cveRule.Pattern == "" || cveRule.Name == "" {
			continue
		}

		// 2. 验证规则类型
		if !isValidRuleType(cveRule.RuleType) {
			continue
		}

		// 3. 验证正则表达式语法的合法性
		if _, err := regexp.Compile(cveRule.Pattern); err != nil {
			// 记录错误日志或跳过
			// fmt.Printf("规则 %s 的正则无效: %v\n", cveRule.Name, err)
			continue
		}

		// --- 核心转换逻辑：将原始正则转为前端编辑器兼容的 JSON 格式 ---

		// 构造 PatternConfig
		patternConfig := models.PatternConfig{
			Operator:   "regex",         // 导入的 CVE 规则统一视为 Raw Regex
			Value:      cveRule.Pattern, // 原始正则表达式
			IgnoreCase: false,           // 默认 false，因为复杂的 CVE 正则通常内部包含 (?i)
		}

		// 序列化为 JSON 字符串
		jsonBytes, err := json.Marshal(patternConfig)
		if err != nil {
			continue
		}
		finalPatternJSON := string(jsonBytes)

		// 将 ExcludePaths 数组转换为 JSON 字符串
		var excludePathsJSON string
		if len(cveRule.ExcludePaths) > 0 {
			excludePathsBytes, err := json.Marshal(cveRule.ExcludePaths)
			if err != nil {
				excludePathsJSON = ""
			} else {
				excludePathsJSON = string(excludePathsBytes)
			}
		} else {
			excludePathsJSON = ""
		}

		// --- 转换结束 ---

		// 4. 检查是否已存在 (根据名称和是否内置)
		var existingRule models.WafRule
		result := db.Where("name = ? AND is_built_in = ?", cveRule.Name, true).First(&existingRule)

		if result.Error != nil {
			// 规则不存在，创建新规则
			wafRule := models.WafRule{
				Name:         cveRule.Name,
				Description:  cveRule.Description,
				ExcludePaths: excludePathsJSON,
				RuleType:     cveRule.RuleType,
				Pattern:      finalPatternJSON, // 存入 JSON 格式
				IsBuiltIn:    true,             // 标记为内置规则
				IsEnabled:    true,             // 默认启用
				Severity:     cveRule.Severity,
				Category:     cveRule.Category,
				Reference:    cveRule.Reference,
				CreatedAt:    time.Now(),
				UpdatedAt:    time.Now(),
			}

			// 保存到数据库
			if err := db.Create(&wafRule).Error; err != nil {
				continue
			}
		} else {
			// 规则已存在，进行增量修改和替换
			existingRule.Description = cveRule.Description
			existingRule.ExcludePaths = excludePathsJSON
			existingRule.RuleType = cveRule.RuleType
			existingRule.Pattern = finalPatternJSON
			existingRule.Severity = cveRule.Severity
			existingRule.Category = cveRule.Category
			existingRule.Reference = cveRule.Reference
			existingRule.UpdatedAt = time.Now()

			// 保存更新
			if err := db.Save(&existingRule).Error; err != nil {
				continue
			}
		}

		importedCount++
	}

	return importedCount, nil
}

// isValidRuleType 验证规则类型
func isValidRuleType(t string) bool {
	switch t {
	case "path", "header", "body", "param":
		return true
	default:
		return false
	}
}

// LoadAllWafRules 加载所有启用的WAF规则
func LoadAllWafRules(db *gorm.DB, builtInEnabled bool, customEnabled bool) ([]models.WafRule, error) {
	var rules []models.WafRule
	query := db.Where("is_enabled = ?", true)

	// 根据配置过滤规则类型
	if !builtInEnabled {
		query = query.Where("is_built_in = ?", false)
	}
	if !customEnabled {
		query = query.Where("is_built_in = ?", true)
	}

	if err := query.Find(&rules).Error; err != nil {
		return nil, err
	}

	return rules, nil
} // LoadAllWafRules 函数结束

// AdminServices 管理服务结构体
type AdminServices struct {
	DB          *gorm.DB
	RedisClient *redis.Client
}

// NewAdminServices 创建新的管理服务
func NewAdminServices(db *gorm.DB, redisClient *redis.Client) *AdminServices {
	return &AdminServices{
		DB:          db,
		RedisClient: redisClient,
	}
}

// 白名单服务

// GetAllWhitelist 获取所有白名单
func (s *AdminServices) GetAllWhitelist() ([]models.Whitelist, error) {
	var whitelist []models.Whitelist
	result := s.DB.Find(&whitelist)
	return whitelist, result.Error
}

// AddToWhitelist 添加到白名单
func (s *AdminServices) AddToWhitelist(ip string, description string) error {
	whitelist := models.Whitelist{
		IP:          ip,
		Description: description,
		CreatedAt:   time.Now(),
	}
	return s.DB.Create(&whitelist).Error
}

// RemoveFromWhitelist 从白名单移除
func (s *AdminServices) RemoveFromWhitelist(ip string) error {
	return s.DB.Where("ip = ?", ip).Delete(&models.Whitelist{}).Error
}

// IsIPInWhitelist 检查IP是否在白名单中
func (s *AdminServices) IsIPInWhitelist(ip string) (bool, error) {
	var count int64
	err := s.DB.Model(&models.Whitelist{}).Where("ip = ?", ip).Count(&count).Error
	return count > 0, err
}

// 封禁条件服务

// GetAllBanConditions 获取所有封禁条件
func (s *AdminServices) GetAllBanConditions() ([]models.BanCondition, error) {
	var conditions []models.BanCondition
	result := s.DB.Find(&conditions)
	return conditions, result.Error
}

// AddBanCondition 添加封禁条件
func (s *AdminServices) AddBanCondition(condition *models.BanCondition) error {
	condition.CreatedAt = time.Now()
	return s.DB.Create(condition).Error
}

// RemoveBanCondition 移除封禁条件
func (s *AdminServices) RemoveBanCondition(id uint) error {
	return s.DB.Delete(&models.BanCondition{}, id).Error
}

// 封禁IP服务

// GetAllBannedIPs 获取所有封禁IP
func (s *AdminServices) GetAllBannedIPs() ([]models.BannedIP, error) {
	var bannedIPs []models.BannedIP
	result := s.DB.Find(&bannedIPs)
	return bannedIPs, result.Error
}

// UnbanIP 解除IP封禁
func (s *AdminServices) UnbanIP(ip string) error {
	return s.DB.Where("ip = ?", ip).Delete(&models.BannedIP{}).Error
}

// GetBannedIP 获取单个封禁IP信息
func (s *AdminServices) GetBannedIP(ip string) (*models.BannedIP, error) {
	var bannedIP models.BannedIP
	result := s.DB.Where("ip = ?", ip).First(&bannedIP)
	if result.Error != nil {
		return nil, result.Error
	}
	return &bannedIP, nil
}

// 缓存服务

// ClearCache 清除缓存
func (s *AdminServices) ClearCache(ctx context.Context, pattern string) error {
	keys, err := s.RedisClient.Keys(ctx, pattern).Result()
	if err != nil {
		return err
	}

	if len(keys) > 0 {
		return s.RedisClient.Del(ctx, keys...).Err()
	}

	return nil
}

// GetCacheStats 获取缓存统计信息
func (s *AdminServices) GetCacheStats(ctx context.Context) (map[string]interface{}, error) {
	// 获取Redis信息
	info, err := s.RedisClient.Info(ctx, "memory").Result()
	if err != nil {
		return nil, err
	}

	// 获取键数量
	keyCount, err := s.RedisClient.DBSize(ctx).Result()
	if err != nil {
		return nil, err
	}

	// 获取过期键数量
	expiringKeys, err := s.RedisClient.Keys(ctx, "*").Result()
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"memoryInfo":   info,
		"totalKeys":    keyCount,
		"expiringKeys": len(expiringKeys),
	}, nil
}

// 系统维护服务

// CleanupExpiredRecords 清理过期记录
func (s *AdminServices) CleanupExpiredRecords() error {
	// 清理过期的封禁记录
	now := time.Now()
	result := s.DB.Where("expires_at <= ?", now).Delete(&models.BannedIP{})
	return result.Error
}

// InitializeDatabase 初始化数据库表
func (s *AdminServices) InitializeDatabase() error {
	// 自动迁移数据模型
	return s.DB.AutoMigrate(
		&models.Whitelist{},
		&models.BanCondition{},
		&models.BannedIP{},
	)
}
