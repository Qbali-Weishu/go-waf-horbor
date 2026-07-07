package models

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ProxyServerControl 用于控制Proxy服务器的全局结构
type ProxyServerControl struct {
	Running bool
	Mu      sync.Mutex
}

// GlobalProxyControl 全局Proxy服务器控制实例
var GlobalProxyControl = &ProxyServerControl{
	Running: true,
}

// Whitelist 白名单模型
type Whitelist struct {
	ID          uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	IP          string    `json:"ip" gorm:"uniqueIndex;not null"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// TableName 指定表名
func (Whitelist) TableName() string {
	return "whitelist"
}

// BanCondition 封禁条件模型
type BanCondition struct {
	ID                 uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Host               string    `json:"host"`
	PathPattern        string    `json:"path_pattern"`
	HeaderPattern      string    `json:"header_pattern"`
	BodyPattern        string    `json:"body_pattern"`
	BanDurationMinutes int       `json:"ban_duration_minutes" gorm:"default:60"`
	CreatedAt          time.Time `json:"created_at"`
}

// TableName 指定表名
func (BanCondition) TableName() string {
	return "ban_conditions"
}

// BannedIP 已封禁IP模型
type BannedIP struct {
	ID        uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	IP        string    `json:"ip" gorm:"uniqueIndex;not null"`
	Reason    string    `json:"reason"`
	BannedAt  time.Time `json:"banned_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// TableName 指定表名
func (BannedIP) TableName() string {
	return "banned_ips"
}

// PathSpecificRateLimit 路径特定限流规则模型
type PathSpecificRateLimit struct {
	ID                 uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Host               string    `json:"host" gorm:"not null;index"`
	PathPattern        string    `json:"path_pattern" gorm:"not null;index"`
	RequestsPerMinute  int       `json:"requests_per_minute" gorm:"not null;default:0"` // 0或负数表示不限流
	BanDurationMinutes int       `json:"ban_duration_minutes" gorm:"not null;default:0"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// TableName 指定表名
func (PathSpecificRateLimit) TableName() string {
	return "path_specific_rate_limits"
}

// SystemConfig 系统配置模型
type SystemConfig struct {
	ID          uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	ConfigKey   string    `json:"config_key" gorm:"uniqueIndex;not null"`
	ConfigValue string    `json:"config_value"`
	Description string    `json:"description"`
	IsActive    bool      `json:"is_active" gorm:"default:true"`    // 当前是否生效
	IsModified  bool      `json:"is_modified" gorm:"default:false"` // 是否被修改但未生效
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// TableName 指定表名
func (SystemConfig) TableName() string {
	return "system_configs"
}

// HostConfig 主机配置模型
type HostConfig struct {
	ID                      uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Host                    string    `json:"host" gorm:"uniqueIndex;not null"`
	TargetIP                string    `json:"target_ip" gorm:"not null"`
	TargetPort              int       `json:"target_port" gorm:"not null"`
	StaticDir               string    `json:"static_dir"`
	IsAdminHost             bool      `json:"is_admin_host" gorm:"default:false"`
	SkipRateLimit           bool      `json:"skip_rate_limit" gorm:"default:false"`
	EnableHTTPS             bool      `json:"enable_https" gorm:"column:enable_https;default:false"`
	HTTPSCertFile           string    `json:"https_cert_file" gorm:"column:https_cert_file"`
	HTTPSKeyFile            string    `json:"https_key_file" gorm:"column:https_key_file"`
	MaintenanceMode         bool      `json:"maintenance_mode" gorm:"default:false"`
	PageMaintenanceMode     bool      `json:"page_maintenance_mode" gorm:"default:false"`
	MaintenanceSkipParams   string    `json:"maintenance_skip_params"`          // JSON格式存储
	MaintenanceExcludePaths string    `json:"maintenance_exclude_paths"`        // JSON格式存储
	MaintenanceFiles        string    `json:"maintenance_files"`                // JSON格式存储
	PathSpecificRateLimit   string    `json:"path_specific_rate_limit"`         // JSON格式存储
	IsActive                bool      `json:"is_active" gorm:"default:true"`    // 当前是否生效
	IsModified              bool      `json:"is_modified" gorm:"default:false"` // 是否被修改但未生效
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// PatternConfig 对应前端编辑器生成的 JSON 结构
// 放在 models 包中以便 service 和 middleware 都能引用
type PatternConfig struct {
	Operator   string `json:"operator"`    // contains, prefix, suffix, equal, regex
	Value      string `json:"value"`       // 具体的关键词
	IgnoreCase bool   `json:"ignore_case"` // 是否忽略大小写
}

// WafRule WAF规则模型
// 支持内置规则(IsBuiltIn=true)和自定义规则(IsBuiltIn=false)
type WafRule struct {
	ID          uint   `json:"id" gorm:"primaryKey;autoIncrement"`
	Name        string `json:"name" gorm:"not null;index"`      // 规则名称
	Description string `json:"description"`                     // 规则描述
	RuleType    string `json:"rule_type" gorm:"not null;index"` // 规则类型：path, header, body, param
	// Pattern 现在存储的是 JSON 字符串，例如: {"operator":"contains","value":"test","ignore_case":true}
	Pattern      string    `json:"pattern" gorm:"not null"`
	ExcludePaths string    `json:"exclude_paths" gorm:"column:exclude_paths;default:''"` // JSON格式存储的排除路径列表，支持完整URL格式如 https://stage.ops-gw.internal/api/abc/*
	IsBuiltIn    bool      `json:"is_built_in" gorm:"default:false"`                     // 是否为内置规则
	IsEnabled    bool      `json:"is_enabled" gorm:"default:true"`                       // 是否启用
	Severity     string    `json:"severity" gorm:"default:medium"`                       // 严重程度：low, medium, high
	Category     string    `json:"category" gorm:"index"`                                // 规则分类：sql_injection, xss, csrf等
	Reference    string    `json:"reference,omitempty"`                                  // 参考链接（如CNVD编号）
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// GetCompiledPattern 辅助方法：将存储的 JSON Pattern 转换为 Go 的 RE2 正则表达式字符串
// 用于中间件直接调用
func (r *WafRule) GetCompiledPattern() string {
	var config PatternConfig

	// 1. 尝试解析 JSON
	// 如果不是 JSON 格式（兼容旧数据），直接返回原字符串
	if !strings.HasPrefix(strings.TrimSpace(r.Pattern), "{") {
		return r.Pattern
	}

	if err := json.Unmarshal([]byte(r.Pattern), &config); err != nil {
		// 解析失败则按原始字符串处理
		return r.Pattern
	}

	// 2. 构建正则
	var patternBuilder strings.Builder

	// 处理忽略大小写
	if config.IgnoreCase {
		patternBuilder.WriteString("(?i)")
	}

	// 处理不同操作符
	escapedValue := regexp.QuoteMeta(config.Value) // 自动转义

	switch config.Operator {
	case "contains":
		patternBuilder.WriteString(escapedValue)
	case "prefix":
		patternBuilder.WriteString("^" + escapedValue)
	case "suffix":
		patternBuilder.WriteString(escapedValue + "$")
	case "equal":
		patternBuilder.WriteString("^" + escapedValue + "$")
	case "regex":
		// 原生正则模式，直接使用 Value
		patternBuilder.WriteString(config.Value)
	default:
		patternBuilder.WriteString(escapedValue)
	}

	return patternBuilder.String()
}

// TableName 指定表名
func (WafRule) TableName() string {
	return "waf_rules"
}

// TableName 指定表名
func (HostConfig) TableName() string {
	return "host_configs"
}

// WafLog WAF日志主表模型
// 记录请求详细信息和匹配规则，支持计数功能
type WafLog struct {
	UUID           string    `json:"uuid" gorm:"primaryKey;type:uuid;default:gen_random_uuid()"` // PostgreSQL原生UUID生成
	IP             string    `json:"ip" gorm:"not null;index"`
	Method         string    `json:"method" gorm:"not null"`
	URL            string    `json:"url" gorm:"not null"`
	Headers        string    `json:"headers" gorm:"type:text"` // JSON格式存储
	RequestBody    string    `json:"request_body" gorm:"type:text"`
	RuleID         uint      `json:"rule_id" gorm:"index"`
	RuleName       string    `json:"rule_name" gorm:"not null"`
	RuleType       string    `json:"rule_type" gorm:"not null"`
	MatchedContent string    `json:"matched_content" gorm:"type:text"`
	Count          int       `json:"count" gorm:"default:1"` // 相同请求的计数
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// TableName 指定表名
func (WafLog) TableName() string {
	return "waf_logs"
}

// WafLogTimestamp WAF日志时间戳表模型
// 记录每个请求的具体时间

type WafLogTimestamp struct {
	ID        uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	LogUUID   string    `json:"log_uuid" gorm:"not null;index"` // 关联WafLog的UUID
	Timestamp time.Time `json:"timestamp" gorm:"not null;index"`
}

// TableName 指定表名
func (WafLogTimestamp) TableName() string {
	return "waf_log_timestamps"
}
