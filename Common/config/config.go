package config

import (
	"fmt"
	"io/ioutil"
	"log"
	"os"

	"gopkg.in/yaml.v2"
)

// PathSpecificRule 路径特定限流规则
type PathSpecificRule struct {
	PathPattern        string `yaml:"path_pattern"`
	RequestsPerMinute  int    `yaml:"requests_per_minute"`
	BanDurationMinutes int    `yaml:"ban_duration_minutes"`
}

// PathSpecificRateLimit 路径特定限流配置
type PathSpecificRateLimit struct {
	Enabled bool               `yaml:"enabled"`
	Rules   []PathSpecificRule `yaml:"rules"`
}

// HostConfig 单个主机的配置
type HostConfig struct {
	TargetIP              string                `yaml:"target_ip"`
	TargetPort            int                   `yaml:"target_port"`
	StaticDir             string                `yaml:"static_dir"`
	IsAdminHost           bool                  `yaml:"is_admin_host"`
	SkipRateLimit         bool                  `yaml:"skip_rate_limit"`
	CustomSettings        map[string]string     `yaml:"custom_settings,omitempty"`
	PathSpecificRateLimit PathSpecificRateLimit `yaml:"path_specific_rate_limit,omitempty"`
	HTTPSCertFile         string                `yaml:"https_cert_file,omitempty"`
	HTTPSKeyFile          string                `yaml:"https_key_file,omitempty"`
	EnableHTTPS           bool                  `yaml:"enable_https,omitempty"`
	// 维护标志
	MaintenanceMode         bool     `yaml:"maintenance_mode,omitempty"`          // 全局维护模式
	PageMaintenanceMode     bool     `yaml:"page_maintenance_mode,omitempty"`     // 页面维护模式
	MaintenanceSkipParams   []string `yaml:"maintenance_skip_params,omitempty"`   // 跳过页面维护的特殊参数列表
	MaintenanceExcludePaths []string `yaml:"maintenance_exclude_paths,omitempty"` // 无需检测的页面路径列表
	// 特定文件维护标志
	MaintenanceFiles []string `yaml:"maintenance_files,omitempty"`
}

// Config 应用程序配置
type Config struct {
	// Redis配置
	Redis struct {
		Addr     string `yaml:"addr"`
		Password string `yaml:"password"`
		DB       int    `yaml:"db"`
	} `yaml:"redis"`

	// 代理配置（用于兼容旧代码）
	Proxy struct {
		TargetURL string            `yaml:"target_url"`
		Headers   map[string]string `yaml:"headers"`
	} `yaml:"proxy"`

	// PostgreSQL配置
	PostgreSQL struct {
		Host     string `yaml:"host"`
		Port     int    `yaml:"port"`
		User     string `yaml:"user"`
		Password string `yaml:"password"`
		DBName   string `yaml:"dbname"`
		SSLMode  string `yaml:"sslmode"`
	} `yaml:"postgresql"`

	// 服务器端口配置
	MainPort  int `yaml:"main_port"`
	AdminPort int `yaml:"admin_port"`

	// 主机配置映射
	HostConfigs map[string]HostConfig `yaml:"host_configs"`

	// 默认目标配置（用于IP访问）
	DefaultTarget struct {
		IP   string `yaml:"ip"`
		Port int    `yaml:"port"`
	} `yaml:"default_target"`

	// HTTPS配置
	HTTPSPort           string `yaml:"https_port"`
	EnableHTTPS         bool   `yaml:"enable_https"`
	HTTPSCertFile       string `yaml:"https_cert_file,omitempty"`
	HTTPSKeyFile        string `yaml:"https_key_file,omitempty"`
	RedirectHTTPToHTTPS bool   `yaml:"redirect_http_to_https,omitempty"`

	// 安全配置
	Security struct {
		EnableCORS         bool     `yaml:"enable_cors,omitempty"`
		AllowedOrigins     []string `yaml:"allowed_origins,omitempty"`
		EnableRateLimit    bool     `yaml:"enable_rate_limit,omitempty"`
		EnableIPBan        bool     `yaml:"enable_ip_ban,omitempty"`
		BanDurationMinutes int      `yaml:"ban_duration_minutes,omitempty"`
		// WAF规则配置
		EnableWAFRules      bool   `yaml:"enable_waf_rules,omitempty"`       // 是否启用WAF规则检测
		DefaultAction       string `yaml:"default_action,omitempty"`         // 默认动作：block(封禁), log(仅日志), page(拦截页面)
		BuiltInRulesEnabled bool   `yaml:"built_in_rules_enabled,omitempty"` // 是否启用内置规则
		CustomRulesEnabled  bool   `yaml:"custom_rules_enabled,omitempty"`   // 是否启用自定义规则
		WAFExcludePaths     string `yaml:"waf_exclude_paths,omitempty"`      // WAF排除路径，JSON格式
	} `yaml:"security,omitempty"`

	// 限流配置
	RateLimit struct {
		API struct {
			RequestsPerMinute int `yaml:"requests_per_minute"`
		} `yaml:"api"`
		Static struct {
			RequestsPerMinute int `yaml:"requests_per_minute"`
		} `yaml:"static"`
		PathSpecific struct {
			Enabled              bool `yaml:"enabled"`
			TrackIndividualFiles bool `yaml:"track_individual_files"`
		} `yaml:"path_specific,omitempty"`
	} `yaml:"rate_limit"`

	// 静态文件配置
	StaticFiles struct {
		CacheDurationMinutes int    `yaml:"cache_duration_minutes"`
		BasePath             string `yaml:"base_path"`
	} `yaml:"static_files"`
}

// LoadConfig 从文件加载配置
func LoadConfig(filePath string) (*Config, error) {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		log.Printf("配置文件不存在: %s", filePath)
		return nil, fmt.Errorf("配置文件不存在: %s", filePath)
	}

	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		log.Printf("读取配置文件失败: %v", err)
		return nil, fmt.Errorf("读取配置文件失败: %v", err)
	}

	var config Config
	err = yaml.Unmarshal(data, &config)
	if err != nil {
		log.Printf("解析配置文件失败: %v", err)
		return nil, fmt.Errorf("解析配置文件失败: %v", err)
	}

	return &config, nil
}
