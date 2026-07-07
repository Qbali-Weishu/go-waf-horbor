package services

import (
	"crypto/tls"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"waf-firewall/Common/config"
	"waf-firewall/Common/models"
	"waf-firewall/Common/utils"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// ProxyServices 代理服务结构体
type ProxyServices struct {
	DB           *gorm.DB
	RedisClient  *redis.Client
	Config       *config.Config
	ReverseProxy *httputil.ReverseProxy
	StopCh       chan struct{}
}

// NewProxyServices 创建新的代理服务
func NewProxyServices(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) *ProxyServices {
	// 创建反向代理
	reverseProxy := createReverseProxy(cfg)

	return &ProxyServices{
		DB:           db,
		RedisClient:  redisClient,
		Config:       cfg,
		ReverseProxy: reverseProxy,
		StopCh:       make(chan struct{}),
	}
}

// createReverseProxy 创建反向代理
func createReverseProxy(cfg *config.Config) *httputil.ReverseProxy {
	// 解析目标URL
	targetURL, err := url.Parse(cfg.Proxy.TargetURL)
	if err != nil {
		log.Fatalf("解析目标URL失败: %v", err)
	}

	// 创建传输对象
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // 生产环境中不推荐
		MaxIdleConns:    100,
		IdleConnTimeout: 90 * time.Second,
		Proxy:           http.ProxyFromEnvironment,
	}

	// 创建代理
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			// 设置目标URL
			req.URL.Scheme = targetURL.Scheme
			req.URL.Host = targetURL.Host
			req.URL.Path = targetURL.Path + req.URL.Path
			req.URL.RawQuery = req.URL.RawQuery

			// 添加代理相关头
			req.Header.Set("X-Forwarded-Host", req.Host)
			req.Header.Set("X-Forwarded-Proto", req.URL.Scheme)
			req.Header.Set("X-Forwarded-For", req.RemoteAddr)

			// 添加配置的自定义头
			for key, value := range cfg.Proxy.Headers {
				req.Header.Set(key, value)
			}

			// 移除可能导致问题的头
			delete(req.Header, "Connection")
		},
		Transport: transport,
		ModifyResponse: func(resp *http.Response) error {
			// 添加安全响应头
			resp.Header.Set("X-Proxy-By", "Edge-WAF")
			return nil
		},
	}

	return proxy
}

// CheckRequestSecurity 检查请求安全性
func (s *ProxyServices) CheckRequestSecurity(clientIP string, userAgent string, urlPath string) (bool, string) {
	// 检查IP是否在白名单中
	if utils.IsWhitelisted(s.DB, clientIP) {
		return true, ""
	}

	// 检查IP是否被封禁
	if utils.IsIPBanned(s.DB, clientIP) {
		return false, "IP已被封禁"
	}

	// 获取封禁条件
	var conditions []models.BanCondition
	s.DB.Find(&conditions)

	// 检查URL路径
	for _, condition := range conditions {
		if condition.PathPattern != "" {
			// 简单的字符串匹配，实际应用中可能需要使用正则表达式
			if containsPattern(urlPath, condition.PathPattern) {
				return false, "URL包含不允许的内容"
			}
		}
	}

	// 检查User-Agent
	for _, condition := range conditions {
		if condition.HeaderPattern != "" {
			if containsPattern(userAgent, condition.HeaderPattern) {
				return false, "User-Agent包含不允许的内容"
			}
		}
	}

	return true, ""
}

// containsPattern 简单的模式匹配函数
func containsPattern(content string, pattern string) bool {
	return content != "" && pattern != "" && containsIgnoreCase(content, pattern)
}

// containsIgnoreCase 忽略大小写的字符串包含检查
func containsIgnoreCase(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) == 0 {
		return false
	}
	if len(s) < len(substr) {
		return false
	}

	// 简单的忽略大小写检查
	s = toLower(s)
	substr = toLower(substr)
	return contains(s, substr)
}

// toLower 简单的转小写函数
func toLower(s string) string {
	result := make([]byte, len(s))
	for i, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' {
			result[i] = c + 32
		} else {
			result[i] = c
		}
	}
	return string(result)
}

// contains 简单的字符串包含检查
func contains(s, substr string) bool {
	return substr != "" && len(s) >= len(substr) && indexOf(s, substr) != -1
}

// indexOf 简单的字符串查找函数
func indexOf(s, substr string) int {
	if len(substr) == 0 {
		return 0
	}
	if len(s) == 0 || len(s) < len(substr) {
		return -1
	}

	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			if s[i+j] != substr[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}

	return -1
}

// CleanupExpiredBans 清理过期的封禁记录
func (s *ProxyServices) CleanupExpiredBans() error {
	return utils.CleanExpiredBans(s.DB)
}

// StartCleanupTask 启动定期清理任务
func (s *ProxyServices) StartCleanupTask() {
	// 定期清理过期的封禁记录
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			err := utils.CleanExpiredBans(s.DB)
			if err != nil {
				// 服务错误的情况
				utils.LogServiceError("清理过期封禁记录失败: %v", err)
			} else {
				// 注释掉正常的清理完成日志
				// utils.LogInfo("清理过期封禁记录完成")
			}
		case <-s.StopCh:
			// 注释掉任务停止的日志
			// utils.LogInfo("清理任务已停止")
			return
		}
	}
}

// GetBanCondition 获取指定ID的封禁条件
func (s *ProxyServices) GetBanCondition(id uint) (*models.BanCondition, error) {
	var condition models.BanCondition
	result := s.DB.First(&condition, id)
	if result.Error != nil {
		return nil, result.Error
	}
	return &condition, nil
}
