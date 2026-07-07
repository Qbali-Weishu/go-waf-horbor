package Proxy

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"waf-firewall/Common/config"
	"waf-firewall/Common/models"
	"waf-firewall/Proxy/handlers"
	"waf-firewall/Proxy/middleware"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// SetupProxyServer 设置代理服务器
func SetupProxyServer(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) http.Handler {
	// 预加载WAF规则和配置到缓存
	PreloadWafConfig(db, redisClient, cfg)
	PreloadWafRules(db, redisClient, cfg)

	// 创建处理器和服务
	proxyHandlers := handlers.NewProxyHandlers(cfg, db, redisClient)
	// proxyServices := services.NewProxyServices(db, redisClient, cfg)

	// 创建主处理器
	handler := http.HandlerFunc(proxyHandlers.HandleRequest)

	// 应用中间件
	if cfg.Security.EnableCORS {
		handler = middleware.CORSMiddleware(cfg.Security.AllowedOrigins, handler).(http.HandlerFunc)
	}

	// 应用日志中间件
	handler = middleware.RequestLoggingMiddleware(handler).(http.HandlerFunc)

	// 应用限流中间件
	handler = middleware.RateLimitMiddleware(db, redisClient, cfg)(handler).(http.HandlerFunc)

	// 应用安全中间件
	handler = middleware.SecurityMiddleware(db, redisClient, cfg)(handler).(http.HandlerFunc)

	// 应用API中间件
	handler = proxyHandlers.APIMiddleware(handler).(http.HandlerFunc)

	return handler
}

// PreloadWafRules 预加载WAF规则到Redis缓存
func PreloadWafRules(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) {
	ctx := context.Background()

	// 获取当前WAF配置
	enableWafRules := cfg.Security.EnableWAFRules
	builtInRulesEnabled := cfg.Security.BuiltInRulesEnabled
	customRulesEnabled := cfg.Security.CustomRulesEnabled

	log.Printf("开始预加载WAF规则...")
	log.Printf("WAF总开关: %v, 内置规则: %v, 自定义规则: %v", enableWafRules, builtInRulesEnabled, customRulesEnabled)

	if enableWafRules {
		// 构建缓存键
		cacheKey := "waf:rules:enabled"
		if builtInRulesEnabled {
			cacheKey += ":built-in-enabled"
		} else {
			cacheKey += ":built-in-disabled"
		}
		if customRulesEnabled {
			cacheKey += ":custom-enabled"
		} else {
			cacheKey += ":custom-disabled"
		}

		// 构建查询条件
		query := db.Where("is_enabled = ?", true)

		// 根据配置过滤规则类型
		if !builtInRulesEnabled && !customRulesEnabled {
			// 两者都不启用，返回空结果
			query = query.Where("1=0")
		} else if !builtInRulesEnabled {
			// 只启用自定义规则
			query = query.Where("is_built_in = ?", false)
		} else if !customRulesEnabled {
			// 只启用内置规则
			query = query.Where("is_built_in = ?", true)
		}
		// 两者都启用，不需要额外过滤

		// 执行查询
		var rules []models.WafRule
		result := query.Find(&rules)
		if result.Error != nil {
			log.Printf("预加载WAF规则失败: %v", result.Error)
			return
		}

		log.Printf("从数据库加载到 %d 条启用的WAF规则", len(rules))

		// 将规则缓存到Redis
		rulesJSON, err := json.Marshal(rules)
		if err != nil {
			log.Printf("序列化WAF规则失败: %v", err)
			return
		}
		log.Printf("读取缓存的WAF规则失败: %s", rulesJSON)
		err = redisClient.Set(ctx, cacheKey, rulesJSON, 5*time.Minute).Err()
		if err != nil {
			log.Printf("缓存WAF规则失败: %v", err)
			return
		}

		log.Printf("WAF规则已缓存到Redis，缓存键: %s", cacheKey)

		// 读取刚刚写入的缓存内容并输出
		cachedRules, err := redisClient.Get(ctx, cacheKey).Result()
		if err != nil {
			log.Printf("读取缓存的WAF规则失败: %v", err)
			return
		}

		// 解析缓存的规则
		var loadedRules []models.WafRule
		err = json.Unmarshal([]byte(cachedRules), &loadedRules)
		if err != nil {
			log.Printf("解析缓存的WAF规则失败: %v", err)
			return
		}

		log.Printf("成功从缓存读取 %d 条WAF规则:", len(loadedRules))
		for _, rule := range loadedRules {
			log.Printf("- 规则ID: %d, 名称: %s, 类型: %s, 分类: %s, 启用状态: %v",
				rule.ID, rule.Name, rule.RuleType, rule.Category, rule.IsEnabled)
		}

		log.Printf("WAF规则预加载完成！")
	} else {
		log.Printf("WAF规则总开关未启用，跳过预加载")
	}
}

// PreloadWafConfig 从数据库加载最新的WAF配置并更新到cfg对象
func PreloadWafConfig(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) {
	// 从数据库获取最新的WAF配置
	var configs []models.SystemConfig
	result := db.Where("config_key IN (?) AND is_active = ?", []string{
		"security.enable_waf_rules",
		"security.built_in_rules_enabled",
		"security.custom_rules_enabled",
	}, true).Find(&configs)

	if result.Error == nil {
		for _, config := range configs {
			switch config.ConfigKey {
			case "security.enable_waf_rules":
				if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
					cfg.Security.EnableWAFRules = enable
				}
			case "security.built_in_rules_enabled":
				if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
					cfg.Security.BuiltInRulesEnabled = enable
				}
			case "security.custom_rules_enabled":
				if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
					cfg.Security.CustomRulesEnabled = enable
				}
			}
		}

		log.Printf("WAF配置已从数据库更新: EnableWAFRules=%v, BuiltInRulesEnabled=%v, CustomRulesEnabled=%v",
			cfg.Security.EnableWAFRules, cfg.Security.BuiltInRulesEnabled, cfg.Security.CustomRulesEnabled)
	} else {
		log.Printf("从数据库获取WAF配置失败: %v", result.Error)
	}
}
