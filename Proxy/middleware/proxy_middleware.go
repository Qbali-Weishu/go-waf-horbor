package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"waf-firewall/Common/config"
	"waf-firewall/Common/models"
	"waf-firewall/Common/utils"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// RateLimitMiddleware 限流中间件
func RateLimitMiddleware(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !cfg.Security.EnableRateLimit {
				next.ServeHTTP(w, r)
				return
			}

			// 获取客户端IP
			ip := utils.GetClientIP(r)

			// 检查IP是否在白名单中
			if utils.IsWhitelisted(db, ip) {
				next.ServeHTTP(w, r)
				return
			}

			// 检查是否是9000端口的请求（管理端口）
			isAdminPort := false
			host := r.Host
			if colonIndex := strings.LastIndex(host, ":"); colonIndex != -1 {
				port := host[colonIndex+1:]
				host = host[:colonIndex] // 移除端口号
				// 只有9000端口的请求可以跳过限流
				isAdminPort = port == "9000"
			}

			// 如果是9000端口，跳过限流
			if isAdminPort {
				next.ServeHTTP(w, r)
				return
			}

			// 检查主机配置是否允许跳过限流
			hostConfig, exists := cfg.HostConfigs[host]
			if exists && hostConfig.SkipRateLimit {
				// log.Printf("主机 %s 配置了跳过限流检查", host) // 注释掉正常日志
				next.ServeHTTP(w, r)
				return
			}

			// 根据请求类型选择不同的限流配置
			var limit int
			var window time.Duration
			var key string
			var requestType string
			var customBanDuration *int

			ctx := context.Background()

			// 记录请求信息用于调试
			//log.Printf("限流中间件 - IP: %s, 请求路径: %s, 主机: %s", ip, r.URL.Path, r.Host)

			// 获取文件路径（移除查询参数）
			filePath := r.URL.Path
			if queryIndex := strings.Index(filePath, "?"); queryIndex != -1 {
				filePath = filePath[:queryIndex]
			}

			// 记录请求路径信息用于调试
			//log.Printf("路径调试 - 完整URL: %s, 处理后的路径: %s", r.URL.String(), filePath)

			// 检查是否需要应用路径特定限流规则
			applyPathSpecificLimit := false
			// 记录请求路径信息用于调试
			//log.Printf("路径调试 - 完整URL: %s, 处理后的路径: %s", r.URL.String(), filePath)
			// 首先检查配置文件中的规则
			if cfg.RateLimit.PathSpecific.Enabled && exists && hostConfig.PathSpecificRateLimit.Enabled {
				//log.Printf("检查配置文件中的路径特定限流规则 - 规则数量: %d", len(hostConfig.PathSpecificRateLimit.Rules))
				for _, rule := range hostConfig.PathSpecificRateLimit.Rules {
					//log.Printf("检查配置文件规则 - 路径模式: %s, 限制: %d", rule.PathPattern, rule.RequestsPerMinute)
					// 检查请求路径是否匹配规则中的路径模式
					// 支持通配符模式，如/api/*
					match := false
					if strings.HasSuffix(rule.PathPattern, "*") {
						// 通配符模式：匹配所有以通配符前部分开头的路径
						prefix := strings.TrimSuffix(rule.PathPattern, "*")
						//log.Printf("数据库规则通配符匹配检查 - 前缀: %s, 请求路径: %s", prefix, filePath)
						if strings.HasPrefix(filePath, prefix) {
							match = true
							//log.Printf("数据库规则通配符匹配成功 - 前缀: %s, 请求路径: %s", prefix, filePath)
						} else {
							//log.Printf("数据库规则通配符匹配失败 - 前缀: %s, 请求路径: %s", prefix, filePath)
						}
					} else {
						// 精确前缀匹配
						//log.Printf("数据库规则精确前缀匹配检查 - 模式: %s, 请求路径: %s", rule.PathPattern, filePath)
						if strings.HasPrefix(filePath, rule.PathPattern) {
							match = true
							//log.Printf("数据库规则精确前缀匹配成功 - 模式: %s, 请求路径: %s", rule.PathPattern, filePath)
						} else {
							//log.Printf("数据库规则精确前缀匹配失败 - 模式: %s, 请求路径: %s", rule.PathPattern, filePath)
						}
					}
					if match {
						limit = rule.RequestsPerMinute
						window = time.Minute

						// 如果启用了跟踪单个文件，则在key中包含完整路径
						if cfg.RateLimit.PathSpecific.TrackIndividualFiles {
							key = fmt.Sprintf("ratelimit:path:%s:%s", ip, filePath)
							requestType = fmt.Sprintf("路径特定限流(文件) - %s", rule.PathPattern)
						} else {
							key = fmt.Sprintf("ratelimit:path:%s:%s", ip, rule.PathPattern)
							requestType = fmt.Sprintf("路径特定限流(路径) - %s", rule.PathPattern)
						}
						applyPathSpecificLimit = true
						customBanDuration = &rule.BanDurationMinutes
						if limit <= 0 {
							//log.Printf("应用配置文件中的路径特定限流规则 - 路径: %s, 限制: 不限流", rule.PathPattern)
							// 如果路径特定限流规则的limit为0，直接跳过所有限流检查
							//log.Printf("路径特定限流规则设置为不限流，直接跳过所有限流检查")
							next.ServeHTTP(w, r)
							return
						} else {
							//log.Printf("应用配置文件中的路径特定限流规则 - 路径: %s, 限制: %d/分钟", rule.PathPattern, rule.RequestsPerMinute)
						}
						break
					}
				}
			}

			// 如果配置文件中没有匹配的规则，检查数据库中的规则
			if !applyPathSpecificLimit {
				//log.Printf("配置文件中没有匹配的路径特定限流规则，检查数据库中的规则")
				var dbRules []models.PathSpecificRateLimit
				result := db.Where("host = ?", host).Find(&dbRules)
				if result.Error == nil && len(dbRules) > 0 {
					//log.Printf("数据库中找到 %d 条路径特定限流规则", len(dbRules))
					for _, rule := range dbRules {
						//log.Printf("检查数据库规则 - 路径模式: %s, 限制: %d", rule.PathPattern, rule.RequestsPerMinute)
						//log.Printf("检查数据库规则 - 路径模式: %s, 限制: %d", rule.PathPattern, rule.RequestsPerMinute)
						// 检查请求路径是否匹配规则中的路径模式
						// 支持通配符模式，如/api/*
						match := false
						if strings.HasSuffix(rule.PathPattern, "*") {
							// 通配符模式：匹配所有以通配符前部分开头的路径
							prefix := strings.TrimSuffix(rule.PathPattern, "*")
							//log.Printf("通配符匹配检查 - 前缀: %s, 请求路径: %s", prefix, filePath)
							if strings.HasPrefix(filePath, prefix) {
								match = true
								//log.Printf("通配符匹配成功 - 前缀: %s, 请求路径: %s", prefix, filePath)
							} else {
								//log.Printf("通配符匹配失败 - 前缀: %s, 请求路径: %s", prefix, filePath)
							}
						} else {
							// 精确前缀匹配
							//log.Printf("精确前缀匹配检查 - 模式: %s, 请求路径: %s", rule.PathPattern, filePath)
							if strings.HasPrefix(filePath, rule.PathPattern) {
								match = true
								//log.Printf("精确前缀匹配成功 - 模式: %s, 请求路径: %s", rule.PathPattern, filePath)
							} else {
								//log.Printf("精确前缀匹配失败 - 模式: %s, 请求路径: %s", rule.PathPattern, filePath)
							}
						}
						if match {
							limit = rule.RequestsPerMinute
							window = time.Minute

							// 如果启用了跟踪单个文件，则在key中包含完整路径
							if cfg.RateLimit.PathSpecific.TrackIndividualFiles {
								key = fmt.Sprintf("ratelimit:path:%s:%s", ip, filePath)
								requestType = fmt.Sprintf("路径特定限流(文件) - %s", rule.PathPattern)
							} else {
								key = fmt.Sprintf("ratelimit:path:%s:%s", ip, rule.PathPattern)
								requestType = fmt.Sprintf("路径特定限流(路径) - %s", rule.PathPattern)
							}
							applyPathSpecificLimit = true
							customBanDuration = &rule.BanDurationMinutes
							if limit <= 0 {
								//log.Printf("应用数据库中的路径特定限流规则 - 路径: %s, 限制: 不限流", rule.PathPattern)
								// 如果路径特定限流规则的limit为0，直接跳过所有限流检查
								//log.Printf("路径特定限流规则设置为不限流，直接跳过所有限流检查")
								next.ServeHTTP(w, r)
								return
							} else {
								//log.Printf("应用数据库中的路径特定限流规则 - 路径: %s, 限制: %d/分钟", rule.PathPattern, rule.RequestsPerMinute)
							}
							break
						}
					}
				}
			}

			// 如果没有应用路径特定限流规则，则使用默认限流逻辑
			if !applyPathSpecificLimit {
				// 检查是否是API请求
				if strings.HasPrefix(r.URL.Path, "/api/") {
					limit = cfg.RateLimit.API.RequestsPerMinute
					window = time.Minute
					key = fmt.Sprintf("ratelimit:api:%s", ip)
					requestType = "API"
				} else {
					// 检查是否为静态文件请求（有具体扩展名的文件）
					pathExt := filepath.Ext(filePath)
					isStaticFile := pathExt != "" && pathExt != "/"

					if isStaticFile {
						// 静态文件请求：按具体资源路径进行限流
						limit = cfg.RateLimit.Static.RequestsPerMinute
						window = time.Minute
						key = fmt.Sprintf("ratelimit:static:%s:%s", ip, filePath)
						requestType = "静态文件"
						//log.Printf("静态文件限流检查 - IP: %s, 路径: %s", ip, filePath)
					} else {
						// 非静态文件请求（路由页面或非API接口）：仅按IP进行限流
						limit = cfg.RateLimit.API.RequestsPerMinute
						window = time.Minute
						key = fmt.Sprintf("ratelimit:ip:%s", ip)
						requestType = "页面路由"
						//log.Printf("IP限流检查 - IP: %s", ip)
					}
				}
			}

			// 添加调试信息
			/*log.Printf("调试信息 - applyPathSpecificLimit: %v, limit: %d, requestType: %s, key: %s",
			applyPathSpecificLimit, limit, requestType, key)*/

			// 如果是路径特定限流且限制为0（表示不限流），直接跳过所有限流检查
			if applyPathSpecificLimit && limit <= 0 {
				//log.Printf("路径特定限流规则设置为不限流，直接跳过所有限流检查")
				next.ServeHTTP(w, r)
				return
			} else {
				//log.Printf("准备调用CheckRateLimit - applyPathSpecificLimit: %v, limit: %d", applyPathSpecificLimit, limit)
			}

			//log.Printf("进入限流检测")
			// 检查速率限制
			exceeded, count, err := utils.CheckRateLimit(redisClient, ctx, key, limit, window)
			if err != nil {
				// 服务错误的情况
				utils.LogServiceError("限流检查失败: %v", err)
				// 如果Redis错误，允许请求继续
				next.ServeHTTP(w, r)
				return
			}

			// 记录限流检查结果
			/*log.Printf("限流检查结果 - IP: %s, 类型: %s, 当前计数: %d, 限制: %d, 超过限制: %v",
			ip, requestType, count, limit, exceeded)
			*/

			// 添加限流相关响应头
			w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", limit))
			w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", limit-count))

			// 如果超过限制，拒绝请求并封禁IP
			if exceeded {
				// 被封禁的情况
				utils.LogBan("IP封禁触发 - IP: %s, 原因: 请求过于频繁 (%d/%d)", ip, count, limit)
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte("请求过于频繁，请稍后再试"))

				// 如果启用了IP封禁
				if cfg.Security.EnableIPBan {
					reason := fmt.Sprintf("%s请求过于频繁 (%d/%d)", requestType, count, limit)

					// 确定封禁时长
					banDuration := cfg.Security.BanDurationMinutes
					if customBanDuration != nil {
						banDuration = *customBanDuration
					}

					// 同时在数据库和Redis中记录封禁
					if err := utils.BanIP(db, ip, reason, banDuration); err != nil {
						// 服务错误的情况
						utils.LogServiceError("数据库封禁IP失败: %v", err)
					}
					if err := utils.BanIPInRedis(redisClient, ctx, ip, time.Duration(banDuration)*time.Minute); err != nil {
						// 服务错误的情况
						utils.LogServiceError("Redis封禁IP失败: %v", err)
					}
					// 被封禁的情况
					utils.LogBan("IP已封禁 - IP: %s, 时长: %d分钟", ip, banDuration)
				}

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// PatternConfig 对应前端生成的 JSON 结构
type PatternConfig struct {
	Operator   string `json:"operator"`    // contains, prefix, suffix, equal, regex
	Value      string `json:"value"`       // 具体的关键词
	IgnoreCase bool   `json:"ignore_case"` // 是否忽略大小写
}

// BuildRe2Pattern 从 JSON 配置生成 Go RE2 正则表达式字符串
// 输入: `{"operator":"contains", "value":"test", "ignore_case":true}`
// 输出: `(?i)test` (自动处理转义)
func BuildRe2Pattern(jsonStr string) (string, error) {
	// 1. 尝试解析 JSON
	var config PatternConfig

	// 如果不是 JSON 格式（为了兼容旧数据），直接返回原字符串
	if !strings.HasPrefix(strings.TrimSpace(jsonStr), "{") {
		return jsonStr, nil
	}

	if err := json.Unmarshal([]byte(jsonStr), &config); err != nil {
		// 如果解析失败，说明可能本身就是普通字符串，或者非法 JSON
		// 这里根据需求，可以返回错误，也可以返回原字符串
		return "", fmt.Errorf("无效的规则配置 JSON: %v", err)
	}

	// 2. 基础部分构建
	var patternBuilder strings.Builder

	// 如果开启忽略大小写，且不是原生正则(原生正则需要用户自己写(?i))
	// 为了方便，我们统一在最前面加 (?i)，即便是原生正则也可以加
	if config.IgnoreCase {
		patternBuilder.WriteString("(?i)")
	}

	// 3. 根据操作符构建正则
	escapedValue := regexp.QuoteMeta(config.Value) // 核心：转义特殊字符，避免用户输入 1+1 变成正则的匹配逻辑

	switch config.Operator {
	case "contains":
		// 包含模式：不需要锚点，直接使用转义后的字符串
		// 结果示例: (?i)test
		patternBuilder.WriteString(escapedValue)

	case "prefix":
		// 前缀模式：开头加 ^
		// 结果示例: (?i)^test
		patternBuilder.WriteString("^" + escapedValue)

	case "suffix":
		// 后缀模式：结尾加 $
		// 结果示例: (?i)test$
		patternBuilder.WriteString(escapedValue + "$")

	case "equal":
		// 精确匹配：开头加 ^，结尾加 $
		// 结果示例: (?i)^test$
		patternBuilder.WriteString("^" + escapedValue + "$")

	case "regex":
		// 原生正则模式：不转义，直接使用用户输入的 Value
		// 注意：如果用户输入错误的正则，会在编译阶段报错
		patternBuilder.WriteString(config.Value)

	default:
		// 默认当做 contains 处理
		patternBuilder.WriteString(escapedValue)
	}

	return patternBuilder.String(), nil
}

// SecurityMiddleware 安全中间件，检查请求是否包含恶意内容
func SecurityMiddleware(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 获取客户端IP
			ip := utils.GetClientIP(r)
			// 检查IP是否在白名单中
			if utils.IsWhitelisted(db, ip) {
				next.ServeHTTP(w, r)
				return
			}

			ctx := context.Background()
			// 先检查数据库中的封禁记录（保证管理后台的封禁操作立即生效）
			if utils.IsIPBanned(db, ip) {
				// 将封禁记录同步到Redis以提高性能
				utils.SyncBanToRedis(db, redisClient, ctx, ip)
				// 被封禁的情况
				utils.LogBan("检测到IP封禁: IP=%s", ip)
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte("您的IP已被封禁"))
				return
			}

			// 数据库中没有的话，再检查Redis（作为优化）
			if utils.IsIPBannedInRedis(redisClient, ctx, ip) {
				// 如果Redis中有记录但数据库中没有，可能是数据库记录已过期但Redis缓存还在
				// 此时应该清除Redis中的记录
				utils.UnbanIPInRedis(redisClient, ctx, ip)
			}

			// 构建完整的请求URL（包括协议和域名）
			fullURL := r.URL.String()
			if r.URL.Scheme == "" {
				// 如果没有协议，根据请求是否为HTTPS来确定
				scheme := "http"
				if r.TLS != nil {
					scheme = "https"
				}
				fullURL = fmt.Sprintf("%s://%s%s", scheme, r.Host, fullURL)
			}

			// 静态文件路径不进行内容检查，只进行IP封禁检查
			// 移除查询参数后的路径
			path := r.URL.Path
			if queryIndex := strings.Index(path, "?"); queryIndex != -1 {
				path = path[:queryIndex]
			}

			// 检查是否是静态文件请求（通常有扩展名）或根路径
			isStaticFile := strings.Contains(path, ".") || path == "/"

			// 对于静态文件，直接通过，不进行内容检查
			if isStaticFile {
				//log.Printf("跳过静态文件的安全检查: %s", path)
				next.ServeHTTP(w, r)
				return
			}

			// 构建完整请求URL
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			fullURL = fmt.Sprintf("%s://%s%s", scheme, r.Host, r.URL.String())

			// 检查系统级排除路径配置
			// 直接从全局配置中获取，而不是每次都查询数据库
			systemExcludePaths := cfg.Security.WAFExcludePaths
			// 如果请求URL在系统级排除列表中，直接跳过所有WAF规则检查
			if utils.CheckExcludeURLs(systemExcludePaths, fullURL) {
				next.ServeHTTP(w, r)
				return
			}

			// 1. 检查传统封禁条件
			var conditions []models.BanCondition
			db.Find(&conditions)

			// 检查请求是否符合封禁条件 目前暂时没有用到
			for _, condition := range conditions {
				// 检查主机是否匹配
				if condition.Host != "" && condition.Host != r.Host {
					continue
				}

				// 检查路径模式
				if condition.PathPattern != "" {
					matched, err := regexp.MatchString(condition.PathPattern, r.URL.Path)
					if err == nil && matched {
						// 匹配到路径封禁条件
						utils.LogBan("检测到路径封禁条件匹配: IP=%s, 条件ID=%d, 主机=%s, 路径模式=%s, 请求路径=%s",
							ip, condition.ID, r.Host, condition.PathPattern, r.URL.Path)

						// 封禁IP
						if cfg.Security.EnableIPBan {
							reason := fmt.Sprintf("违反路径安全规则: %s", condition.PathPattern)
							banDuration := time.Duration(cfg.Security.BanDurationMinutes) * time.Minute
							// 同时在数据库和Redis中记录封禁
							utils.BanIP(db, ip, reason, cfg.Security.BanDurationMinutes)
							utils.BanIPInRedis(redisClient, ctx, ip, banDuration)
						}

						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte("请求包含不允许的内容"))
						return
					}
				}

				// 检查请求头模式
				if condition.HeaderPattern != "" {
					// 遍历所有请求头，检查是否匹配
					for key, values := range r.Header {
						for _, value := range values {
							headerContent := key + ": " + value
							matched, err := regexp.MatchString(condition.HeaderPattern, headerContent)
							if err == nil && matched {
								// 匹配到请求头封禁条件
								utils.LogBan("检测到请求头封禁条件匹配: IP=%s, 条件ID=%d, 主机=%s, 请求头模式=%s, 请求头内容=%s",
									ip, condition.ID, r.Host, condition.HeaderPattern, headerContent)

								// 封禁IP
								if cfg.Security.EnableIPBan {
									reason := fmt.Sprintf("违反请求头安全规则: %s", condition.HeaderPattern)
									banDuration := time.Duration(cfg.Security.BanDurationMinutes) * time.Minute
									// 同时在数据库和Redis中记录封禁
									utils.BanIP(db, ip, reason, cfg.Security.BanDurationMinutes)
									utils.BanIPInRedis(redisClient, ctx, ip, banDuration)
								}

								w.WriteHeader(http.StatusForbidden)
								w.Write([]byte("请求包含不允许的内容"))
								return
							}
						}
					}
				}

				// 检查请求体模式
				if condition.BodyPattern != "" {
					// 读取请求体
					body, err := io.ReadAll(r.Body)
					if err != nil {
						utils.LogServiceError("读取请求体失败: %v", err)
						// 继续检查其他条件
						continue
					}

					// 重置请求体，以便后续处理
					r.Body = io.NopCloser(bytes.NewBuffer(body))

					// 检查是否匹配请求体模式
					matched, err := regexp.MatchString(condition.BodyPattern, string(body))
					if err == nil && matched {
						// 匹配到请求体封禁条件
						utils.LogBan("检测到请求体封禁条件匹配: IP=%s, 条件ID=%d, 主机=%s, 请求体模式=%s",
							ip, condition.ID, r.Host, condition.BodyPattern)

						// 封禁IP
						if cfg.Security.EnableIPBan {
							reason := fmt.Sprintf("违反请求体安全规则: %s", condition.BodyPattern)
							banDuration := time.Duration(cfg.Security.BanDurationMinutes) * time.Minute
							// 同时在数据库和Redis中记录封禁
							utils.BanIP(db, ip, reason, cfg.Security.BanDurationMinutes)
							utils.BanIPInRedis(redisClient, ctx, ip, banDuration)
						}

						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte("请求包含不允许的内容"))
						return
					}
				}
			}

			// 2. 检查WAF规则（如果启用）
			// 直接从cfg对象中读取配置，这些配置在服务器启动时已经从数据库加载完成
			enableWafRules := cfg.Security.EnableWAFRules
			builtInRulesEnabled := cfg.Security.BuiltInRulesEnabled
			customRulesEnabled := cfg.Security.CustomRulesEnabled

			if enableWafRules {
				// 读取请求体（如果需要）
				reqBody := []byte{}
				if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
					var err error
					reqBody, err = io.ReadAll(r.Body)
					if err != nil {
						utils.LogServiceError("读取请求体失败: %v", err)
						// 继续检查其他规则
					} else {
						// 重置请求体，以便后续处理
						r.Body = io.NopCloser(bytes.NewBuffer(reqBody))
					}
				}

				// 获取启用的WAF规则（使用缓存）
				var rules []models.WafRule

				// 尝试从Redis缓存获取规则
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

				// 尝试从缓存获取规则
				cachedRules, err := redisClient.Get(ctx, cacheKey).Result()
				cacheHit := false
				if err == nil {
					// 缓存命中，解析规则
					if err := json.Unmarshal([]byte(cachedRules), &rules); err == nil {
						// 解析成功，使用缓存的规则
						cacheHit = true
					}
				}

				// 缓存未命中或解析失败，从数据库查询
				if !cacheHit {
					query := db.Where("is_enabled = ?", true)

					// 根据最新配置过滤规则类型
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
					// 两者都启用，不需要过滤条件

					query.Find(&rules)

					// 将规则缓存到Redis，过期时间5分钟
					rulesJSON, err := json.Marshal(rules)
					if err == nil {
						redisClient.Set(ctx, cacheKey, rulesJSON, 5*time.Minute)
					}
				}
				// CheckRules:  // 移除goto标签，直接执行后续代码

				// 检查请求是否匹配任何WAF规则
				for _, rule := range rules {
					// 检查该规则的排除URL
					if utils.CheckExcludeURLs(rule.ExcludePaths, fullURL) {
						//log.Printf("请求URL %s 在规则 %d 的排除列表中，跳过该规则检查", fullURL, rule.ID)
						continue
					}

					var match bool
					var err error
					var content string
					// ================= 新增代码开始 =================
					// 将 JSON 定义转换为 RE2 语法
					// 注意：为了性能，建议在保存规则到数据库时就转换好，或者在加载到内存/Redis缓存时转换
					// 如果在这里转换，每次请求都会解析 JSON，性能会有损耗。
					// 但为了演示逻辑，我们先写在这里。

					finalPattern, parseErr := BuildRe2Pattern(rule.Pattern)
					if parseErr != nil {
						// 如果解析出错，回退到使用原始 Pattern，或者记录错误并跳过
						finalPattern = rule.Pattern
					}
					// ================= 新增代码结束 =================

					switch rule.RuleType {
					case "path":
						content = r.URL.Path
						match, err = regexp.MatchString(finalPattern, content)
					case "header":
						// 检查所有请求头
						for key, values := range r.Header {
							for _, value := range values {
								headerContent := key + ": " + value
								match, err = regexp.MatchString(finalPattern, headerContent)
								if match && err == nil {
									content = headerContent
									break
								}
							}
							if match && err == nil {
								break
							}
						}
					case "body":
						content = string(reqBody)
						match, err = regexp.MatchString(finalPattern, content)
					case "param":
						// 检查查询参数

						params := r.URL.Query()
						for key, values := range params {
							for _, value := range values {
								paramContent := key + "=" + value
								match, err = regexp.MatchString(finalPattern, paramContent)
								if match && err == nil {
									content = paramContent
									break
								}
							}
							if match && err == nil {
								break
							}
						}
					}

					if err == nil && match {
						// 匹配到WAF规则
						utils.LogBan("检测到WAF规则匹配: IP=%s, 规则ID=%d, 规则名称=%s, 规则类型=%s, 内容=%s",
							ip, rule.ID, rule.Name, rule.RuleType, content)

						// 记录WAF请求日志
						requestId, err := utils.LogWafRequest(db, r, ip, rule, content, reqBody)
						if err != nil {
							utils.LogServiceError("记录WAF日志失败: %v", err)
							// 即使日志记录失败，也继续处理请求
						}

						// 根据默认动作处理
						switch cfg.Security.DefaultAction {
						case "block":
							// 封禁IP
							if cfg.Security.EnableIPBan {
								reason := fmt.Sprintf("违反WAF规则: %s (ID: %d)", rule.Name, rule.ID)
								banDuration := time.Duration(cfg.Security.BanDurationMinutes) * time.Minute
								// 同时在数据库和Redis中记录封禁
								utils.BanIP(db, ip, reason, cfg.Security.BanDurationMinutes)
								utils.BanIPInRedis(redisClient, ctx, ip, banDuration)
							}

							w.WriteHeader(http.StatusForbidden)
							w.Write([]byte("请求包含不允许的内容"))
							return
						case "page":
							// 返回拦截页面，带有requestId
							w.WriteHeader(http.StatusForbidden)
							// 从外部文件读取拦截页面内容
							// 获取当前文件的目录
							_, currentFile, _, _ := runtime.Caller(0)
							currentDir := filepath.Dir(currentFile)
							// 构建模板文件的绝对路径（从当前目录向上两级）
							templatePath := filepath.Join(currentDir, "..", "..", "baseStaticFiles", "blocked.html")
							templateContent, err := os.ReadFile(templatePath)
							if err != nil {
								// 如果读取文件失败，返回简单的错误信息
								http.Error(w, "请求被拦截", http.StatusForbidden)
								return
							}
							// 确保requestId不为空
							if requestId == "" {
								requestId = "unknown"
							}
							pageContent := strings.Replace(string(templateContent), "%s", requestId, -1)
							w.Write([]byte(pageContent))
							return
						default: // "log"或其他未识别的值
							// 仅记录日志，不拦截
							utils.LogServiceError("WAF规则日志: IP=%s, 规则ID=%d, 规则名称=%s, 规则类型=%s, 内容=%s, RequestID=%s",
								ip, rule.ID, rule.Name, rule.RuleType, content, requestId)
						}
					}
				}
			}

			// 如果没有匹配到任何封禁条件或WAF规则，通过请求
			next.ServeHTTP(w, r)
		})
	}
}

// CORSMiddleware CORS中间件
func CORSMiddleware(allowedOrigins []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		// 检查是否允许该来源
		allowed := false
		for _, allowedOrigin := range allowedOrigins {
			if allowedOrigin == "*" || allowedOrigin == origin {
				allowed = true
				break
			}
		}

		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		// 处理预检请求
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RequestLoggingMiddleware 请求日志中间件
func RequestLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 记录请求开始时间
		//startTime := time.Now()

		// 获取客户端IP
		//ip := utils.GetClientIP(r)

		// 记录请求信息
		//log.Printf("请求: %s %s %s User-Agent: %s", r.Method, r.URL.Path, ip, r.UserAgent())

		// 使用自定义响应写入器来记录响应状态
		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		// 处理请求
		next.ServeHTTP(rw, r)

		// 计算请求处理时间
		//duration := time.Since(startTime)

		// 记录响应信息
		//log.Printf("响应: %s %s %d %v", r.Method, r.URL.Path, rw.statusCode, duration)
	})
}

// responseWriter 自定义响应写入器，用于捕获响应状态码
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

// WriteHeader 重写WriteHeader方法以捕获状态码
func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}
