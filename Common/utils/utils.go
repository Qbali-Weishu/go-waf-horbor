package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"waf-firewall/Common/models"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// ProxyControlFunctions 定义Proxy服务控制函数类型
type ProxyControlFunctions struct {
	StopFunc    func() error
	StartFunc   func() error
	RestartFunc func() error
}

// GlobalProxyControlFunctions 全局Proxy控制函数实例
var GlobalProxyControlFunctions *ProxyControlFunctions

// SetProxyControlFunctions 设置全局Proxy控制函数
func SetProxyControlFunctions(stopFunc func() error, startFunc func() error, restartFunc func() error) {
	GlobalProxyControlFunctions = &ProxyControlFunctions{
		StopFunc:    stopFunc,
		StartFunc:   startFunc,
		RestartFunc: restartFunc,
	}
}

// 彩色日志相关常量
const (
	Reset     = "\033[0m"
	Red       = "\033[31m"
	Green     = "\033[32m"
	Yellow    = "\033[33m"
	Blue      = "\033[34m"
	Magenta   = "\033[35m"
	Cyan      = "\033[36m"
	White     = "\033[37m"
	RedBg     = "\033[41m"
	GreenBg   = "\033[42m"
	YellowBg  = "\033[43m"
	BlueBg    = "\033[44m"
	MagentaBg = "\033[45m"
	CyanBg    = "\033[46m"
	WhiteBg   = "\033[47m"
	Bold      = "\033[1m"
)

// LogInfo 彩色Info日志
func LogInfo(format string, args ...interface{}) {
	log.Printf("%s[INFO]%s %s", Green, Reset, fmt.Sprintf(format, args...))
}

// LogWarn 彩色Warn日志
func LogWarn(format string, args ...interface{}) {
	log.Printf("%s[WARN]%s %s", Yellow, Reset, fmt.Sprintf(format, args...))
}

// LogError 彩色Error日志
func LogError(format string, args ...interface{}) {
	log.Printf("%s[ERROR]%s %s", Red, Reset, fmt.Sprintf(format, args...))
}

// LogFatal 彩色Fatal日志
func LogFatal(format string, args ...interface{}) {
	log.Printf("%s[FATAL]%s %s", RedBg, Reset, fmt.Sprintf(format, args...))
	panic(fmt.Sprintf(format, args...))
}

// LogBan 彩色Ban日志
func LogBan(format string, args ...interface{}) {
	log.Printf("%s[BAN]%s %s", Red, Reset, fmt.Sprintf(format, args...))
}

// Log404 彩色404日志
func Log404(format string, args ...interface{}) {
	log.Printf("%s[404]%s %s", Yellow, Reset, fmt.Sprintf(format, args...))
}

// LogHostMismatch 彩色Host不匹配日志
func LogHostMismatch(format string, args ...interface{}) {
	log.Printf("%s[HOST_MISMATCH]%s %s", Magenta, Reset, fmt.Sprintf(format, args...))
}

// LogServiceError 彩色服务错误日志
func LogServiceError(format string, args ...interface{}) {
	log.Printf("%s[SERVICE_ERROR]%s %s", Red, Reset, fmt.Sprintf(format, args...))
}

// IsAdminHost 检查请求是否来自管理主机列表
func IsAdminHost(r *http.Request, adminHosts []string) bool {
	// 检查请求主机是否匹配管理主机列表中的任何一个
	host := r.Host
	// 移除可能的端口号
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}
	// 遍历管理主机列表
	for _, adminHost := range adminHosts {
		if host == adminHost {
			return true
		}
	}
	return false
}

// isWhitelisted 检查IP是否在白名单中
func IsWhitelisted(db *gorm.DB, ip string) bool {
	var count int64
	db.Model(&models.Whitelist{}).Where("ip = ?", ip).Count(&count)
	return count > 0
}

// getClientIP 获取客户端真实IP
func GetClientIP(r *http.Request) string {
	// 首先检查X-Forwarded-For头
	if xForwardedFor := r.Header.Get("X-Forwarded-For"); xForwardedFor != "" {
		// X-Forwarded-For可能包含多个IP，取第一个
		ips := strings.Split(xForwardedFor, ",")
		return strings.TrimSpace(ips[0])
	}
	// 检查X-Real-IP头
	if xRealIP := r.Header.Get("X-Real-IP"); xRealIP != "" {
		return xRealIP
	}
	// 从RemoteAddr获取IP
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// isIPBanned 检查IP是否被封禁
func IsIPBanned(db *gorm.DB, ip string) bool {
	var count int64
	now := time.Now()
	db.Model(&models.BannedIP{}).Where("ip = ? AND expires_at > ?", ip, now).Count(&count)
	return count > 0
}

// banIP 封禁指定IP
func BanIP(db *gorm.DB, ip string, reason string, durationMinutes int) error {
	bannedAt := time.Now()
	expiresAt := bannedAt.Add(time.Duration(durationMinutes) * time.Minute)

	// 检查是否已存在该IP的封禁记录
	var existingBan models.BannedIP
	result := db.Where("ip = ?", ip).First(&existingBan)
	if result.Error == nil {
		// 更新现有记录
		existingBan.Reason = reason
		existingBan.BannedAt = bannedAt
		existingBan.ExpiresAt = expiresAt
		return db.Save(&existingBan).Error
	}

	// 创建新的封禁记录
	newBan := models.BannedIP{
		IP:        ip,
		Reason:    reason,
		BannedAt:  bannedAt,
		ExpiresAt: expiresAt,
	}

	return db.Create(&newBan).Error
}

// CleanExpiredBans 清理过期的封禁记录
func CleanExpiredBans(db *gorm.DB) error {
	return db.Where("expires_at <= ?", time.Now()).Delete(&models.BannedIP{}).Error
}

// CheckRateLimit 检查速率限制
// CheckRateLimit 检查速率限制
func CheckRateLimit(redisClient *redis.Client, ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	// 如果limit <= 0，表示不限流
	//log.Printf("不限流检查 - 进入 %d", limit)
	if limit <= 0 {
		//log.Printf("不限流检查 - 键: %s, 限制: %d (不限流)", key, limit)
		return false, 0, nil
	}

	// 使用Redis的滑动窗口实现限流
	now := time.Now().UnixNano() / int64(time.Millisecond)
	windowStart := now - int64(window/time.Millisecond)

	pipe := redisClient.Pipeline()
	pipe.ZRemRangeByScore(ctx, key, "0", fmt.Sprintf("%d", windowStart))
	pipe.ZAdd(ctx, key, redis.Z{Score: float64(now), Member: now})
	pipe.ZCard(ctx, key)
	pipe.Expire(ctx, key, window*2)
	results, err := pipe.Exec(ctx)
	if err != nil {
		log.Printf("Redis执行命令失败: %v", err)
		return false, 0, err
	}

	// 获取当前窗口内的请求数
	countCmd := results[2].(*redis.IntCmd)
	count, err := countCmd.Result()
	if err != nil {
		log.Printf("获取请求计数失败: %v", err)
		return false, 0, err
	}
	//log.Printf("限流检查 - 键: %s, 当前计数: %d, 限制: %d", key, count, limit)
	// 检查是否超过限制
	exceeded := int(count) > limit
	return exceeded, int(count), nil
}

// BanIPInRedis 在Redis中封禁IP
func BanIPInRedis(redisClient *redis.Client, ctx context.Context, ip string, duration time.Duration) error {
	key := fmt.Sprintf("ban:ip:%s", ip)
	return redisClient.Set(ctx, key, "1", duration).Err()
}

// IsIPBannedInRedis 检查Redis中IP是否被封禁
func IsIPBannedInRedis(redisClient *redis.Client, ctx context.Context, ip string) bool {
	key := fmt.Sprintf("ban:ip:%s", ip)
	result := redisClient.Exists(ctx, key)
	return result.Val() > 0
}

// SyncBanToRedis 将数据库中的封禁记录同步到Redis
func SyncBanToRedis(db *gorm.DB, redisClient *redis.Client, ctx context.Context, ip string) error {
	var bannedIP models.BannedIP
	result := db.Where("ip = ? AND expires_at > ?", ip, time.Now()).First(&bannedIP)
	if result.Error != nil {
		return result.Error
	}

	// 计算剩余封禁时间
	remainingTime := time.Until(bannedIP.ExpiresAt)
	if remainingTime < 0 {
		remainingTime = 0
	}

	return BanIPInRedis(redisClient, ctx, ip, remainingTime)
}

// UnbanIPInRedis 解除Redis中的IP封禁
func UnbanIPInRedis(redisClient *redis.Client, ctx context.Context, ip string) error {
	key := fmt.Sprintf("ban:ip:%s", ip)
	return redisClient.Del(ctx, key).Err()
}

// GetRequestHeaders 将请求头转换为JSON字符串
func GetRequestHeaders(r *http.Request) string {
	headers := make(map[string]string)
	for key, values := range r.Header {
		headers[key] = strings.Join(values, ", ")
	}

	jsonHeaders, err := json.Marshal(headers)
	if err != nil {
		log.Printf("转换请求头为JSON失败: %v", err)
		return "{}"
	}

	return string(jsonHeaders)
}

// MatchURLPattern 检查完整URL是否匹配模式
// 支持通配符 *，如 https://stage.ops-gw.internal/api/* 匹配 https://stage.ops-gw.internal/api/user
// 如果模式只有路径部分（没有协议和域名），则只匹配路径部分
func matchURLPattern(requestURL, pattern string) bool {
	// 解析请求URL
	reqURL, err := url.Parse(requestURL)
	if err != nil {
		log.Printf("解析请求URL失败: %v", err)
		return false
	}

	// 检查模式是否包含协议和域名
	if strings.Contains(pattern, "://") {
		// 完整URL模式匹配
		patternURL, err := url.Parse(pattern)
		if err != nil {
			return false
		}

		// 检查协议是否匹配
		if patternURL.Scheme != "" && reqURL.Scheme != patternURL.Scheme {
			return false
		}

		// 检查域名是否匹配
		if patternURL.Host != "" && reqURL.Host != patternURL.Host {
			return false
		}

		// 检查路径是否匹配（支持URL通配符）
		return matchURLPath(patternURL.Path, reqURL.Path)
	} else {
		// 只有路径部分的模式匹配
		return matchURLPath(pattern, reqURL.Path)
	}
}

// matchURLPath 实现URL路径的通配符匹配
// 支持的通配符：
// - *：匹配任意数量的字符，但不跨越路径分隔符
// - **：匹配任意数量的字符，包括路径分隔符

func matchURLPath(pattern, path string) bool {
	// ---------------------------------------------------------
	// 1. 预处理：如果 path 是完整 URL，提取路径部分
	// ---------------------------------------------------------
	if strings.Contains(path, "://") {
		u, err := url.Parse(path)
		if err == nil {
			path = u.Path
		}
	}

	// ---------------------------------------------------------
	// 2. 规范化：移除末尾斜杠 (保持一致性)
	// ---------------------------------------------------------
	// 注意：我们只移除 Path 的末尾斜杠，Pattern 如果以 * 结尾通常不需要移除
	if len(path) > 1 && strings.HasSuffix(path, "/") {
		path = strings.TrimSuffix(path, "/")
	}
	// 对 Pattern 只有在不是以 * 结尾时才建议移除斜杠，
	// 但为了保险起见，如果 Pattern 是 /api/ 这种，移除后变 /api 比较好匹配
	if len(pattern) > 1 && strings.HasSuffix(pattern, "/") {
		pattern = strings.TrimSuffix(pattern, "/")
	}

	// ---------------------------------------------------------
	// 3. 特殊情况快速返回
	// ---------------------------------------------------------
	if pattern == "*" {
		return true
	}
	if pattern == path {
		return true
	}

	// ---------------------------------------------------------
	// 4. 构建正则
	// ---------------------------------------------------------
	// 使用占位符，防止转义混淆
	const wildcardPlaceholder = "___WILDCARD___"

	// 将 * 替换为占位符
	// 注意：这里我们不再区分 * 和 **，统一视为“匹配任意字符（包括斜杠）”
	// 这样 /api/* 就能匹配 /api/public/getversion
	regexStr := strings.ReplaceAll(pattern, "*", wildcardPlaceholder)

	// 对剩余部分进行正则转义 (安全转义 / . ? 等字符)
	regexStr = regexp.QuoteMeta(regexStr)

	// 【关键修改点】：将占位符替换为 .*
	// .* 表示匹配任意数量的任意字符（包括 /）
	regexStr = strings.ReplaceAll(regexStr, wildcardPlaceholder, ".*")

	// 添加边界匹配，确保是全路径匹配
	regexStr = "^" + regexStr + "$"

	// ---------------------------------------------------------
	// 5. 执行匹配
	// ---------------------------------------------------------
	matched, err := regexp.MatchString(regexStr, path)
	if err != nil {
		log.Printf("正则编译错误: %v", err)
		return false
	}

	// 调试日志（生产环境可关闭）
	// log.Printf("Pattern: %s | Path: %s | Regex: %s | Result: %t", pattern, path, regexStr, matched)

	return matched
}

// CheckExcludeURLs 检查请求URL是否应该被排除在WAF规则之外
// excludeURLsJSON是JSON格式的排除URL列表字符串
// requestURL是当前请求的完整URL（包含协议和域名）
func CheckExcludeURLs(excludeURLsJSON, requestURL string) bool {
	if excludeURLsJSON == "" {
		return false
	}
	var excludeURLs []string
	if err := json.Unmarshal([]byte(excludeURLsJSON), &excludeURLs); err != nil {
		//log.Printf("解析排除URL失败: %v", err)
		return false
	}

	for _, pattern := range excludeURLs {
		if matchURLPattern(requestURL, pattern) {
			return true
		}
	}

	return false
}

// LogWafRequest 记录WAF请求日志到数据库
// 支持计数功能：如果相同请求已存在，计数加1
// 返回日志记录的UUID
func LogWafRequest(db *gorm.DB, r *http.Request, ip string, rule models.WafRule, matchedContent string, reqBody []byte) (string, error) {
	// 构建日志记录
	logEntry := models.WafLog{
		IP:             ip,
		Method:         r.Method,
		URL:            r.URL.String(),
		Headers:        GetRequestHeaders(r),
		RequestBody:    string(reqBody),
		RuleID:         rule.ID,
		RuleName:       rule.Name,
		RuleType:       rule.RuleType,
		MatchedContent: matchedContent,
	}

	// 尝试查找相同的日志记录（基于IP、方法、URL、规则ID和匹配内容）
	var existingLog models.WafLog
	result := db.Where(
		"ip = ? AND method = ? AND url = ? AND rule_id = ? AND matched_content = ?",
		ip, r.Method, r.URL.String(), rule.ID, matchedContent,
	).First(&existingLog)

	var logUUID string
	if result.Error == nil {
		// 记录已存在，更新计数
		existingLog.Count++
		existingLog.UpdatedAt = time.Now()
		if err := db.Save(&existingLog).Error; err != nil {
			//log.Printf("更新WAF日志计数失败: %v", err)
			return "", err
		}
		logUUID = existingLog.UUID
	} else {
		// 创建新记录
		if err := db.Create(&logEntry).Error; err != nil {
			//log.Printf("创建WAF日志记录失败: %v", err)
			return "", err
		}
		logUUID = logEntry.UUID
	}

	// 在时间戳表中创建新记录
	timestampEntry := models.WafLogTimestamp{
		LogUUID:   logUUID,
		Timestamp: time.Now(),
	}

	if err := db.Create(&timestampEntry).Error; err != nil {
		//log.Printf("创建WAF日志时间戳记录失败: %v", err)
		return logUUID, err
	}
	//log.Printf("创建WAF日志 %s", logUUID)
	return logUUID, nil
}
