package middleware

import (
	"net/http"

	"waf-firewall/Common/utils"
)

// AdminAuthMiddleware 管理接口认证中间件
func AdminAuthMiddleware(adminHosts []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 检查请求是否来自管理主机列表中的任何一个
		if !utils.IsAdminHost(r, adminHosts) {
			http.Error(w, "禁止访问管理接口", http.StatusForbidden)
			return
		}

		// 继续处理请求
		next.ServeHTTP(w, r)
	})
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

		// 继续处理请求
		next.ServeHTTP(w, r)
	})
}

// SecurityHeadersMiddleware 添加安全响应头中间件
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 添加安全响应头
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")

		// 继续处理请求
		next.ServeHTTP(w, r)
	})
}

// AdminLoggingMiddleware 管理接口日志中间件
func AdminLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 记录管理接口访问
		// clientIP := utils.GetClientIP(r)
		// 这里可以添加日志记录逻辑
		// log.Printf("管理接口访问: %s %s from %s", r.Method, r.URL.Path, clientIP)

		// 继续处理请求
		next.ServeHTTP(w, r)
	})
}
