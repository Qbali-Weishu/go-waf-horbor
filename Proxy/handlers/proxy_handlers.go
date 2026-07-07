package handlers

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"waf-firewall/Common/config"
	"waf-firewall/Common/utils"

	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// ProxyHandlers 代理处理器结构体
type ProxyHandlers struct {
	Config      *config.Config
	DB          *gorm.DB
	RedisClient *redis.Client
	ProxyMap    map[string]*httputil.ReverseProxy
}

// NewProxyHandlers 创建新的代理处理器
func NewProxyHandlers(cfg *config.Config, db *gorm.DB, redisClient *redis.Client) *ProxyHandlers {
	// 初始化代理映射
	proxyMap := make(map[string]*httputil.ReverseProxy)

	// 为每个主机创建代理
	for host, hostConfig := range cfg.HostConfigs {
		targetURL := fmt.Sprintf("http://%s:%d", hostConfig.TargetIP, hostConfig.TargetPort)
		proxyURL, err := url.Parse(targetURL)
		if err != nil {
			utils.LogServiceError("解析目标URL失败 %s: %v", targetURL, err)
			continue
		}
		proxyMap[host] = createReverseProxy(proxyURL)
	}

	// 创建默认代理
	defaultTarget := fmt.Sprintf("http://%s:%d", cfg.DefaultTarget.IP, cfg.DefaultTarget.Port)
	defaultURL, err := url.Parse(defaultTarget)
	if err != nil {
		utils.LogServiceError("解析默认目标URL失败 %s: %v", defaultTarget, err)
	} else {
		proxyMap["default"] = createReverseProxy(defaultURL)
	}

	return &ProxyHandlers{
		Config:      cfg,
		DB:          db,
		RedisClient: redisClient,
		ProxyMap:    proxyMap,
	}
}

// createReverseProxy 创建反向代理
func createReverseProxy(target *url.URL) *httputil.ReverseProxy {
	// 创建一个标准的反向代理
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			// 保存原始请求头的副本
			originalHeader := make(http.Header)
			for key, values := range req.Header {
				originalHeader[key] = append([]string(nil), values...)
			}

			// 设置目标URL
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = target.Path + req.URL.Path
			req.URL.RawQuery = req.URL.RawQuery

			// 恢复原始请求头
			req.Header = originalHeader
			// 添加代理相关头
			req.Header.Set("X-Forwarded-Host", req.Host)
			req.Header.Set("X-Forwarded-Proto", req.URL.Scheme)
			req.Header.Set("X-Forwarded-For", req.RemoteAddr)
		},
		// 标准HTTP传输配置
		Transport: &http.Transport{
			TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:           100,
			IdleConnTimeout:        5 * 60 * time.Second,
			DisableCompression:     false,
			DisableKeepAlives:      false,
			ResponseHeaderTimeout:  15 * time.Minute, //30 * time.Second,
			ExpectContinueTimeout:  1 * time.Second,
			ReadBufferSize:         4096,
			WriteBufferSize:        4096,
			MaxResponseHeaderBytes: 1048576, // 1MB
			ForceAttemptHTTP2:      true,
		},

		// 标准响应处理，不进行SSE特殊处理
		ModifyResponse: func(resp *http.Response) error {
			// 只添加代理标识
			resp.Header.Set("X-Proxy-By", "Edge-WAF")
			return nil
		},

		// 自定义错误处理
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			utils.LogServiceError("代理错误: %v", err)
			w.WriteHeader(http.StatusBadGateway)
			w.Write([]byte("网关错误，请稍后重试"))
		},
	}

	return proxy
}

// HandleRequest 处理代理请求
func HandleRequest(w http.ResponseWriter, r *http.Request) {
	// 从配置中获取目标服务器URL
	targetURL, err := url.Parse(fmt.Sprintf("http://localhost:3013"))
	if err != nil {
		utils.LogServiceError("解析目标URL失败: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("内部服务器错误"))
		return
	}

	// 创建反向代理
	proxy := createReverseProxy(targetURL)

	// 直接使用标准响应处理
	proxy.ServeHTTP(w, r)
}

// HandleRequest 主请求处理函数
func (h *ProxyHandlers) HandleRequest(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	// 移除端口号
	if colonIndex := strings.LastIndex(host, ":"); colonIndex != -1 {
		host = host[:colonIndex]
	}

	// 如果主机不在配置中，检查X-Forwarded-Host头
	if _, exists := h.Config.HostConfigs[host]; !exists {
		forwardedHost := r.Header.Get("X-Forwarded-Host")
		if forwardedHost != "" {
			if colonIndex := strings.LastIndex(forwardedHost, ":"); colonIndex != -1 {
				forwardedHost = forwardedHost[:colonIndex]
			}
			if _, exists := h.Config.HostConfigs[forwardedHost]; exists {
				host = forwardedHost
			}
		}
	}
	//log.Printf("逻辑请求")

	// 获取主机配置
	hostConfig, exists := h.Config.HostConfigs[host]

	// 1. 检查特定文件维护标志（优先级高于路径限流）
	if exists && len(hostConfig.MaintenanceFiles) > 0 {
		// 获取请求的文件路径并移除查询参数
		filePath := r.URL.Path
		if queryIndex := strings.Index(filePath, "?"); queryIndex != -1 {
			filePath = filePath[:queryIndex]
		}

		// 检查请求路径是否在维护文件列表中
		for _, maintenanceFile := range hostConfig.MaintenanceFiles {
			// 处理通配符格式：xxx/yyy/* 表示xxx/yyy/文件夹下的所有文件
			if strings.HasSuffix(maintenanceFile, "/*") {
				// 获取通配符前面的路径前缀
				prefix := maintenanceFile[:len(maintenanceFile)-2]
				// 检查路径是否以该前缀开头
				if filePath == prefix || strings.HasPrefix(filePath, prefix+"/") {
					// 重定向到downloadPending.html
					pendingPath := h.getMaintenanceFilePath(host, "downloadPending.html")
					if _, err := os.Stat(pendingPath); err == nil {
						http.ServeFile(w, r, pendingPath)
						return
					}
					// 如果维护页面不存在，直接响应系统维护中文字
					w.Write([]byte("系统维护中"))
					return
				}
			} else {
				// 普通文件路径匹配
				if filePath == maintenanceFile || strings.HasPrefix(filePath, maintenanceFile+"/") {
					// 重定向到downloadPending.html
					pendingPath := h.getMaintenanceFilePath(host, "downloadPending.html")
					if _, err := os.Stat(pendingPath); err == nil {
						http.ServeFile(w, r, pendingPath)
						return
					}
					// 如果维护页面不存在，直接响应系统维护中文字
					w.Write([]byte("系统维护中"))
					return
				}
			}
		}
	}

	// 2. 检查维护标志（全局维护或页面维护）
	if exists {
		// 检查是否为全局维护
		if hostConfig.MaintenanceMode {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				// API请求直接响应500
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte("系统维护"))
				return
			} else {
				// 全局维护模式，直接转入pending.html
				pendingPath := h.getMaintenanceFilePath(host, "pending.html")
				if _, err := os.Stat(pendingPath); err == nil {
					http.ServeFile(w, r, pendingPath)
					return
				}
				// 如果维护页面不存在，直接响应系统维护中文字
				w.Write([]byte("系统维护中"))
				return
			}
		} else if hostConfig.PageMaintenanceMode {
			// 页面维护模式：
			// - API请求直接响应维护信息
			// - 静态资源请求跳过页面维护检查
			// - 页面路由请求检查路由和请求参数
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte("系统维护"))
				return
			} else {
				// 检查是否为静态资源
				// 简化判断：如果路径中包含点号(.)且点号后面有内容，则认为是静态资源
				isStaticResource := false

				// 获取路径的最后一个部分（不包含查询参数）
				pathPart := r.URL.Path
				if queryIndex := strings.Index(pathPart, "?"); queryIndex != -1 {
					pathPart = pathPart[:queryIndex]
				}
				if lastSlashIndex := strings.LastIndex(pathPart, "/"); lastSlashIndex != -1 {
					pathPart = pathPart[lastSlashIndex+1:]
				}

				// 判断最后一部分是否包含点号且点号后面有内容
				if dotIndex := strings.LastIndex(pathPart, "."); dotIndex != -1 && dotIndex < len(pathPart)-1 {
					// 排除一些特殊情况，比如IP地址或API路径中包含的点号
					// 检查是否为API路径（通常以/api/开头）
					isAPI := strings.HasPrefix(r.URL.Path, "/api/")
					// 检查是否为IP地址格式（如192.168.1.1）
					isIP := net.ParseIP(pathPart) != nil

					// 如果不是API路径且不是IP地址，则认为是静态资源
					if !isAPI && !isIP {
						isStaticResource = true
					}
				}

				// 静态资源跳过页面维护检查
				if isStaticResource {
					//log.Printf("静态资源请求%s，跳过页面维护检查", r.URL.Path)
					// 继续处理静态资源请求
				} else {
					// 页面路由请求，检查路由和请求参数
					requestPath := r.URL.Path
					////log.Printf("系统处于页面维护下:%s", requestPath)
					if queryIndex := strings.Index(requestPath, "?"); queryIndex != -1 {
						requestPath = requestPath[:queryIndex]
					}

					// 1. 检查路径是否在无需维护的页面列表中
					skipMaintenance := false
					for _, excludePath := range hostConfig.MaintenanceExcludePaths {
						// 特殊处理空字符串路径：只有当请求路径完全为空时才匹配
						if excludePath == "" {
							if requestPath == "" {
								skipMaintenance = true
								break
							}
						} else {
							// 其他非空路径保持原有的判断逻辑
							if requestPath == excludePath || strings.HasPrefix(requestPath, excludePath+"/") {
								skipMaintenance = true
								break
							}
						}
					}

					// 2. 如果路径不在无需维护列表中，检查是否有特殊请求参数
					if !skipMaintenance {
						for _, param := range hostConfig.MaintenanceSkipParams {
							if r.URL.Query().Get(param) != "" {
								skipMaintenance = true
								break
							}
						}
					}

					// 3. 如果没有跳过参数，才返回pending页面
					if !skipMaintenance {
						pendingPath := h.getMaintenanceFilePath(host, "pending.html")
						if _, err := os.Stat(pendingPath); err == nil {
							http.ServeFile(w, r, pendingPath)
							return
						}
						// 如果维护页面不存在，直接响应系统维护中文字
						w.Write([]byte("系统维护中"))
						return
					}
					// 有跳过参数或路径在无需维护列表中，继续请求
				}
			}
		}
	}

	// 判断请求类型
	if strings.HasPrefix(r.URL.Path, "/api/") {
		// API请求处理
		h.handleAPIRequest(w, r, host)
	} else {
		// 静态文件处理
		h.handleStaticFileRequest(w, r, host)
	}
}

// getMaintenanceFilePath 获取维护页面的路径
func (h *ProxyHandlers) getMaintenanceFilePath(host, fileName string) string {
	// 根据时间选择不同版本的pending页面
	if fileName == "pending.html" {
		if isNightTime() {
			fileName = "pending_dark.html"
		} else {
			fileName = "pending_light.html"
		}
	}

	// 首先尝试在host特定目录中查找
	// 处理以www.开头的host，去除www.前缀
	folderHost := host
	if strings.HasPrefix(folderHost, "www.") {
		folderHost = folderHost[4:]
	}

	// 确定静态文件目录
	staticDir := fmt.Sprintf("resources/%s/build", folderHost)

	// 检查配置中是否有自定义静态目录
	if hostConfig, exists := h.Config.HostConfigs[host]; exists && hostConfig.StaticDir != "" {
		staticDir = hostConfig.StaticDir
	}

	// 构建维护页面的完整路径
	fullPath := filepath.Join(staticDir, fileName)
	if _, err := os.Stat(fullPath); err == nil {
		return fullPath
	}

	// 如果在host特定目录中找不到，尝试在baseStaticFiles目录中查找
	basePath := filepath.Join("baseStaticFiles", fileName)
	if _, err := os.Stat(basePath); err == nil {
		return basePath
	}

	// 如果都找不到，返回原始路径
	return fullPath
}

// handleAPIRequest 处理API请求
func (h *ProxyHandlers) handleAPIRequest(w http.ResponseWriter, r *http.Request, host string) {
	// 获取对应的配置
	hostConfig, exists := h.Config.HostConfigs[host]
	if !exists {
		hostConfig = config.HostConfig{
			TargetIP:   h.Config.DefaultTarget.IP,
			TargetPort: h.Config.DefaultTarget.Port,
		}
	}

	if exists && hostConfig.IsAdminHost {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("接口未实现"))
		return
	}

	// 构建目标URL
	targetURLStr := fmt.Sprintf("http://%s:%d", hostConfig.TargetIP, hostConfig.TargetPort)
	targetURL, err := url.Parse(targetURLStr)
	if err != nil {
		utils.LogServiceError("解析目标URL失败 %s: %v", targetURLStr, err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// 动态创建（或复用）反向代理
	proxy := createReverseProxy(targetURL)

	// 直接使用标准响应处理
	proxy.ServeHTTP(w, r)
}

// handleStaticFileRequest 处理静态文件请求
func (h *ProxyHandlers) handleStaticFileRequest(w http.ResponseWriter, r *http.Request, host string) {
	////log.Printf("处理静态请求: %s %s 主机: %s", r.Method, r.URL.Path, host) // 注释掉正常静态请求日志

	// 获取客户端IP
	// ip := utils.GetClientIP(r) // 注释掉
	// log.Printf("静态请求客户端IP: %s", ip) // 注释掉

	// 获取请求的文件路径并移除查询参数
	filePath := r.URL.Path
	if queryIndex := strings.Index(filePath, "?"); queryIndex != -1 {
		filePath = filePath[:queryIndex]
	}

	// 设置缓存头
	h.setCacheHeaders(w, filePath)

	// 处理以www.开头的host，去除www.前缀
	folderHost := host
	if strings.HasPrefix(folderHost, "www.") {
		folderHost = folderHost[4:]
		// log.Printf("检测到www.前缀，已去除: %s -> %s", host, folderHost) // 注释掉
	}

	// 确定静态文件目录
	staticDir := fmt.Sprintf("resources/%s/build", folderHost)

	// 检查配置中是否有自定义静态目录
	if hostConfig, exists := h.Config.HostConfigs[host]; exists && hostConfig.StaticDir != "" {
		staticDir = hostConfig.StaticDir
		//log.Printf("使用配置的静态目录: %s", staticDir)
	} else {
		//log.Printf("使用默认静态目录: %s", staticDir)
	}

	// 标准化文件路径，确保处理根路径和相对路径
	normalizedPath := filePath
	if normalizedPath == "" || normalizedPath == "/" {
		normalizedPath = "/index.html"
	}

	// 构建完整的文件路径
	fullPath := filepath.Join(staticDir, strings.TrimPrefix(normalizedPath, "/"))
	// log.Printf("构建的完整文件路径: %s", fullPath) // 注释掉

	// 检查文件是否存在
	if _, err := os.Stat(fullPath); err == nil {
		// 文件存在，直接提供文件
		//log.Printf("文件存在，提供文件: %s", fullPath)
		http.ServeFile(w, r, fullPath)
	} else {
		// 记录文件不存在的错误
		//log.Printf("文件不存在: %s, 错误: %v", fullPath, err)

		// 检查请求是否指向特定文件（包含扩展名）
		pathExt := filepath.Ext(normalizedPath)
		isSpecificFile := pathExt != "" && pathExt != "/"

		// 如果是特定文件请求，且文件不存在，则直接返回404
		if isSpecificFile {
			// 找不到资源的情况（404）
			utils.Log404("特定文件请求不存在: %s, 路径: %s", normalizedPath, fullPath)
			// 尝试返回全局404页面，根据时间选择不同版本
			var notFoundPath string
			if isNightTime() {
				notFoundPath = filepath.Join("resources", "404_dark.html")
				// 如果深色版本不存在，尝试使用基础深色版本
				if _, err := os.Stat(notFoundPath); os.IsNotExist(err) {
					notFoundPath = filepath.Join("baseStaticFiles", "404_dark.html")
				}
			} else {
				notFoundPath = filepath.Join("resources", "404_light.html")
				// 如果浅色版本不存在，尝试使用基础浅色版本
				if _, err := os.Stat(notFoundPath); os.IsNotExist(err) {
					notFoundPath = filepath.Join("resources", "404.html")
				}
			}

			if _, err := os.Stat(notFoundPath); err == nil {
				w.WriteHeader(http.StatusNotFound)
				http.ServeFile(w, r, notFoundPath)
			} else {
				// 如果404页面也不存在，返回默认404响应
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte("页面不存在 (404 Not Found)"))
			}
			return
		}

		// 对于非特定文件请求（可能是SPA路由）或根路径，尝试返回index.html
		indexPath := filepath.Join(staticDir, "index.html")
		if _, err := os.Stat(indexPath); err == nil {
			//log.Printf("提供index.html: %s", indexPath)
			http.ServeFile(w, r, indexPath)
		} else {
			//log.Printf("index.html不存在: %s, 错误: %v", indexPath, err)
			// 尝试返回全局404页面，根据时间选择不同版本
			var notFoundPath string
			if isNightTime() {
				notFoundPath = filepath.Join("resources", "404_dark.html")
				// 如果深色版本不存在，尝试使用基础深色版本
				if _, err := os.Stat(notFoundPath); os.IsNotExist(err) {
					notFoundPath = filepath.Join("baseStaticFiles", "404_dark.html")
				}
			} else {
				notFoundPath = filepath.Join("resources", "404_light.html")
				// 如果浅色版本不存在，尝试使用基础浅色版本
				if _, err := os.Stat(notFoundPath); os.IsNotExist(err) {
					notFoundPath = filepath.Join("resources", "404.html")
				}
			}

			if _, err := os.Stat(notFoundPath); err == nil {
				w.WriteHeader(http.StatusNotFound)
				http.ServeFile(w, r, notFoundPath)
			} else {
				// 如果404页面也不存在，返回默认404响应
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte("页面不存在 (404 Not Found)"))
			}
		}
	}
}

// isNightTime 判断当前时间是否是黑夜时间（晚7点至早上8点）
func isNightTime() bool {
	now := time.Now()
	hour := now.Hour()
	return hour >= 19 || hour < 8
}

// setCacheHeaders 设置缓存响应头
func (h *ProxyHandlers) setCacheHeaders(w http.ResponseWriter, filePath string) {
	// 检查是否是HTML文件
	pathExt := filepath.Ext(filePath)
	if strings.ToLower(pathExt) == ".html" {
		// 对于HTML文件，设置永远不缓存
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
	} else {
		// 对于其他文件，使用配置的缓存时长
		duration := time.Duration(h.Config.StaticFiles.CacheDurationMinutes) * time.Minute
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(duration.Seconds())))
		w.Header().Set("Expires", time.Now().Add(duration).Format(http.TimeFormat))
	}
}

// checkRateLimit 检查速率限制（保留此方法但不使用，以防其他地方调用）
func (h *ProxyHandlers) checkRateLimit(r *http.Request) (bool, int, error) {
	ctx := context.Background()
	ip := utils.GetClientIP(r)
	var key string
	var limit int

	// 获取请求路径并移除查询参数
	filePath := r.URL.Path
	if queryIndex := strings.Index(filePath, "?"); queryIndex != -1 {
		filePath = filePath[:queryIndex]
	}

	// 检查是否为静态文件请求（有具体扩展名的文件）
	pathExt := filepath.Ext(filePath)
	isStaticFile := pathExt != "" && pathExt != "/"

	if isStaticFile {
		// 类型一：静态文件请求（如 .html、.js、.css 等），按具体资源路径进行限流
		key = fmt.Sprintf("rate_limit:static:%s:%s", ip, filePath)
		limit = h.Config.RateLimit.Static.RequestsPerMinute
		//log.Printf("静态文件限流检查 - IP: %s, 路径: %s", ip, filePath)
	} else {
		// 类型二：非静态文件请求（路由页面或API接口，如 /aaa/ccc、/api/users 等），仅按IP进行限流
		key = fmt.Sprintf("rate_limit:ip:%s", ip)
		limit = h.Config.RateLimit.API.RequestsPerMinute
		//log.Printf("IP限流检查 - IP: %s", ip)
	}
	// 检查速率限制
	return utils.CheckRateLimit(h.RedisClient, ctx, key, limit, time.Minute)
}

// APIMiddleware API请求中间件，处理API路由
func (h *ProxyHandlers) APIMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 调用下一个处理器，确保前面的中间件逻辑都能执行
		next.ServeHTTP(w, r)
	})
}
