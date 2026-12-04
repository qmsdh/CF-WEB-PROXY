# CF-WEB-PROXY

> 基于 **Cloudflare Pages (`_worker.js`)** 的单文件全能网页代理加速站 —— **兼容全部 EdgeTunnel ProxyIP 生态，同时原生直连非 CF 站点、自动经由 ProxyIP + 纯 JS TLS 1.3 代理 Cloudflare 托管站点**，内置 **KV 多节点池管理后台** 与 **前端自由切换节点** 能力，零敏感环境变量，部署一次长期可用。

---

## 一、项目核心优点

### 1. 完美兼容所有 EdgeTunnel ProxyIP 格式
无需魔改或额外转换，你在 EdgeTunnel / CF 代理生态里收藏的所有 ProxyIP 都可以直接拿来用：
- **William TXT 动态域名**（如 `kr.william.us.ci`、`jp.william.us.ci`、`sg.william.us.ci`）：自动通过 DoH 查询 DNS TXT 记录并缓存 5 分钟，裸 IP 自动补全 `:443` 端口并自动轮询。
- **传统 ProxyIP / 逗号节点池**（如 `1.2.3.4:443`、`1.2.3.4:443,5.6.7.8:8443`）。
- **`.tp<端口>` 域名格式**（如 `proxyip.jp.tp443.example.com`、`xxx.tp8443.xxx`）：自动识别目标端口。
- **`auto` 自动就近模式** 与 **`txt://` 自定义 TXT 域名**。
- **正向代理兼容**：同时支持 `socks5://user:pass@ip:port` 与 `http://user:pass@ip:port`。

### 2. CF 网站与非 CF 网站双引擎共同代理，速度极佳
普通 CF Worker 网页代理只能访问非 CF 网站，一旦遇到套了 Cloudflare CDN 的网站（或 `.pages.dev` / `.workers.dev` / `cloudflare.com`）就会报 `522` / `530` / `Error 1003`；而强制全站走外部反代又会拖慢 GitHub 等普通网站的速度。

**CF-WEB-PROXY 采用双引擎智能分流，两者兼得：**
- **非 CF 网站（如 GitHub、Wikipedia、HuggingFace、普通独立站、VPS）**：走 **Cloudflare Worker 原生 `fetch()` 零缓冲流式直连**，无额外中转跳数，网页浏览、`git clone`、Release 大文件下载速度极快。
- **CF 托管网站（命中 Cloudflare 官方全量 IPv4/IPv6 CIDR、`.pages.dev` / `.workers.dev` / `.cloudflare.com`，或直连触发 `522` / `530` / `1003` 拦截）**：自动切换 **ProxyIP + 内置纯 WebCrypto RFC 8446 TLS 1.3 客户端**，携带真实目标域名 SNI 经由 ProxyIP 出口直通 CF 边缘，彻底绕开 Cloudflare 同源回环限制。

### 3. 全配置存入 KV + 独立管理后台，彻底避开二次部署限制
- **零敏感环境变量**：完全不需要在 Cloudflare Pages 中配置 `PROXYIP`、`SOCKS5` 等敏感环境变量，避免项目触发 Cloudflare 针对代理环境变量的风控导致无法二次部署。
- **海量 ProxyIP 自由管理**：只需绑定一个中性命名的 KV（`EDGE_KV`），即可在内置后台 `/__admin` 随时添加、编辑、启停、搜索、**批量导入 / JSON 导出**任意多个 ProxyIP 节点，所有修改实时生效，**无需重新部署**。
- **一键设为默认 & 在线测速**：后台支持对单个或全部节点一键实测 `cloudflare.com/cdn-cgi/trace`（显示真实延迟、CF Colo 与 TXT 解析 IP 数），哪条最快直接一键设为默认出口。
- **自动故障转移**：开启后，当当前选中的节点连不上 CF 边缘时，自动顺延切换到默认节点及备用节点，高可用不断线。

### 4. 前端直接选节点，点一下就能极速访问
- 首页内置 **CF 出口节点选择器**（下拉菜单 + 快捷点选胶囊，展示节点名称、地区标签与上次测速延迟，不向普通访客暴露原始 IP/密码）。
- 选好节点后输入网址点击「加速访问」，选中状态通过 Cookie 自动贯穿当前网站的所有静态与动态请求，同时 URL 依然保持干净的固定格式：`https://你的域名/https://github.com/`。

### 5. 全静态 + 动态资源代理，重定向不丢代理前缀
- 自动重写 HTML / CSS 中的所有静态资源链接，并在文档头部注入轻量运行时钩子，拦截动态 `fetch`、`XMLHttpRequest`、`sendBeacon`、`WebSocket`、`EventSource`、`Worker`、`window.open`、`history.pushState/replaceState` 以及动态 DOM 属性赋值。
- **重定向自动保持代理**：使用 `redirect: 'manual'` 改写 `Location` 与 `Refresh` 响应头，无论站内跳转还是跨域名下载跳转（例如 GitHub Releases 跳转到 `objects.githubusercontent.com`）都会继续带上你的代理域名。
- **全协议流式转发**：支持任意 HTTP 方法（GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS）、多条 `Set-Cookie` 重写、流式 Chunked 解码、Gzip 解压重写以及 **WebSocket 双向代理**（直连 + ProxyIP 均支持）。

### 6. 单文件零依赖，开箱即用
整个项目核心仅 **1 个 `_worker.js` 文件**，无需构建工具、无需 `npm install`、无需外部服务器，直接部署到 Cloudflare Pages 免费版即可运行。

---

## 二、快速部署教程

### 方式一：关联 GitHub 仓库部署到 Cloudflare Pages（推荐）

1. **Fork 或上传本仓库**到你的 GitHub 账号（确保仓库根目录包含 `_worker.js`）。
2. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/) → 左侧进入 **Workers & Pages** → 点击 **Create** → 选择 **Pages** → **Connect to Git**。
3. 选择你的 `CF-WEB-PROXY` 仓库，构建配置保持最简即可：
   - **Framework preset**：`None`
   - **Build command**：留空
   - **Build output directory**：`/`（或留空，即根目录）
4. 点击 **Save and Deploy** 完成首次部署。

### 方式二：Direct Upload 直接上传部署

1. 在本地新建一个空文件夹，仅放入本仓库的 `_worker.js`。
2. 登录 Cloudflare Dashboard → **Workers & Pages** → **Create** → **Pages** → **Direct Upload**。
3. 输入项目名称，将包含 `_worker.js` 的文件夹拖入上传并点击 **Deploy site**。

---

### 绑定 KV 命名空间（只需绑定一次）

1. 在 Cloudflare Dashboard → **Storage & Databases** → **KV** → 点击 **Create a namespace**，新建一个 KV（例如命名为 `cf-web-proxy-kv`）。
2. 进入你的 Pages 项目 → **Settings** → **Bindings** → 点击 **Add** → 选择 **KV namespace**：
   - **Variable name**（变量名）：填写 **`EDGE_KV`**（同时兼容 `APP_KV` / `KV`）
   - **KV namespace**：选择刚才创建的 KV 命名空间
   - 建议 **Production** 与 **Preview** 环境都绑定。
3. 回到 Pages 项目的 **Deployments** 页面，点击最新部署右侧菜单选择 **Retry deployment**（或重新推送一次），使 KV 绑定生效。

> **提示**：全程无需添加任何 `PROXYIP` / `SOCKS5` 环境变量！后续所有节点都在后台网页实时增删改，不再需要重新部署。

---

### 初始化后台与添加 ProxyIP 节点

1. 访问 `https://你的pages域名/__admin` 进入后台管理页面。
2. 使用默认账号密码登录：
   - 默认用户名：`admin`
   - 默认密码：`admin123`
3. **强烈建议**：登录后第一时间切换到「**系统设置与安全**」修改管理员用户名与密码（密码经 PBKDF2-SHA256 加盐哈希存入 KV）。
4. 切换到「**ProxyIP 节点池管理**」，点击「**+ 添加节点**」或「**批量导入**」，粘贴你的 EdgeTunnel ProxyIP，例如：
   ```text
   kr.william.us.ci#韩国 William
   jp.william.us.ci#日本 William
   sg.william.us.ci#新加坡 William
   美国高速 | us.william.us.ci | US | 备用出口
   自建反代 | 1.2.3.4:443 | HK
   ```
5. 点击「**全部测速**」查看每条线路的实际延迟与可用性，对最快的节点点击「**设为默认**」。
6. 返回首页 `https://你的pages域名/`，选好节点输入网址（或直接访问 `https://你的pages域名/https://github.com/`）即可畅享加速！

> 可选：如果你希望在部署阶段通过环境变量预设初始管理员凭据，也支持可选的 `ADMIN_USER`、`ADMIN_PASS`、`AUTH_SECRET`（均非必需，不填即可正常工作）。

---

## 三、项目详细介绍

### 1. 智能双引擎分流架构

```text
浏览器 / Git / curl
        │  https://你的pages域名/https://target.com/path
        ▼
┌─────────────────────────────────────────────────────────┐
│               Cloudflare Pages (_worker.js)             │
│  1. DoH 解析目标域名（5 分钟 Isolate 内存缓存）           │
│  2. 判定是否命中 CF IPv4/IPv6 CIDR 或 CF 托管后缀         │
└───────────────┬─────────────────────────┬───────────────┘
                │ 非 CF 目标（如 GitHub）  │ CF 托管目标 / 522/530 回退
                ▼                         ▼
    ┌───────────────────────┐   ┌─────────────────────────────────────┐
    │ Worker 原生 fetch()   │   │ 从 KV 读取所选/默认节点（支持故障转移） │
    │ 零缓冲流式直连         │   │ 经 ProxyIP:443 建立裸 TCP 连接       │
    │ 极低延迟、高速传输     │   │ 纯 WebCrypto TLS 1.3 (真实目标 SNI)  │
    └───────────┬───────────┘   │ 流式 HTTP/1.1 & WebSocket 代理引擎   │
                │               └──────────────────┬──────────────────┘
                └────────────────┬─────────────────┘
                                 ▼
              HTMLRewriter / CSS / Location / Cookie 重写
                    + 响应头 X-Proxy-Route 路由标记
                                 │
                                 ▼
                          返回客户端浏览器
```

你可以在浏览器开发者工具 **Network** 面板查看任意请求的响应头 `X-Proxy-Route`：
- `direct`：代表走了 Worker 原生高速直连（例如 GitHub）。
- `proxyip [...]`：代表命中 CF 站点并经由对应的 KV 节点代理。
- `proxyip-fallback [...]`：代表直连触发 CF 拦截后自动切换 ProxyIP 兜底成功。

### 2. 纯 WebCrypto RFC 8446 TLS 1.3 客户端
Cloudflare Workers 生产环境中，`cloudflare:sockets` 对裸 IP 连接无法自定义 SNI，导致直接经由 ProxyIP 访问 Cloudflare 站点时 TLS 握手失败。本项目内置了完整的纯 JS **RFC 8446 TLS 1.3 客户端**（基于 WebCrypto `ECDH P-256` + `HKDF-SHA256` + `AES-128-GCM`），在连接到 ProxyIP 端口后手动完成携带真实目标域名 SNI 与 `ALPN: http/1.1` 的完整 TLS 1.3 握手，从而让 ProxyIP 精准将流量路由至任意 Cloudflare 托管站点。

在其之上实现了完整的**流式 HTTP/1.1 客户端**：
- 支持所有 HTTP 方法与请求体发送；
- 正确跳过 `100 Continue` 等临时状态并保留多条 `Set-Cookie`；
- 流式增量解码 `Transfer-Encoding: chunked`、`Content-Length` 与 EOF 响应体；
- 对二进制大文件、图片、视频、Git 包直接零缓冲透传，仅在需要重写 HTML/CSS 时按需使用 `DecompressionStream('gzip')` 流式解压。

### 3. 全站静态与动态资源重写引擎
- **HTML 流式重写（Cloudflare 原生 `HTMLRewriter`）**：重写 `href`、`src`、`srcset`、`imagesrcset`、`action`、`formaction`、`poster`、`data`、`xlink:href`、`data-src`、`data-href`、`data-url`、`data-original`、`data-srcset`、内联 `style`、`<style>`、`<meta http-equiv="refresh">`，解析并移除原站 `<base>` 与 CSP Meta，剥离 `integrity`/`nonce` 属性。
- **CSS 重写**：重写 `text/css` 与 `<style>` 中的 `url(...)` 和 `@import` 引用（自动跳过 `data:`、`blob:`、`#`）。
- **动态资源运行时钩子**：自动向完整 HTML 文档注入无依赖拦截脚本，接管 `fetch`、`XMLHttpRequest`、`sendBeacon`、`WebSocket`、`EventSource`、`Worker`、`window.open`、`history.pushState/replaceState`、`Element.prototype.setAttribute` 及常见元素属性 Setter，并禁用被代理站点的 ServiceWorker 防止污染代理域名。
- **Referer & 辅助 Cookie 透明回退**：即使第三方编译后的 JS 硬编码了根相对路径（如 `/api/v1/user`、`import "/assets/chunk.js"`、`/favicon.ico`），Worker 也会根据 `Referer` 或来源 Cookie 自动补全目标站点 Origin 透明代发（整页导航则 302 规范化回带代理前缀的标准地址）。

### 4. 支持的 ProxyIP 地址格式速查表

| 类型 | 填写示例 | 说明 |
| --- | --- | --- |
| William TXT 域名 | `kr.william.us.ci` | 自动 DoH 查 TXT，裸 IP 自动补 `:443` 并随机负载均衡 |
| 通用 TXT 域名 | `txt://proxy.example.com` | 强制查询该域名 TXT 记录提取代理 IP 列表 |
| 单 IP / 端口 | `1.2.3.4:443` 或 `1.2.3.4:8443` | 直连指定 ProxyIP 与端口（不写端口默认 `443`） |
| 逗号节点池 | `1.2.3.4:443,5.6.7.8:8443` | 单节点内配置多个 IP，自动随机轮询与重试 |
| `.tp<端口>` 域名 | `jp.tp443.example.com` | 自动从 `.tp<端口>` 提取端口号 |
| 自动就近 | `auto` | 自动使用 `${CF_COLO}.proxyIP.cmliuSSSS.NET:443` |
| SOCKS5 正向代理 | `socks5://user:pass@ip:1080` | 支持无认证或账号密码认证的 SOCKS5 代理 |
| HTTP 正向代理 | `http://user:pass@ip:8080` | 支持 Basic 认证的 HTTP CONNECT 隧道代理 |

### 5. 常用加速示例

- **浏览器访问网页**：
  ```text
  https://你的pages域名/https://github.com/
  https://你的pages域名/https://www.cloudflare.com/cdn-cgi/trace
  ```
- **Git 仓库克隆加速**：
  ```bash
  git clone https://你的pages域名/https://github.com/user/repo.git
  ```
- **GitHub Release / 任意文件下载加速**：
  ```bash
  curl -LO https://你的pages域名/https://github.com/user/repo/releases/latest/download/app.tar.gz
  ```
- **内置路由诊断接口**：
  - `GET /__proxy/status`：查看当前 KV 绑定状态、节点池数量与边缘 Colo（脱敏不暴露节点地址）。
  - `GET /__proxy/check?url=https://example.com`：检测目标域名 DoH 解析 IP、是否属于 CF 站点以及实际走直连还是 ProxyIP。

### 6. 后台安全与隔离设计
- 管理员登录态 Cookie 严格限定 `Path=/__admin; HttpOnly; SameSite=Strict`，且 `/__admin` 禁止被 iframe 嵌入（`X-Frame-Options: DENY` + `frame-ancestors 'none'`）。
- 后台所有写接口位于 `/__admin/api/*`，强制校验自定义请求头与 `Referer` 来源前缀，防止被代理第三方页面跨站调用后台接口。
- 所有内部辅助 Cookie 在请求转发至目标站点前均会被彻底剔除，绝不泄露给上游网站。
- 内置 SSRF 与循环代理防护，自动拒绝访问代理自身域名、`localhost` 以及所有内网保留 IP 段。

### 7. 常见问题（FAQ）

- **Q：为什么后台提示「KV 未绑定」？**  
  A：请在 Cloudflare Pages → Settings → Bindings 中添加 KV 命名空间绑定，变量名填写 `EDGE_KV`，并触发一次重新部署。
- **Q：刚在后台删除或修改节点，刷新页面会回滚吗？**  
  A：不会。内置了与 KV 配合的同 Isolate 修订号缓存（`_rev`），有效规避 Cloudflare KV 60 秒边缘最终一致性导致的旧快照回显。
- **Q：访问 GitHub 等非 CF 站点会消耗我的 ProxyIP 流量吗？**  
  A：不会。非 CF 站点始终由 Cloudflare Worker 直接回源直连，只有访问 Cloudflare 托管站点（或触发 CF 522/530 拦截）时才会走 ProxyIP。

---

## 免责声明

本项目仅供学习、技术研究与合法网络加速使用，请严格遵守当地法律法规及 Cloudflare 服务条款。请勿用于任何违法违规用途，使用本项目所产生的一切后果由使用者自行承担。
