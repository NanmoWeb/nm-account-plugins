package com.nm.plugin.oauth;

import java.net.URI;
import java.net.URLEncoder;
import java.security.MessageDigest;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.nm.plugin.api.Plugin;
import com.nm.plugin.api.PluginContext;

import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * OAuth2 验证服务器插件 —— 以插件形式提供完整 OAuth2 授权码流程：
 *
 * <ul>
 *   <li>GET  /oauth/authorize — 授权端点：未登录跳转登录页，已登录渲染
 *        Google 风格的授权确认界面（consent page）</li>
 *   <li>POST /oauth/authorize — 用户在确认页提交"继续/取消"</li>
 *   <li>POST /oauth/token — 令牌端点（授权码换 access_token）</li>
 *   <li>GET  /oauth/userinfo — 资源端点（Bearer token 换用户信息）</li>
 * </ul>
 *
 * <p>职责边界：本插件自持 oauth_* 表的读写；只通过 PluginContext 获取
 * 数据源与配置，不依赖宿主任何业务类。浏览器身份沿用核心会话表
 * access_token（nm_token Cookie 或 Authorization: Bearer）。</p>
 */
public class OAuthPlugin implements Plugin {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.of("Asia/Shanghai"));

    private JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    private int tokenTtlHours = 2;

    /** 宿主门面（取 SecretCipher 用）。 */
    private PluginContext ctx;
    /** OIDC 签名密钥（懒加载，进程内缓存）。 */
    private volatile OidcSupport.KeyMaterial signingKey;
    /** issuer 覆盖值（反代后需要固定公网地址时配置）。 */
    private String issuerOverride;

    @Override
    public String id() {
        return "oauth-server";
    }

    @Override
    public String name() {
        return "OAuth 验证服务器";
    }

    @Override
    public String version() {
        return "1.3.0";
    }

    @Override
    public void init(PluginContext ctx) {
        this.ctx = ctx;
        this.jdbc = new JdbcTemplate(ctx.getDataSource());
        this.tokenTtlHours = Integer.parseInt(
                ctx.getConfig().getOrDefault("token-ttl-hours", "2"));
        String issuer = ctx.getConfig().get("issuer");
        this.issuerOverride = issuer == null || issuer.isBlank() ? null : issuer.trim();

        ctx.log("OAuth 插件初始化: token TTL = " + tokenTtlHours + "h"
                + ", PKCE = 支持(S256/plain), OIDC = 支持(RS256)"
                + (issuerOverride == null ? "" : ", issuer = " + issuerOverride));

        // ---- GET /oauth/authorize : 校验请求 → 未登录跳登录页 / 已登录渲染确认页 ----
        ctx.registerRoute("/oauth/authorize", "GET", request -> {
            String clientId = request.param("client_id").orElse(null);
            String redirectUri = request.param("redirect_uri").orElse(null);
            String responseType = request.param("response_type").orElse("");
            String state = request.param("state").orElse("");
            String scope = normalizeScope(request.param("scope").orElse(null));
            String nonce = request.param("nonce").orElse("");
            String codeChallenge = blankToNull(request.param("code_challenge").orElse(null));
            String challengeMethod = blankToNull(request.param("code_challenge_method").orElse(null));

            if (clientId == null || redirectUri == null || !"code".equals(responseType)) {
                return ServerResponse.status(400)
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("授权请求不完整",
                                "这次授权请求缺少必要参数：需要提供 client_id 与 redirect_uri，"
                                        + "且 response_type 必须为 code。请从需要登录的应用重新发起登录。",
                                "返回首页", "/", null, null));
            }
            Map<String, Object> client = lookupClient(clientId);
            if (client == null || !redirectUriAllowed(client, redirectUri)) {
                return ServerResponse.status(400)
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("无法识别这个应用",
                                "授权请求中的 client_id 未在账号站登记，或该应用登记的回调地址与"
                                        + "请求中的 redirect_uri 不一致。回调地址需与应用管理员在"
                                        + " oauth_client 表登记的完全一致（支持逗号分隔多个）。",
                                "返回首页", "/", null, null));
            }

            // ---- PKCE 参数校验 ----
            if (codeChallenge != null) {
                // RFC 7636：未显式声明 method 时按 plain 处理
                if (challengeMethod == null) {
                    challengeMethod = "plain";
                }
                if (!"S256".equals(challengeMethod) && !"plain".equals(challengeMethod)) {
                    return ServerResponse.status(400)
                            .contentType(org.springframework.http.MediaType.TEXT_HTML)
                            .body(errorPage("不支持的 PKCE 方式",
                                    "code_challenge_method 仅支持 S256 与 plain。请改用 S256（推荐）。",
                                    "返回首页", "/", null, null));
                }
                if (codeChallenge.length() < 43 || codeChallenge.length() > 128) {
                    return ServerResponse.status(400)
                            .contentType(org.springframework.http.MediaType.TEXT_HTML)
                            .body(errorPage("PKCE 参数不合法",
                                    "code_challenge 长度需为 43–128 个字符。",
                                    "返回首页", "/", null, null));
                }
            } else if (isPublicClient(client)) {
                return ServerResponse.status(400)
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("该应用必须使用 PKCE",
                                "该客户端登记为公共客户端（client_type=public），"
                                        + "授权请求必须携带 code_challenge。",
                                "返回首页", "/", null, null));
            }

            String here = authorizeUrl(clientId, redirectUri, state, scope, nonce,
                    codeChallenge, challengeMethod);

            // 资源所有者身份：核心 Cookie 会话或 Bearer
            String username = resolveSessionUser(request);
            if (username == null) {
                // Google 同款行为：跳转登录页并携带回跳地址
                return ServerResponse.temporaryRedirect(
                        URI.create("/login.html?redirect=" + enc(here))).build();
            }

            Map<String, Object> user = jdbc.queryForList(
                    "SELECT username, email, real_name FROM nm_user WHERE username = ?", username)
                    .stream().findFirst().orElse(null);
            if (user == null) {
                // 会话令牌仍有效但账号已不存在：提示重新登录并清除失效 Cookie
                ResponseCookie clear = ResponseCookie.from("nm_token", "")
                        .httpOnly(true).path("/").maxAge(0).build();
                return ServerResponse.status(401)
                        .header("Set-Cookie", clear.toString())
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("登录状态已失效",
                                "当前登录会话已过期或账号已不存在，请重新登录后继续授权。",
                                "重新登录", "/login.html?redirect=" + enc(here),
                                "返回首页", "/"));
            }
            return ServerResponse.ok().contentType(org.springframework.http.MediaType.TEXT_HTML)
                    .body(consentPage(client, user, redirectUri, state, scope, nonce,
                            codeChallenge, challengeMethod));
        });

        // ---- POST /oauth/authorize : 确认页提交（继续 / 取消） ----
        ctx.registerRoute("/oauth/authorize", "POST", request -> {
            // 用 request.param() 读取：Spring 会把表单体并入参数表，
            // 避免手工读 body 时因编码/长度处理差异导致的截断
            String clientId = request.param("client_id").orElse(null);
            String redirectUri = request.param("redirect_uri").orElse(null);
            String state = request.param("state").orElse("");
            String scope = normalizeScope(request.param("scope").orElse(null));
            String nonce = request.param("nonce").orElse("");
            String codeChallenge = blankToNull(request.param("code_challenge").orElse(null));
            String challengeMethod = blankToNull(request.param("code_challenge_method").orElse(null));

            Map<String, Object> client = lookupClient(clientId);
            if (client == null || redirectUri == null || !redirectUriAllowed(client, redirectUri)) {
                return ServerResponse.status(400)
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("无法识别这个应用",
                                "授权请求中的 client_id 未在账号站登记，或该应用登记的回调地址与"
                                        + "请求中的 redirect_uri 不一致。回调地址需与应用管理员在"
                                        + " oauth_client 表登记的完全一致（支持逗号分隔多个）。",
                                "返回首页", "/", null, null));
            }
            // 确认页可能被篡改：重新校验 PKCE 参数
            if (codeChallenge != null) {
                if (challengeMethod == null) {
                    challengeMethod = "plain";
                }
                if (!"S256".equals(challengeMethod) && !"plain".equals(challengeMethod)) {
                    return ServerResponse.status(400)
                            .contentType(org.springframework.http.MediaType.TEXT_HTML)
                            .body(errorPage("不支持的 PKCE 方式",
                                    "code_challenge_method 仅支持 S256 与 plain。",
                                    "返回首页", "/", null, null));
                }
            } else if (isPublicClient(client)) {
                return ServerResponse.status(400)
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("该应用必须使用 PKCE",
                                "该客户端登记为公共客户端，授权请求必须携带 code_challenge。",
                                "返回首页", "/", null, null));
            }

            String username = resolveSessionUser(request);
            if (username == null) {
                String here = authorizeUrl(clientId, redirectUri, state, scope, nonce,
                        codeChallenge, challengeMethod);
                return ServerResponse.status(401)
                        .contentType(org.springframework.http.MediaType.TEXT_HTML)
                        .body(errorPage("登录状态已过期",
                                "从打开授权页到确认之间登录已失效，请重新登录后继续授权。",
                                "重新登录", "/login.html?redirect=" + enc(here),
                                "返回首页", "/"));
            }

            String sep = redirectUri.contains("?") ? "&" : "?";
            // 必须用 303 See Other：确认页是表单 POST，307 会让浏览器保持 POST 重放到回调地址，
            // 导致回调端（如 Halo 插件）只接受 GET 时直接 404。
            if (!"approve".equals(request.param("action").orElse(""))) {
                return ServerResponse.seeOther(URI.create(
                        redirectUri + sep + "error=access_denied&state=" + enc(state))).build();
            }
            // 签发授权码（10 分钟有效，一次性），同时记录 PKCE 挑战 / scope / nonce
            String code = UUID.randomUUID().toString().replace("-", "");
            jdbc.update("INSERT INTO oauth_code(code, client_id, username, redirect_uri, "
                            + "code_challenge, code_challenge_method, scope, nonce, expires_at) "
                            + "VALUES (?,?,?,?,?,?,?,?, now() + interval '10 minutes')",
                    code, clientId, username, redirectUri,
                    codeChallenge, challengeMethod, scope, nonce);
            return ServerResponse.seeOther(URI.create(
                    redirectUri + sep + "code=" + code + "&state=" + enc(state))).build();
        });

        // ---- POST /oauth/token ----
        ctx.registerRoute("/oauth/token", "POST", request -> {
            String grantType = request.param("grant_type").orElse("");
            String code = request.param("code").orElse(null);
            String clientId = request.param("client_id").orElse(null);
            String clientSecret = request.param("client_secret").orElse(null);
            String redirectUri = request.param("redirect_uri").orElse(null);
            String codeVerifier = request.param("code_verifier").orElse(null);

            if (!"authorization_code".equals(grantType) || code == null) {
                return ServerResponse.badRequest().body(Map.of("error", "unsupported_grant_type"));
            }
            Map<String, Object> client = lookupClient(clientId);
            if (client == null) {
                return ServerResponse.status(401).body(Map.of("error", "invalid_client"));
            }
            // 公共客户端（PKCE）不校验 secret；机密客户端必须通过 client_secret_post 认证
            if (!isPublicClient(client)
                    && !encoder.matches(clientSecret == null ? "" : clientSecret,
                                        String.valueOf(client.get("client_secret")))) {
                return ServerResponse.status(401).body(Map.of("error", "invalid_client"));
            }

            List<Map<String, Object>> codes = jdbc.queryForList(
                    "SELECT username, redirect_uri, code_challenge, code_challenge_method, scope, nonce "
                            + "FROM oauth_code WHERE code = ? AND client_id = ? AND expires_at > now()",
                    code, clientId);
            if (codes.isEmpty()) {
                return ServerResponse.status(400).body(Map.of("error", "invalid_grant"));
            }
            Map<String, Object> codeRow = codes.get(0);
            if (!String.valueOf(codeRow.get("redirect_uri")).equals(redirectUri)) {
                return ServerResponse.status(400).body(Map.of("error", "invalid_grant",
                        "error_description", "redirect_uri 不匹配"));
            }

            // ---- PKCE 校验 ----
            Object challengeObj = codeRow.get("code_challenge");
            String challenge = challengeObj == null ? null : String.valueOf(challengeObj);
            if (challenge == null || challenge.isBlank()) {
                if (isPublicClient(client)) {
                    return ServerResponse.status(400).body(Map.of("error", "invalid_grant",
                            "error_description", "公共客户端必须使用 PKCE"));
                }
            } else {
                if (codeVerifier == null || codeVerifier.isBlank()) {
                    return ServerResponse.status(400).body(Map.of("error", "invalid_grant",
                            "error_description", "缺少 code_verifier"));
                }
                // RFC 7636：code_verifier 长度 43–128
                if (codeVerifier.length() < 43 || codeVerifier.length() > 128) {
                    return ServerResponse.status(400).body(Map.of("error", "invalid_grant",
                            "error_description", "code_verifier 长度需为 43–128"));
                }
                String method = codeRow.get("code_challenge_method") == null
                        ? "plain" : String.valueOf(codeRow.get("code_challenge_method"));
                if (!pkceMatches(method, codeVerifier, challenge)) {
                    return ServerResponse.status(400).body(Map.of("error", "invalid_grant",
                            "error_description", "code_verifier 校验失败"));
                }
            }

            jdbc.update("DELETE FROM oauth_code WHERE code = ?", code);
            String username = String.valueOf(codeRow.get("username"));
            String scope = normalizeScope(codeRow.get("scope") == null
                    ? null : String.valueOf(codeRow.get("scope")));
            String nonce = codeRow.get("nonce") == null ? "" : String.valueOf(codeRow.get("nonce"));

            String accessToken = UUID.randomUUID().toString().replace("-", "");
            String ip = clientIp(request);
            String ua = request.headers().asHttpHeaders().getFirst("User-Agent");
            String device = parseDevice(ua).device();
            String safeUa = ua == null ? "" : ua.substring(0, Math.min(500, ua.length()));
            jdbc.update("INSERT INTO oauth_access_token"
                            + "(token, username, client_id, scope, expires_at, ip, user_agent, device, created_at) "
                            + "VALUES (?,?,?,?, now() + ?::interval, ?,?,?, now())",
                    accessToken, username, clientId, scope, tokenTtlHours + " hours",
                    ip, safeUa, device);
            recordLoginEvent(username, clientId, ip, ua, device);

            Map<String, Object> body = new java.util.LinkedHashMap<>();
            body.put("access_token", accessToken);
            body.put("token_type", "Bearer");
            body.put("expires_in", tokenTtlHours * 3600);
            body.put("scope", scope);

            // ---- OIDC：scope 含 openid 时返回 id_token ----
            if (hasScope(scope, "openid")) {
                body.put("id_token", buildIdToken(request, clientId, username, scope, nonce));
            }
            return ServerResponse.ok()
                    .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                    .body(body);
        });

        // ---- GET /oauth/userinfo ----
        ctx.registerRoute("/oauth/userinfo", "GET", request -> {
            String auth = request.headers().asHttpHeaders().getFirst("Authorization");
            String token = auth != null && auth.startsWith("Bearer ") ? auth.substring(7) : null;
            if (token == null) {
                return ServerResponse.status(401).body(Map.of("error", "invalid_token"));
            }
            List<Map<String, Object>> tokens = jdbc.queryForList(
                    "SELECT username FROM oauth_access_token WHERE token = ? AND expires_at > now()", token);
            if (tokens.isEmpty()) {
                return ServerResponse.status(401).body(Map.of("error", "invalid_token"));
            }
            String username = String.valueOf(tokens.get(0).get("username"));
            List<Map<String, Object>> users = jdbc.queryForList(
                    "SELECT id, username, email, real_name, student_no, gender, role, school_id, is_rep "
                            + "FROM nm_user WHERE username = ?", username);
            if (users.isEmpty()) {
                return ServerResponse.status(401).body(Map.of("error", "invalid_token"));
            }
            Map<String, Object> row = users.get(0);
            Map<String, Object> body = new java.util.LinkedHashMap<>();
            // OIDC 要求 sub 为字符串；同时保留 id 兼容既有接入方
            body.put("sub", String.valueOf(row.get("id")));
            body.put("id", row.get("id"));
            body.put("username", row.get("username"));
            body.put("email", row.get("email"));
            body.put("real_name", row.get("real_name"));
            body.put("student_no", row.get("student_no"));
            body.put("gender", row.get("gender"));
            body.put("role", row.get("role"));
            body.put("school_id", row.get("school_id"));
            body.put("is_rep", row.get("is_rep"));
            return ServerResponse.ok()
                    .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                    .body(body);
        });

        // ---- GET /.well-known/openid-configuration : OIDC 发现文档 ----
        ctx.registerRoute("/.well-known/openid-configuration", "GET", request -> {
            String base = baseUrl(request);
            Map<String, Object> doc = new java.util.LinkedHashMap<>();
            doc.put("issuer", base);
            doc.put("authorization_endpoint", base + "/oauth/authorize");
            doc.put("token_endpoint", base + "/oauth/token");
            doc.put("userinfo_endpoint", base + "/oauth/userinfo");
            doc.put("jwks_uri", base + "/.well-known/jwks.json");
            doc.put("response_types_supported", List.of("code"));
            doc.put("response_modes_supported", List.of("query"));
            doc.put("grant_types_supported", List.of("authorization_code"));
            doc.put("subject_types_supported", List.of("public"));
            doc.put("id_token_signing_alg_values_supported", List.of(OidcSupport.ALG));
            doc.put("scopes_supported", List.of("openid", "profile", "email", "read"));
            doc.put("token_endpoint_auth_methods_supported",
                    List.of("client_secret_post", "none"));
            doc.put("code_challenge_methods_supported", List.of("S256", "plain"));
            doc.put("claims_supported", List.of("sub", "iss", "aud", "exp", "iat",
                    "auth_time", "nonce", "name", "preferred_username", "email"));
            return ServerResponse.ok()
                    .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                    .body(OidcSupport.toJson(doc));
        });

        // ---- GET /.well-known/jwks.json : 公钥集（供客户端验签 id_token） ----
        ctx.registerRoute("/.well-known/jwks.json", "GET", request ->
                ServerResponse.ok()
                        .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                        .header("Cache-Control", "public, max-age=3600")
                        .body(OidcSupport.jwks(signingKey())));

        // ---- 管理端：OAuth 客户端管理（仅 admin，供管理后台 UI 使用） ----
        ctx.registerRoute("/api/admin/oauth-clients", "GET", request -> {
            if (!isAdmin(request)) {
                return adminDenied(request);
            }
            return json(jdbc.queryForList(
                    "SELECT client_id, client_name, client_type, redirect_uri, "
                            + "(client_secret <> '') AS has_secret "
                            + "FROM oauth_client ORDER BY client_id"));
        });

        ctx.registerRoute("/api/admin/oauth-clients", "POST", request -> {
            if (!isAdmin(request)) {
                return adminDenied(request);
            }
            String clientId = trimToNull(request.param("clientId").orElse(null));
            String clientName = trimToNull(request.param("clientName").orElse(null));
            String clientType = "public".equalsIgnoreCase(request.param("clientType").orElse(""))
                    ? "public" : "confidential";
            String redirectUri = trimToNull(request.param("redirectUri").orElse(null));
            String plainSecret = trimToNull(request.param("clientSecret").orElse(null));

            String error = validateClient(clientId, clientName, redirectUri, clientType, plainSecret);
            if (error != null) {
                return badRequest(error);
            }
            if (lookupClient(clientId) != null) {
                return badRequest("客户端 ID 已存在");
            }
            boolean generated = false;
            if ("public".equals(clientType)) {
                plainSecret = "";
            } else if (plainSecret == null) {
                plainSecret = randomSecret();
                generated = true;
            }
            jdbc.update("INSERT INTO oauth_client"
                            + "(client_id, client_secret, redirect_uri, client_name, client_type) "
                            + "VALUES (?,?,?,?,?)",
                    clientId,
                    "public".equals(clientType) ? "" : encoder.encode(plainSecret),
                    redirectUri, clientName, clientType);

            Map<String, Object> body = new java.util.LinkedHashMap<>();
            body.put("client_id", clientId);
            body.put("client_type", clientType);
            if (!"public".equals(clientType)) {
                body.put("secret", plainSecret);
                body.put("generated", generated);
            }
            return json(body);
        });

        // 重置 / 指定客户端密钥；返回明文（仅此一次）
        ctx.registerRoute("/api/admin/oauth-clients/{clientId}/secret", "POST", request -> {
            if (!isAdmin(request)) {
                return adminDenied(request);
            }
            String clientId = request.pathVariable("clientId");
            Map<String, Object> client = lookupClient(clientId);
            if (client == null) {
                return notFound("客户端不存在");
            }
            if (isPublicClient(client)) {
                return badRequest("公共客户端不使用密钥");
            }
            String plainSecret = trimToNull(request.param("clientSecret").orElse(null));
            if (plainSecret == null) {
                plainSecret = randomSecret();
            } else if (plainSecret.length() < 8 || plainSecret.length() > 64) {
                return badRequest("密钥长度需为 8-64 位");
            }
            jdbc.update("UPDATE oauth_client SET client_secret = ? WHERE client_id = ?",
                    encoder.encode(plainSecret), clientId);
            Map<String, Object> body = new java.util.LinkedHashMap<>();
            body.put("client_id", clientId);
            body.put("secret", plainSecret);
            return json(body);
        });

        ctx.registerRoute("/api/admin/oauth-clients/{clientId}", "DELETE", request -> {
            if (!isAdmin(request)) {
                return adminDenied(request);
            }
            String clientId = request.pathVariable("clientId");
            int removed = jdbc.update("DELETE FROM oauth_client WHERE client_id = ?", clientId);
            if (removed == 0) {
                return notFound("客户端不存在");
            }
            // 同步吊销该客户端已签发的令牌与未兑换的授权码
            jdbc.update("DELETE FROM oauth_access_token WHERE client_id = ?", clientId);
            jdbc.update("DELETE FROM oauth_code WHERE client_id = ?", clientId);
            return json(Map.of("deleted", true, "client_id", clientId));
        });
    }

    /* ---------- 管理端辅助 ---------- */

    /** 当前会话用户是否为管理员。 */
    private boolean isAdmin(ServerRequest request) {
        String username = resolveSessionUser(request);
        if (username == null) {
            return false;
        }
        List<String> roles = jdbc.queryForList(
                "SELECT role FROM nm_user WHERE username = ?", String.class, username);
        return !roles.isEmpty() && "admin".equalsIgnoreCase(roles.get(0));
    }

    /** 未登录返回 401，已登录但非管理员返回 403。 */
    private ServerResponse adminDenied(ServerRequest request) {
        boolean loggedIn = resolveSessionUser(request) != null;
        return ServerResponse.status(loggedIn ? 403 : 401)
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .body(Map.of("error", loggedIn ? "需要管理员权限" : "未登录"));
    }

    private String validateClient(String clientId, String clientName, String redirectUri,
                                  String clientType, String plainSecret) {
        if (clientId == null || !clientId.matches("[A-Za-z0-9._-]{2,64}")) {
            return "客户端 ID 需为 2-64 位字母、数字、点、下划线或短横线";
        }
        if (clientName != null && clientName.length() > 128) {
            return "名称不能超过 128 个字符";
        }
        if (redirectUri == null) {
            return "请填写回调地址";
        }
        if (redirectUri.length() > 256) {
            return "回调地址过长（最多 256 个字符，含分隔逗号）";
        }
        for (String part : redirectUri.split(",")) {
            String uri = part.trim();
            if (uri.isEmpty()) {
                return "回调地址不能为空";
            }
            if (!uri.startsWith("http://") && !uri.startsWith("https://")) {
                return "回调地址必须以 http:// 或 https:// 开头";
            }
        }
        if (!"public".equals(clientType) && plainSecret != null
                && (plainSecret.length() < 8 || plainSecret.length() > 64)) {
            return "密钥长度需为 8-64 位";
        }
        return null;
    }

    /** 生成 32 位 URL 安全随机密钥（去掉易混淆字符）。 */
    private static String randomSecret() {
        final String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        java.security.SecureRandom random = new java.security.SecureRandom();
        StringBuilder sb = new StringBuilder(32);
        for (int i = 0; i < 32; i++) {
            sb.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static ServerResponse json(Object body) {
        return ServerResponse.ok()
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .body(body);
    }

    private static ServerResponse badRequest(String message) {
        return ServerResponse.badRequest()
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .body(Map.of("error", message));
    }

    private static ServerResponse notFound(String message) {
        return ServerResponse.status(404)
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .body(Map.of("error", message));
    }

    /* ---------- PKCE / OIDC 辅助 ---------- */

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    /**
     * 归一化 scope：只保留白名单内的值、去重保序；为空时回退 read。
     *
     * <p>支持 openid / profile / email / read。scope 含 openid 时令牌端点返回 id_token。</p>
     */
    private static String normalizeScope(String raw) {
        java.util.LinkedHashSet<String> kept = new java.util.LinkedHashSet<>();
        if (raw != null) {
            for (String item : raw.trim().split("\\s+")) {
                if (Set.of("openid", "profile", "email", "read").contains(item)) {
                    kept.add(item);
                }
            }
        }
        if (kept.isEmpty()) {
            kept.add("read");
        }
        return String.join(" ", kept);
    }

    private static boolean hasScope(String scope, String target) {
        if (scope == null) {
            return false;
        }
        for (String item : scope.split("\\s+")) {
            if (item.equals(target)) {
                return true;
            }
        }
        return false;
    }

    /** 公共客户端（client_type=public）不持有 secret，必须使用 PKCE。 */
    private static boolean isPublicClient(Map<String, Object> client) {
        Object type = client.get("client_type");
        return type != null && "public".equalsIgnoreCase(String.valueOf(type));
    }

    /** 校验 code_verifier 与授权阶段保存的 code_challenge 是否匹配。 */
    private static boolean pkceMatches(String method, String verifier, String challenge) {
        try {
            byte[] expected = "S256".equalsIgnoreCase(method)
                    ? OidcSupport.b64(MessageDigest.getInstance("SHA-256")
                            .digest(verifier.getBytes(StandardCharsets.UTF_8)))
                            .getBytes(StandardCharsets.US_ASCII)
                    : verifier.getBytes(StandardCharsets.UTF_8);
            // 定长比较，避免时序侧信道
            return MessageDigest.isEqual(expected, challenge.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception ex) {
            return false;
        }
    }

    /** 拼接授权页地址（含 PKCE / scope / nonce），用于登录回跳与切换账号。 */
    private static String authorizeUrl(String clientId, String redirectUri, String state,
                                       String scope, String nonce, String codeChallenge,
                                       String challengeMethod) {
        StringBuilder sb = new StringBuilder("/oauth/authorize?client_id=").append(enc(clientId))
                .append("&redirect_uri=").append(enc(redirectUri))
                .append("&response_type=code")
                .append("&state=").append(enc(state));
        if (scope != null && !scope.isBlank()) {
            sb.append("&scope=").append(enc(scope));
        }
        if (nonce != null && !nonce.isBlank()) {
            sb.append("&nonce=").append(enc(nonce));
        }
        if (codeChallenge != null) {
            sb.append("&code_challenge=").append(enc(codeChallenge))
                    .append("&code_challenge_method=")
                    .append(enc(challengeMethod == null ? "plain" : challengeMethod));
        }
        return sb.toString();
    }

    /**
     * 公网基地址（用于 issuer / discovery 中的端点地址）。
     *
     * <p>优先级：配置项 {@code issuer} → 反向代理头（X-Forwarded-Proto/Host）→ 请求自身。
     * 反代后若不做这一步，discovery 里会出现 http 或内网地址。</p>
     */
    private String baseUrl(ServerRequest request) {
        if (issuerOverride != null) {
            return issuerOverride;
        }
        var headers = request.headers().asHttpHeaders();
        String proto = firstValue(headers, "X-Forwarded-Proto");
        String host = firstValue(headers, "X-Forwarded-Host");
        if (host == null) {
            host = firstValue(headers, "Host");
        }
        if (host == null) {
            host = request.uri().getAuthority();
            proto = request.uri().getScheme();
        }
        return (proto == null ? "http" : proto) + "://" + host;
    }

    private static String firstValue(org.springframework.http.HttpHeaders headers, String name) {
        String value = headers.getFirst(name);
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.split(",")[0].trim();
    }

    /** 懒加载 OIDC 签名密钥（表内无记录时自动生成并加密入库）。 */
    private OidcSupport.KeyMaterial signingKey() {
        OidcSupport.KeyMaterial key = signingKey;
        if (key == null) {
            synchronized (this) {
                if (signingKey == null) {
                    signingKey = OidcSupport.loadOrCreate(jdbc, ctx.getSecretCipher());
                    ctx.log("OIDC 签名密钥就绪: kid=" + signingKey.kid());
                }
                key = signingKey;
            }
        }
        return key;
    }

    /** 组装并签名 id_token（RS256）。 */
    private String buildIdToken(ServerRequest request, String clientId, String username,
                                String scope, String nonce) {
        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT id, username, email, real_name FROM nm_user WHERE username = ?", username);
        Map<String, Object> user = users.isEmpty() ? Map.of() : users.get(0);
        long now = System.currentTimeMillis() / 1000L;
        Map<String, Object> claims = OidcSupport.claims();
        claims.put("iss", baseUrl(request));
        claims.put("sub", String.valueOf(user.get("id")));
        claims.put("aud", clientId);
        claims.put("iat", now);
        claims.put("exp", now + tokenTtlHours * 3600L);
        // 简化：以签发时刻作为认证时刻（不单独记录登录时间）
        claims.put("auth_time", now);
        if (nonce != null && !nonce.isBlank()) {
            claims.put("nonce", nonce);
        }
        if (hasScope(scope, "profile")) {
            Object realName = user.get("real_name");
            claims.put("name", realName == null ? username : realName);
            claims.put("preferred_username", username);
        }
        if (hasScope(scope, "email") && user.get("email") != null) {
            claims.put("email", user.get("email"));
        }
        return OidcSupport.signJwt(claims, signingKey());
    }

    /* ---------- 辅助 ---------- */

    /**
     * 校验回调地址是否被允许。
     *
     * <p>oauth_client.redirect_uri 支持用英文逗号登记多个回调地址（例如同一插件经
     * 不同入口访问时的回调），命中任意一个即通过。</p>
     */
    private boolean redirectUriAllowed(Map<String, Object> client, String redirectUri) {
        Object registered = client.get("redirect_uri");
        if (registered == null || redirectUri == null) {
            return false;
        }
        for (String candidate : String.valueOf(registered).split(",")) {
            if (candidate.trim().equals(redirectUri)) {
                return true;
            }
        }
        return false;
    }

    private Map<String, Object> lookupClient(String clientId) {
        if (clientId == null) {
            return null;
        }
        return jdbc.queryForList(
                "SELECT client_id, client_secret, redirect_uri, client_name, client_type "
                        + "FROM oauth_client WHERE client_id = ?",
                clientId).stream().findFirst().orElse(null);
    }

    /** 复用核心会话表 access_token 判断资源所有者身份（Cookie 或 Bearer）。 */
    private String resolveSessionUser(ServerRequest request) {
        String token = null;
        String auth = request.headers().asHttpHeaders().getFirst("Authorization");
        if (auth != null && auth.startsWith("Bearer ")) {
            token = auth.substring(7);
        } else {
            jakarta.servlet.http.Cookie cookie = request.cookies().getFirst("nm_token");
            if (cookie != null) {
                token = cookie.getValue();
            }
        }
        if (token == null) {
            return null;
        }
        List<String> users = jdbc.queryForList(
                "SELECT username FROM access_token WHERE token = ? AND expires_at > now()",
                String.class, token);
        return users.isEmpty() ? null : users.get(0);
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    /** 新版 Google 风格的授权确认页（左品牌 + 右授权信息，双栏卡片）。 */
    private String consentPage(Map<String, Object> client, Map<String, Object> user,
                               String redirectUri, String state, String scope, String nonce,
                               String codeChallenge, String challengeMethod) {
        // 客户端展示名优先从 Halo 站点读取（RSS 频道标题 = 站点名），失败回退 oauth_client.client_name
        String appName = resolveAppName(client, redirectUri);
        String username = String.valueOf(user.get("username"));
        String clientId = String.valueOf(client.get("client_id"));
        // 切换账号：退出后回到登录页，登录成功再回跳本授权页（保留 PKCE / scope 等全部参数）
        String authorizeHere = authorizeUrl(clientId, redirectUri, state, scope, nonce,
                codeChallenge, challengeMethod);
        String switchUrl = "/login.html?redirect=" + enc(authorizeHere);
        // 用占位符替换而非 String.formatted：模板含 CSS 的 % 与内联 SVG 的 %3C，
        // 直接格式化会把 %3C 解析成 %c 导致 IllegalFormatConversionException。
        return """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>登录 - {{appName}}</title>
<link rel="icon" href="/img/favicon.ico">
<script src="/theme.js?v=20270102-1"></script>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0;
      font-family: var(--nm-font-family-base, Roboto, "PingFang SC", "Microsoft YaHei", Arial, sans-serif); }
  body { min-height: 100vh; background: var(--nm-color-auth-page-bg, #f0f4f9); display: flex; align-items: center;
         justify-content: center; padding: 32px 20px; color: var(--nm-color-text, #1f1f1f); }
  .shell { width: 100%; max-width: 1040px; }
  .card { background: var(--nm-color-surface, #fff); border-radius: var(--nm-radius-3xl, 28px); padding: 48px 56px 40px;
          display: grid; grid-template-columns: 1fr 1fr; gap: 56px; align-items: start; }
  /* 左栏：品牌 + 账号 */
  .brand { font-size: 34px; font-weight: 500; letter-spacing: -.5px; margin-bottom: 26px; }
  .brand span { display: inline-block; }
  .brand .g1 { color: #4285f4; } .brand .g2 { color: #ea4335; }
  .brand .g3 { color: #fbbc05; } .brand .g4 { color: #34a853; }
  h1 { font-size: 44px; font-weight: 400; letter-spacing: -.5px; margin-bottom: 26px; }
  .account-wrap { position: relative; display: inline-block; }
  .account { display: inline-flex; align-items: center; gap: 10px; border: 1px solid var(--nm-color-border, #dadce0);
             border-radius: var(--nm-radius-pill, 999px); padding: 6px 16px 6px 6px; background: var(--nm-color-surface, #fff);
             font: inherit; color: inherit; cursor: pointer; text-align: left; }
  .account:hover { background: var(--nm-color-surface-hover, #f8fafd); box-shadow: var(--nm-shadow-md, 0 1px 2px rgba(60,64,67,.15)); }
  .avatar { width: 30px; height: 30px; border-radius: 50%; background: var(--nm-color-primary-soft, #c2d7fb); color: var(--nm-color-primary, #1a3c8a);
            display: flex; align-items: center; justify-content: center;
            font-size: 14px; font-weight: 600; flex: 0 0 auto; }
  .account .who { font-size: 14px; color: var(--nm-color-text, #1f1f1f); }
  .account .who small { color: var(--nm-color-text-muted, #5e5e5e); font-size: 13px; }
  .account .caret { color: var(--nm-color-text-muted, #5e5e5e); font-size: 11px; transition: transform .15s ease; }
  .account-wrap.open .account .caret { transform: rotate(180deg); }
  /* 账号下拉菜单 */
  .account-menu { position: absolute; top: calc(100% + 8px); left: 0; min-width: 300px;
                  background: var(--nm-color-surface, #fff); border: 1px solid var(--nm-color-border, #dadce0);
                  border-radius: var(--nm-radius-xxl, 18px);
                  box-shadow: var(--nm-shadow-lg, 0 8px 28px rgba(60,64,67,.18)); padding: 8px; z-index: 20; }
  .account-menu[hidden] { display: none; }
  .account-item { display: flex; align-items: center; gap: 12px; padding: 10px 12px;
                  border-radius: var(--nm-radius-xl, 12px); color: var(--nm-color-text, #1f1f1f); text-decoration: none;
                  font-size: 14px; cursor: pointer; }
  .account-item:hover { background: var(--nm-color-surface-hover, #f1f3f4); }
  .account-item .who small { color: var(--nm-color-text-muted, #5e5e5e); font-size: 13px; }
  .account-item .check { margin-left: auto; color: var(--nm-color-primary, #1a73e8); font-weight: 700; }
  .account-item .avatar.ghost { background: var(--nm-color-surface-hover, #f1f3f4); color: var(--nm-color-text-muted, #5e5e5e); font-weight: 500;
                                font-size: 18px; }
  .account-divider { height: 1px; background: var(--nm-color-border-subtle, #e8eaed); margin: 6px 4px; }
  /* 右栏：说明 + 权限 + 按钮 */
  .notice { display: flex; gap: 12px; background: var(--nm-color-primary-soft, #d3e3fd); border-radius: 14px;
            padding: 16px 18px; font-size: 14px; line-height: 1.5; color: var(--nm-color-info-text, #0b2f6b); }
  .notice .i { flex: 0 0 auto; width: 18px; height: 18px; border-radius: 50%;
               background: var(--nm-color-primary, #0b57d0); color: var(--nm-color-on-primary, #fff);
               font-size: 12px; font-weight: 700;
               display: flex; align-items: center; justify-content: center; margin-top: 1px; }
  .step { font-size: 16px; margin: 26px 0 14px; }
  .perms { display: flex; flex-direction: column; gap: 12px; margin-bottom: 30px; }
  .perm { display: flex; gap: 10px; align-items: flex-start; font-size: 14px; color: var(--nm-color-text-muted, #444746); }
  .perm .tick { flex: 0 0 auto; width: 18px; height: 18px; margin-top: 1px;
                color: var(--nm-color-primary, #1a73e8); font-weight: 700; }
  form { display: flex; align-items: center; justify-content: flex-end; gap: 8px;
         border-top: 1px solid var(--nm-color-border-subtle, #e8eaed); padding-top: 22px; }
  button { border: none; cursor: pointer; font-size: 14px; border-radius: 999px; }
  .deny { background: transparent; color: var(--nm-color-primary, #0b57d0); padding: 10px 18px; }
  .deny:hover { background: var(--nm-color-surface-hover, #f1f6fe); }
  .approve { background: var(--nm-color-primary, #0b57d0); color: var(--nm-color-on-primary, #fff); padding: 11px 26px; font-weight: 500; }
  .approve:hover { background: var(--nm-color-primary-hover, #0a4bb8); box-shadow: 0 1px 3px rgba(60,64,67,.3); }
  .foot { display: flex; align-items: center; justify-content: space-between;
          margin-top: 22px; padding: 0 8px; font-size: 12px; color: var(--nm-color-text-muted, #5e5e5e); }
  .foot .lang { display: inline-flex; align-items: center; gap: 6px; }
  .lang select { appearance: none; -webkit-appearance: none; border: none; background: transparent;
                 color: var(--nm-color-text-muted, #5e5e5e); font: inherit; font-size: 12px; padding: 4px 2px;
                 cursor: pointer; outline: none; border-radius: 6px; }
  .lang select:hover, .lang select:focus { color: var(--nm-color-text, #1f1f1f); }
  .lang .caret { font-size: 9px; color: var(--nm-color-text-muted, #5e5e5e); pointer-events: none; }
  @media (max-width: 780px) {
    .card { grid-template-columns: 1fr; gap: 30px; padding: 32px 26px 28px; border-radius: 20px; }
    h1 { font-size: 32px; }
    form { justify-content: space-between; }
  }
</style>
</head>
<body>
<div class="theme-corner" data-theme-switcher></div>
<div class="shell">
  <div class="card">
    <div class="left">
      <div class="brand"><span class="g1">N</span><span class="g2">M</span><span class="g3"> </span><span class="g4">Account</span></div>
      <h1>欢迎</h1>
      <div class="account-wrap" id="accountWrap">
        <button type="button" class="account" id="accountBtn" aria-haspopup="menu" aria-expanded="false">
          <div class="avatar">{{avatar}}</div>
          <div class="who">{{username}} <small>· NM Account</small></div>
          <div class="caret">▾</div>
        </button>
        <div class="account-menu" id="accountMenu" role="menu" hidden>
          <div class="account-item" role="menuitem" aria-current="true" tabindex="0">
            <div class="avatar">{{avatar}}</div>
            <div class="who">{{username}} <small>· NM Account</small></div>
            <div class="check">✓</div>
          </div>
          <div class="account-divider"></div>
          <a class="account-item" href="{{switchUrl}}" id="switchAccount" role="menuitem">
            <div class="avatar ghost">+</div>
            <div class="who">登录其他账号</div>
          </a>
        </div>
      </div>
    </div>
    <div class="right">
      <div class="notice">
        <div class="i">i</div>
        <div>「{{appName}}」希望获取您的 NM Account 账号信息，请确认后继续。</div>
      </div>
      <div class="step">如需继续操作，请先验证您的身份</div>
      <div class="perms">
        <div class="perm"><div class="tick">✓</div><div>您的姓名</div></div>
        <div class="perm"><div class="tick">✓</div><div>您的基本账号资料</div></div>
      </div>
      <form method="post" action="/oauth/authorize">
        <input type="hidden" name="client_id" value="{{clientId}}">
        <input type="hidden" name="redirect_uri" value="{{redirectUri}}">
        <input type="hidden" name="state" value="{{state}}">
        <input type="hidden" name="scope" value="{{scope}}">
        <input type="hidden" name="nonce" value="{{nonce}}">
        <input type="hidden" name="code_challenge" value="{{codeChallenge}}">
        <input type="hidden" name="code_challenge_method" value="{{challengeMethod}}">
        <button class="deny" name="action" value="deny" formnovalidate>取消</button>
        <button class="approve" name="action" value="approve">继续</button>
      </form>
    </div>
  </div>
  <div class="foot">
    <div class="lang">
      <select id="langSelect" aria-label="语言">
        <option value="zh-cn" selected>简体中文</option>
      </select>
      <span class="caret">▾</span>
    </div>
  </div>
</div>
<script>
  (function () {
    var wrap = document.getElementById('accountWrap');
    var btn = document.getElementById('accountBtn');
    var menu = document.getElementById('accountMenu');
    var switchLink = document.getElementById('switchAccount');

    function setOpen(open) {
      if (!wrap || !menu || !btn) { return; }
      menu.hidden = !open;
      wrap.classList.toggle('open', open);
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    }

    if (btn && menu && wrap) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        setOpen(menu.hidden);
      });
      document.addEventListener('click', function () { setOpen(false); });
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') { setOpen(false); }
      });
      menu.addEventListener('click', function (e) { e.stopPropagation(); });
    }

    // 「登录其他账号」：先退出当前会话，再回到登录页（登录后回跳本授权页）
    if (switchLink) {
      switchLink.addEventListener('click', function (e) {
        e.preventDefault();
        var target = switchLink.getAttribute('href');
        fetch('/api/logout', { method: 'POST', credentials: 'same-origin' })
          .catch(function () {})
          .then(function () { window.location.href = target; });
      });
    }
  })();
</script>
</body>
</html>
""".replace("{{appName}}", esc(appName))
                .replace("{{avatar}}", esc(initialOf(username)))
                .replace("{{username}}", esc(username))
                .replace("{{switchUrl}}", esc(switchUrl))
                .replace("{{clientId}}", esc(clientId))
                .replace("{{redirectUri}}", esc(redirectUri))
                .replace("{{state}}", esc(state))
                .replace("{{scope}}", esc(scope))
                .replace("{{nonce}}", esc(nonce))
                .replace("{{codeChallenge}}", esc(codeChallenge == null ? "" : codeChallenge))
                .replace("{{challengeMethod}}", esc(challengeMethod == null ? "" : challengeMethod));
    }

    /** 站点名缓存：origin → (站点名, 过期时间)，10 分钟刷新一次，避免授权页每次外呼 Halo。 */
    private static final long SITE_NAME_TTL_MS = 10 * 60 * 1000L;
    private final java.util.concurrent.ConcurrentHashMap<String, CachedSiteName>
            siteNameCache = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.net.http.HttpClient siteNameHttp = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofSeconds(3)).build();

    private record CachedSiteName(String name, long expiresAt) {
    }

    /**
     * 解析客户端展示名：优先从 Halo 站点读取（RSS 频道标题 = 站点名，
     * 例如「2907基地」），读取失败回退 oauth_client.client_name，再回退 client_id。
     */
    private String resolveAppName(Map<String, Object> client, String redirectUri) {
        String fallback = fallbackAppName(client);
        String origin = originOf(redirectUri);
        if (origin == null) {
            return fallback;
        }
        long now = System.currentTimeMillis();
        CachedSiteName cached = siteNameCache.get(origin);
        if (cached != null && cached.expiresAt() > now) {
            return cached.name() != null ? cached.name() : fallback;
        }
        String name = fetchSiteTitle(origin);
        siteNameCache.put(origin, new CachedSiteName(name, now + SITE_NAME_TTL_MS));
        return name != null ? name : fallback;
    }

    private String fallbackAppName(Map<String, Object> client) {
        Object name = client.get("client_name");
        String s = name == null ? "" : String.valueOf(name).trim();
        if (s.isEmpty()) {
            s = String.valueOf(client.get("client_id"));
        }
        return s;
    }

    private String originOf(String redirectUri) {
        try {
            URI uri = URI.create(redirectUri);
            if (uri.getScheme() == null || uri.getAuthority() == null) {
                return null;
            }
            return uri.getScheme() + "://" + uri.getAuthority();
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    /** 从站点 RSS 频道标题读取站点名（3s 超时，任何失败返回 null 走回退）。 */
    private String fetchSiteTitle(String origin) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(origin + "/rss.xml"))
                    .timeout(java.time.Duration.ofSeconds(3))
                    .header("Accept", "application/rss+xml, application/xml, text/xml")
                    .GET().build();
            HttpResponse<String> response = siteNameHttp
                    .send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                return null;
            }
            String body = response.body();
            int start = body.indexOf("<title>");
            int end = body.indexOf("</title>");
            if (start < 0 || end <= start) {
                return null;
            }
            String title = body.substring(start + "<title>".length(), end).trim();
            return title.isEmpty() ? null : title;
        } catch (Exception ex) {
            return null;
        }
    }

    /**
     * 卡片式人性化错误页：替代裸 JSON（如 {"error":"unauthorized"}），
     * title + 说明文案 + 主/次操作按钮（label 为 null 时省略对应按钮）。
     */
    private String errorPage(String title, String message,
                             String primaryLabel, String primaryHref,
                             String secondaryLabel, String secondaryHref) {
        String primary = primaryLabel == null ? "" : """
            <a class="primary" href="{{primaryHref}}">{{primaryLabel}}</a>""";
        String secondary = secondaryLabel == null ? "" : """
            <a class="ghost" href="{{secondaryHref}}">{{secondaryLabel}}</a>""";
        return """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{title}} - NM Account</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0;
      font-family: Roboto, "PingFang SC", "Microsoft YaHei", Arial, sans-serif; }
  body { min-height: 100vh; background: #f0f4f9; display: flex; align-items: center;
         justify-content: center; padding: 24px; color: #1f1f1f; }
  .card { width: min(460px, 100%); background: #fff; border-radius: 16px;
          box-shadow: 0 10px 40px rgba(15,23,42,.10); padding: 34px 32px; text-align: center; }
  .icon { width: 56px; height: 56px; margin: 0 auto 18px; border-radius: 50%;
          background: #d3e3fd; color: #0b57d0; display: flex; align-items: center;
          justify-content: center; font-size: 28px; font-weight: 700; }
  h1 { font-size: 19px; margin: 0 0 12px; }
  p { margin: 0; color: #4b5563; font-size: 14px; line-height: 1.8; }
  .actions { display: flex; gap: 12px; justify-content: center; margin-top: 26px; }
  a { text-decoration: none; padding: 10px 20px; border-radius: 10px; font-size: 14px;
      font-weight: 600; }
  .primary { background: #0b57d0; color: #fff; }
  .primary:hover { background: #0a4bb8; }
  .ghost { border: 1px solid #e2e8f0; color: #374151; }
  .ghost:hover { background: #f8fafc; }
</style>
</head>
<body>
<div class="card">
  <div class="icon">i</div>
  <h1>{{title}}</h1>
  <p>{{message}}</p>
  <div class="actions">{{primary}}{{secondary}}</div>
</div>
</body>
</html>
"""
                .replace("{{title}}", esc(title))
                .replace("{{message}}", esc(message))
                .replace("{{primary}}", primary)
                .replace("{{secondary}}", secondary)
                .replace("{{primaryHref}}", esc(primaryHref == null ? "/" : primaryHref))
                .replace("{{primaryLabel}}", esc(primaryLabel == null ? "" : primaryLabel))
                .replace("{{secondaryHref}}", esc(secondaryHref == null ? "/" : secondaryHref))
                .replace("{{secondaryLabel}}", esc(secondaryLabel == null ? "" : secondaryLabel));
    }

    /** 取首字符并大写，用于头像占位。 */
    private static String initialOf(String value) {
        if (value == null || value.isEmpty()) {
            return "?";
        }
        return value.substring(0, 1).toUpperCase();
    }

    /** 与核心一致的真实 IP 解析优先级。 */
    private static String clientIp(ServerRequest request) {
        var headers = request.headers().asHttpHeaders();
        String cf = headers.getFirst("CF-Connecting-IP");
        if (cf != null && !cf.isBlank()) return cf.trim();
        String real = headers.getFirst("X-Real-IP");
        if (real != null && !real.isBlank()) return real.trim();
        String fwd = headers.getFirst("X-Forwarded-For");
        if (fwd != null && !fwd.isBlank()) {
            String[] parts = fwd.split(",");
            return parts[parts.length - 1].trim();
        }
        return request.remoteAddress().map(a -> a.getHostString()).orElse("未知 IP");
    }

    private record DeviceInfo(String device, String os, String browser) {
    }

    private static DeviceInfo parseDevice(String ua) {
        if (ua == null || ua.isBlank()) return new DeviceInfo("未知设备", "未知系统", "未知浏览器");
        String os = ua.contains("iPhone") || ua.contains("iPad") ? "iOS"
                : ua.contains("Android") ? "Android"
                : ua.contains("Mac OS X") || ua.contains("Macintosh") ? "macOS"
                : ua.contains("Windows") ? "Windows"
                : ua.contains("Linux") ? "Linux" : "未知系统";
        String device = ua.contains("iPad") ? "iPad"
                : ua.contains("iPhone") ? "iPhone"
                : ua.contains("Mobile") || ua.contains("Android") ? "手机"
                : ua.contains("Macintosh") || ua.contains("Mac OS X") ? "Mac"
                : ua.contains("Windows") ? "Windows 电脑"
                : ua.contains("Linux") ? "Linux 电脑" : "其他设备";
        String browser = ua.contains("Edg/") ? "Edge"
                : ua.contains("OPR/") || ua.contains("Opera") ? "Opera"
                : ua.contains("Firefox/") ? "Firefox"
                : ua.contains("Chrome/") || ua.contains("CriOS/") ? "Chrome"
                : ua.contains("Safari/") ? "Safari"
                : ua.contains("curl/") ? "curl" : "其他浏览器";
        return new DeviceInfo(device, os, browser);
    }

    /** OAuth 授权换令牌时留痕并生成登录提醒（5 分钟内同 IP 去重）。 */
    private void recordLoginEvent(String username, String clientId, String ip, String ua, String device) {
        DeviceInfo d = parseDevice(ua);
        String safeIp = ip == null || ip.isBlank() ? "未知 IP" : ip.trim();
        String safeUa = ua == null ? "" : ua.substring(0, Math.min(500, ua.length()));
        jdbc.update("INSERT INTO nm_login_event"
                        + "(username, event_type, client_id, ip, user_agent, device, os, browser, success, detail) "
                        + "VALUES (?,?,?,?,?,?,?,?,true,?)",
                username, "oauth", clientId, safeIp, safeUa, d.device(), d.os(), d.browser(),
                "授权应用：" + clientId);
        Integer recent = jdbc.queryForObject(
                "SELECT count(*) FROM nm_notification WHERE username = ? AND type = 'login_alert' "
                        + "AND created_at > now() - interval '5 minutes' AND body LIKE ?",
                Integer.class, username, "%" + safeIp + "%");
        if (recent != null && recent > 0) return;
        String clientName = clientId;
        List<String> names = jdbc.queryForList(
                "SELECT client_name FROM oauth_client WHERE client_id = ?", String.class, clientId);
        if (!names.isEmpty() && names.get(0) != null && !names.get(0).isBlank()) {
            clientName = names.get(0);
        }
        String body = "登录时间：" + TIME_FMT.format(Instant.now()) + " (GMT+8)\n"
                + device + " · " + d.browser() + " · " + safeIp;
        jdbc.update("INSERT INTO nm_notification(username, type, title, body, source) VALUES (?,?,?,?,?)",
                username, "login_alert", "登录提醒", body, clientName + " · NM Account");
    }

    /** HTML 转义，避免用户名/状态参数注入。 */
    private static String esc(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
