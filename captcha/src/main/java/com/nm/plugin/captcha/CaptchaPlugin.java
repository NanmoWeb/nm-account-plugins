package com.nm.plugin.captcha;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nm.plugin.api.Plugin;
import com.nm.plugin.api.PluginContext;
import com.nm.plugin.api.RegistrationGuard;
import com.nm.plugin.api.RegistrationHandler;

import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * 人机验证插件（注册前置守卫）。
 *
 * <p>支持三种验证提供商，由 {@code captcha.provider} 切换：</p>
 * <ul>
 *   <li>{@code turnstile}：Cloudflare Turnstile（sitekey + secret）；</li>
 *   <li>{@code cap}：<a href="https://cap.js.org">Cap</a> 人机验证。默认<b>内置模式</b>——
 *       前端只加载 Cap 的核心 widget（含 wasm），挑战签发/兑换/令牌校验全部由本插件实现
 *       （{@code POST /api/captcha/cap/challenge}、{@code /redeem}），无需另建 Cap 服务；
 *       若额外填写了 {@code captcha.cap.endpoint} 则改走外部 Cap 实例的 siteverify；</li>
 *   <li>{@code none}：关闭（或不配置任何密钥时自动关闭）。</li>
 * </ul>
 *
 * <p>配置存于 {@code nm_setting}：</p>
 * <pre>
 *   captcha.provider             turnstile | cap | none
 *   captcha.turnstile.sitekey    公开参数，下发前端
 *   captcha.turnstile.secret     加密存储，仅服务端校验用
 *   captcha.cap.endpoint         可选：外部 Cap 服务地址；留空即内置模式
 *   captcha.cap.secret           可选：外部 Cap 服务密钥（内置模式不需要）
 *   captcha.cap.count            可选：挑战数量，默认 50（10–200）
 *   captcha.cap.size             可选：每个挑战的盐长度，默认 32（8–64）
 *   captcha.cap.difficulty       可选：目标前缀长度，默认 4（1–6）
 * </pre>
 *
 * <p>兼容 1.x 的旧键 {@code turnstile.sitekey} / {@code turnstile.secret}：未显式配置
 * {@code captcha.provider} 时，若旧键齐全则按 Turnstile 启用。</p>
 */
public class CaptchaPlugin implements Plugin {

    private static final String TURNSTILE_SITEVERIFY =
            "https://challenges.cloudflare.com/turnstile/v0/siteverify";

    /** 内置 Cap 端点的挂载前缀（前端 widget 的 data-cap-api-endpoint）。 */
    private static final String BUILTIN_CAP_PATH = "/api/captcha/cap/";

    private static final String KEY_PROVIDER = "captcha.provider";
    private static final String KEY_TS_SITEKEY = "captcha.turnstile.sitekey";
    private static final String KEY_TS_SECRET = "captcha.turnstile.secret";
    private static final String KEY_CAP_ENDPOINT = "captcha.cap.endpoint";
    private static final String KEY_CAP_SECRET = "captcha.cap.secret";
    private static final String KEY_CAP_COUNT = "captcha.cap.count";
    private static final String KEY_CAP_SIZE = "captcha.cap.size";
    private static final String KEY_CAP_DIFFICULTY = "captcha.cap.difficulty";

    /** 1.x 旧键，仅作兜底读取。 */
    private static final String LEGACY_SITEKEY = "turnstile.sitekey";
    private static final String LEGACY_SECRET = "turnstile.secret";

    private final ObjectMapper mapper = new ObjectMapper();
    private PluginContext ctx;
    private JdbcTemplate jdbc;
    private CapChallenge cap;

    @Override
    public String id() {
        return "captcha";
    }

    @Override
    public String name() {
        return "人机验证";
    }

    @Override
    public String version() {
        return "2.1.0";
    }

    @Override
    public void init(PluginContext context) {
        this.ctx = context;
        this.jdbc = new JdbcTemplate(context.getDataSource());
        this.cap = new CapChallenge(message -> ctx.log("[cap] " + message));

        // 1) 注册前置守卫（注册时校验 token）
        context.registerGuard(new CaptchaGuard());

        // 2) 公开路由：下发前端渲染所需参数（不含 secret）
        context.registerRoute("/api/captcha/config", "GET", request -> {
            String provider = provider();
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("enabled", isEnabled());
            body.put("provider", provider);
            if ("turnstile".equals(provider)) {
                body.put("sitekey", nullToEmpty(turnstileSitekey()));
            } else if ("cap".equals(provider)) {
                body.put("capEndpoint", capHttpEndpoint());
                body.put("capSelfHosted", isCapBuiltin());
            }
            return json(body);
        });

        // 3) 内置 Cap：挑战签发 / 兑换（前端 widget 直接调用，无需外部 Cap 服务）
        context.registerRoute("/api/captcha/cap/challenge", "POST",
                request -> capBuiltinGuard(() -> json(cap.issue(
                        intSetting(KEY_CAP_COUNT), intSetting(KEY_CAP_SIZE),
                        intSetting(KEY_CAP_DIFFICULTY)))));
        context.registerRoute("/api/captcha/cap/redeem", "POST", request -> {
            if (!capBuiltinReady()) {
                return error(404, "内置 Cap 未启用");
            }
            JsonNode body = readJson(request);
            if (body == null) {
                return error(400, "请求体解析失败");
            }
            List<Long> solutions = body.path("solutions").isArray()
                    ? CapChallenge.asLongs(mapper.convertValue(body.path("solutions"), List.class))
                    : null;
            return json(cap.redeem(body.path("token").asText(null), solutions));
        });

        // 4) 兼容旧页面：1.x 的 sitekey 路由（新页面已改用 /api/captcha/config）
        context.registerRoute("/api/turnstile/sitekey", "GET", request -> {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("enabled", isEnabled());
            body.put("sitekey", "turnstile".equals(provider()) ? nullToEmpty(turnstileSitekey()) : "");
            return json(body);
        });

        context.log("人机验证插件已挂载（提供方=" + provider()
                + (isCapBuiltin() ? "，内置挑战端点 " + BUILTIN_CAP_PATH : "")
                + "，注册前置守卫 + /api/captcha/config）");
    }

    /* ---------------- 内置 Cap 辅助 ---------------- */

    private ServerResponse capBuiltinGuard(java.util.function.Supplier<ServerResponse> action) {
        if (!capBuiltinReady()) {
            return error(404, "内置 Cap 未启用");
        }
        try {
            return action.get();
        } catch (IllegalStateException e) {
            return error(429, e.getMessage());
        }
    }

    /** 当前请求是否由本站内置 Cap 端点处理（provider=cap 且未配置外部地址）。 */
    private boolean capBuiltinReady() {
        return "cap".equals(provider()) && isCapBuiltin();
    }

    private boolean isCapBuiltin() {
        return isBlank(setting(KEY_CAP_ENDPOINT));
    }

    /** 下发给前端的 Cap 端点：内置走同源相对路径，外部原样补齐结尾斜杠。 */
    private String capHttpEndpoint() {
        if (isCapBuiltin()) {
            return BUILTIN_CAP_PATH;
        }
        String value = setting(KEY_CAP_ENDPOINT).trim();
        return value.endsWith("/") ? value : value + "/";
    }

    private ServerResponse json(Object body) {
        return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private ServerResponse error(int status, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("error", message);
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private JsonNode readJson(org.springframework.web.servlet.function.ServerRequest request) {
        try {
            String raw = request.body(String.class);
            return isBlank(raw) ? null : mapper.readTree(raw);
        } catch (Exception e) {
            return null;
        }
    }

    private int intSetting(String key) {
        String value = setting(key);
        if (isBlank(value)) {
            return 0;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /* ---------------- 配置读取 ---------------- */

    /** 生效的提供商：显式配置优先，否则按旧键推断。 */
    private String provider() {
        String configured = setting(KEY_PROVIDER);
        if (configured != null && !configured.isBlank()) {
            String value = configured.trim().toLowerCase();
            return switch (value) {
                case "turnstile", "cap", "none" -> value;
                default -> "none";
            };
        }
        // 未显式配置：旧键齐全则沿用 Turnstile，避免升级后验证被静默关闭
        boolean legacyReady = !isBlank(setting(LEGACY_SITEKEY)) && !isBlank(setting(LEGACY_SECRET));
        return legacyReady ? "turnstile" : "none";
    }

    private String turnstileSitekey() {
        String value = setting(KEY_TS_SITEKEY);
        return isBlank(value) ? setting(LEGACY_SITEKEY) : value;
    }

    private String turnstileSecret() {
        String value = setting(KEY_TS_SECRET);
        return isBlank(value) ? setting(LEGACY_SECRET) : value;
    }

    private String capSecret() {
        return setting(KEY_CAP_SECRET);
    }

    /** 是否已配置完整（提供商就绪且对应密钥齐全才启用）。 */
    private boolean isEnabled() {
        return switch (provider()) {
            case "turnstile" -> !isBlank(turnstileSitekey()) && !isBlank(turnstileSecret());
            // Cap 内置模式不依赖任何外部配置；外部模式才要求 endpoint + secret
            case "cap" -> isCapBuiltin()
                    || (!isBlank(setting(KEY_CAP_ENDPOINT)) && !isBlank(capSecret()));
            default -> false;
        };
    }

    private String setting(String key) {
        List<String> values = jdbc.queryForList(
                "SELECT setting_value FROM nm_setting WHERE setting_key = ?", String.class, key);
        if (values.isEmpty()) {
            return null;
        }
        String value = values.get(0);
        // secret 类配置以密文入库，读取时解密（历史明文会被原样返回，便于平滑迁移）
        if (key.endsWith(".secret") && value != null) {
            String decrypted = ctx.getSecretCipher().decrypt(value);
            // 解密失败（密钥不匹配）按「未配置」处理：宁可降级为关闭验证，
            // 也不要把哨兵值当密钥发去 siteverify 导致所有注册被拒。
            return com.nm.plugin.api.SecretCipher.DECRYPT_FAILED.equals(decrypted)
                    ? null : decrypted;
        }
        return value;
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    /* ---------------- 守卫与校验 ---------------- */

    /** 注册前置守卫：按提供商校验 token。 */
    private class CaptchaGuard implements RegistrationGuard {

        @Override
        public String id() {
            return "captcha";
        }

        @Override
        public String validate(RegistrationHandler.RegistrationRequest request) {
            if (!isEnabled()) {
                return null; // 未配置 → 不启用，直接放行
            }
            String token = request.turnstileToken();
            if (isBlank(token)) {
                return "请完成人机验证";
            }
            boolean pass = switch (provider()) {
                case "turnstile" -> verifyTurnstile(token);
                case "cap" -> verifyCap(token);
                default -> true;
            };
            return pass ? null : "人机验证未通过，请重试";
        }
    }

    /** Cloudflare Turnstile：表单 POST siteverify。 */
    private boolean verifyTurnstile(String token) {
        try {
            HttpClient client = HttpClient.newHttpClient();
            String form = "secret=" + urlenc(turnstileSecret()) + "&response=" + urlenc(token);
            HttpRequest request = HttpRequest.newBuilder(URI.create(TURNSTILE_SITEVERIFY))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form))
                    .build();
            HttpResponse<String> response =
                    client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                ctx.log("Turnstile siteverify 返回非 200: " + response.statusCode());
                return false;
            }
            JsonNode node = mapper.readTree(response.body());
            return node.path("success").asBoolean(false);
        } catch (Exception e) {
            ctx.log("Turnstile 校验异常: " + e.getMessage());
            return false;
        }
    }

    /**
     * Cap：内置模式直接本地校验一次性令牌；外部模式 JSON POST 到 {@code <endpoint>siteverify}。
     *
     * <p>外部请求体 {@code {"secret":"...","response":"<token>"}}，响应 {@code {"success":true}}。</p>
     */
    private boolean verifyCap(String token) {
        if (isCapBuiltin()) {
            return cap.verifyAndConsume(token);
        }
        try {
            String endpoint = capHttpEndpoint();
            String payload = mapper.writeValueAsString(Map.of(
                    "secret", capSecret(),
                    "response", token));
            HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint + "siteverify"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload))
                    .build();
            HttpResponse<String> response =
                    HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                ctx.log("Cap siteverify 返回非 200: " + response.statusCode());
                return false;
            }
            JsonNode node = mapper.readTree(response.body());
            return node.path("success").asBoolean(false);
        } catch (Exception e) {
            ctx.log("Cap 校验异常: " + e.getMessage());
            return false;
        }
    }

    private static String urlenc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }
}
