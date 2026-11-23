package com.nm.plugin.turnstile;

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
 * Cloudflare Turnstile 人机验证插件。
 *
 * <p>通过「注册前置守卫」扩展点接入：在注册主逻辑执行前校验 Turnstile token，
 * 未通过则拦截注册。sitekey / secret 由管理员在管理后台配置，存储于通用配置表
 * {@code nm_setting}（键 {@code turnstile.sitekey} / {@code turnstile.secret}）。</p>
 *
 * <p>公开路由 {@code GET /api/turnstile/sitekey} 仅暴露 sitekey（公开参数），
 * 供注册页渲染 Turnstile 组件；secret 永不下发前端。未配置时守卫放行（不启用验证）。</p>
 */
public class TurnstilePlugin implements Plugin {

    private static final String SITEVERIFY_URL =
            "https://challenges.cloudflare.com/turnstile/v0/siteverify";

    private static final String KEY_SITEKEY = "turnstile.sitekey";
    private static final String KEY_SECRET = "turnstile.secret";

    private final ObjectMapper mapper = new ObjectMapper();
    private PluginContext ctx;
    private JdbcTemplate jdbc;

    @Override
    public String id() {
        return "turnstile";
    }

    @Override
    public String name() {
        return "Cloudflare Turnstile 验证";
    }

    @Override
    public String version() {
        return "1.0.0";
    }

    @Override
    public void init(PluginContext context) {
        this.ctx = context;
        this.jdbc = new JdbcTemplate(context.getDataSource());

        // 1) 注册前置守卫（注册时校验 token）
        context.registerGuard(new TurnstileGuard());

        // 2) 注册公开路由：返回 sitekey（供前端渲染组件）
        context.registerRoute("/api/turnstile/sitekey", "GET", request -> {
            String sitekey = setting(KEY_SITEKEY);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("enabled", isEnabled());
            body.put("sitekey", sitekey == null ? "" : sitekey);
            return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).body(body);
        });

        context.log("Turnstile 插件已挂载（注册前置守卫 + sitekey 公开路由）");
    }

    /** 是否已配置完整（sitekey 与 secret 均非空才启用）。 */
    private boolean isEnabled() {
        return !isBlank(setting(KEY_SITEKEY)) && !isBlank(setting(KEY_SECRET));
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

    /** 注册前置守卫：Turnstile token 校验。 */
    private class TurnstileGuard implements RegistrationGuard {

        @Override
        public String id() {
            return "turnstile";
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
            return verify(token) ? null : "人机验证未通过，请重试";
        }
    }

    /** 调用 Cloudflare siteverify 校验 token。 */
    private boolean verify(String token) {
        try {
            HttpClient client = HttpClient.newHttpClient();
            String form = "secret=" + urlenc(setting(KEY_SECRET))
                    + "&response=" + urlenc(token);
            HttpRequest request = HttpRequest.newBuilder(URI.create(SITEVERIFY_URL))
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

    private static String urlenc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
