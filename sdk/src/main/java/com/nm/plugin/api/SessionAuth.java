package com.nm.plugin.api;

import org.springframework.web.servlet.function.ServerRequest;

/**
 * 扩展点：宿主会话鉴权。
 *
 * <p>宿主以扩展点形式提供给插件的能力。插件无需自己解析 {@code nm_token} Cookie、
 * 无需直接查询 {@code access_token} / {@code nm_user} 表判断身份，只要通过
 * {@link PluginContext#getExtension(Class)} 取得本接口即可；宿主日后调整会话存储方式时，
 * 插件无须改动。</p>
 *
 * <p>插件注册路由时拿到的 {@link ServerRequest} 可直接传入以下方法。</p>
 */
public interface SessionAuth {

    /**
     * 解析请求携带的登录会话（{@code nm_token} Cookie 或 {@code Authorization: Bearer}），
     * 返回对应用户名；未登录或令牌已失效返回 {@code null}。
     */
    String currentUsername(ServerRequest request);

    /** 查询用户角色（{@code admin} / {@code user} 等）；账号不存在返回 {@code null}。 */
    String roleOf(String username);

    /** 当前请求是否来自管理员（已登录且角色为 {@code admin}）。 */
    default boolean isAdmin(ServerRequest request) {
        String username = currentUsername(request);
        return username != null && "admin".equalsIgnoreCase(roleOf(username));
    }
}
