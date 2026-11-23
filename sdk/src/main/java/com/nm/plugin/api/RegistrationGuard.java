package com.nm.plugin.api;

/**
 * 扩展点：注册前置守卫（Guard）。
 *
 * <p>在注册主逻辑（{@link RegistrationHandler}）执行之前，宿主会依次运行所有
 * 已注册的守卫；任一守卫返回非空错误信息即拦截本次注册，不再进入主逻辑。</p>
 *
 * <p>典型用途：Cloudflare Turnstile 等人机验证、风控、黑白名单、频率限制等。
 * 守卫之间互不耦合，按注册顺序执行，实现可插拔扩展。</p>
 */
public interface RegistrationGuard {

    /** 守卫全局唯一 ID（如 "turnstile"），用于日志与排查。 */
    String id();

    /**
     * 校验注册请求。
     *
     * @param request 注册请求（含用户名、证件号、以及可选的人机验证 token 等）
     * @return 通过返回 {@code null}；不通过返回给用户展示的错误提示
     */
    String validate(RegistrationHandler.RegistrationRequest request);
}
