package com.nm.plugin.api;

import javax.sql.DataSource;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import org.springframework.web.servlet.function.HandlerFunction;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * 插件上下文 —— 宿主提供给插件的全部能力的唯一入口。
 *
 * <p>设计意图：插件不直接触碰 Spring 容器，而是通过该门面(Facade)完成
 * 路由注册、扩展点注册与资源获取，从而保证宿主对系统的整体可控性，
 * 并为将来替换为独立类加载器的热插拔机制留出余地。</p>
 */
public interface PluginContext {

    /** 获取宿主共享的数据源（PostgreSQL）。 */
    DataSource getDataSource();

    /**
     * 注册一条 HTTP 路由。建议插件路由统一挂在自己的命名空间下，
     * 例如 oauth 插件使用 /oauth/**。
     */
    PluginContext registerRoute(String pattern, String method,
                                HandlerFunction<ServerResponse> handler);

    /** 读取插件配置（来自 application.yml 中 plugins.&lt;id&gt; 节，或环境变量）。 */
    Map<String, String> getConfig();

    /**
     * 注册扩展点实现：向宿主登记某个扩展接口的实现。
     * 例如注册插件把空的 {@link RegistrationHandler} 挂到宿主上，
     * 由核心的 /api/register 端点统一委托调用。
     */
    <T> PluginContext registerExtension(Class<T> extensionType, T implementation);

    /** 查询某个扩展点当前已注册的实现（可能来自其他插件）。 */
    <T> Optional<T> getExtension(Class<T> extensionType);

    /**
     * 注册一个注册前置守卫（可存在多个，按注册顺序依次执行）。
     * 见 {@link RegistrationGuard}。
     */
    PluginContext registerGuard(RegistrationGuard guard);

    /** 获取所有已注册的守卫。 */
    List<RegistrationGuard> getGuards();

    /**
     * 获取敏感配置加解密能力（AES-GCM）。
     * 插件不应自行保存密钥，统一通过该能力处理 secret 类配置。
     */
    SecretCipher getSecretCipher();

    /** 记录日志（委托宿主统一日志格式）。 */
    PluginContext log(String message);
}
