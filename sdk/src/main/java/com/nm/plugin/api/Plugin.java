package com.nm.plugin.api;

/**
 * 插件生命周期接口 —— 所有插件统一实现的入口契约。
 *
 * <p>加载机制：宿主(nm-core)在启动时通过 {@link java.util.ServiceLoader}
 * 按 SPI 方式发现 classpath 上所有 {@code META-INF/services/com.nm.plugin.api.Plugin}
 * 声明的实现类，依次调用 {@link #init(PluginContext)} 完成注册。</p>
 *
 * <p>职责边界：插件只通过 {@link PluginContext} 暴露的能力与宿主交互，
 * 不得反向依赖 nm-core 的内部实现。</p>
 */
public interface Plugin {

    /** 插件全局唯一 ID（如 "oauth-server"、"register"），用于路由命名空间与日志追踪。 */
    String id();

    /** 人类可读名称，用于管理端展示。 */
    String name();

    /** 插件版本号。 */
    String version();

    /**
     * 插件初始化：在此注册路由、扩展点实现或读取配置。
     * 宿主保证在 Spring 容器就绪后、开始对外服务前调用一次。
     */
    void init(PluginContext context);

    /** 插件销毁回调，宿主停机时调用，用于释放资源。 */
    default void destroy() {
    }
}
