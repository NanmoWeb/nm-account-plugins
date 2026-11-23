package com.nm.plugin.api;

/**
 * 扩展点：注册业务逻辑。
 *
 * <p>注册模块以插件/脚本方式实现。核心模块暴露 <code>POST /api/register</code>，
 * 内部委托给本接口的实现；未加载任何实现时返回"注册模块未启用"。</p>
 *
 * <p>注册要求：不填邮箱；提供真实姓名；二选一提供学生证号或借书证号
 * （学生证号功能尚未完工；借书证号须为 9 位数字：4 位届数 + 2 位班级 + 2 位学号 + 1 位校验码）。</p>
 */
public interface RegistrationHandler {

    /** 证件类型：借书证号。 */
    String CARD_TYPE_LIBRARY = "library";
    /** 证件类型：学生证号。 */
    String CARD_TYPE_STUDENT = "student";

    /**
     * 执行用户注册。
     *
     * @param request 注册请求（用户名、密码、真实姓名、证件类型、证件号）
     * @return 注册结果（成功时包含用户 ID）
     */
    RegistrationResult register(RegistrationRequest request);

    /**
     * 注册请求数据载体。
     *
     * @param username   用户名
     * @param password   密码（明文，由实现方负责哈希存储）
     * @param realName   真实姓名
     * @param cardType   证件类型：{@link #CARD_TYPE_LIBRARY} 或 {@link #CARD_TYPE_STUDENT}
     * @param cardNumber 证件号
     * @param turnstileToken 可选：Cloudflare Turnstile 校验令牌（未启用时为 null）
     */
    record RegistrationRequest(String username, String password, String realName,
                               String cardType, String cardNumber, String turnstileToken) {
    }

    /** 注册结果。 */
    record RegistrationResult(boolean success, Long userId, String message) {
        public static RegistrationResult ok(Long userId, String message) {
            return new RegistrationResult(true, userId, message);
        }

        public static RegistrationResult fail(String message) {
            return new RegistrationResult(false, null, message);
        }
    }
}
