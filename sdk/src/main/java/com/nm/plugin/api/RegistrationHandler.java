package com.nm.plugin.api;

/**
 * 扩展点：注册业务逻辑。
 *
 * <p>注册模块以插件/脚本方式实现。核心模块暴露 <code>POST /api/register</code>，
 * 内部委托给本接口的实现；未加载任何实现时返回"注册模块未启用"。</p>
 *
 * <p>注册要求：不填邮箱；提供真实姓名；二选一提供学籍号或借书证号：</p>
 * <ul>
 *   <li>学籍号：完整 19 位（11 位固定前缀 + 4 位级数 + 4 位全班顺次序号），
 *       页面只采集后六位；必须同时提供性别，用于校验顺次序号对应的性别；</li>
 *   <li>借书证号：9 位数字（4 位届数 + 2 位班级 + 2 位序号 + 1 位校验码）。</li>
 * </ul>
 *
 * <p>两种证件都会派生出 8 位学号（借书证号去掉校验位），作为学生的业务主键。</p>
 */
public interface RegistrationHandler {

    /** 证件类型：借书证号。 */
    String CARD_TYPE_LIBRARY = "library";
    /** 证件类型：学籍号（2026 级起开放，页面只采集后六位）。 */
    String CARD_TYPE_STUDENT = "student";

    /** 性别取值：男。 */
    String GENDER_MALE = "male";
    /** 性别取值：女。 */
    String GENDER_FEMALE = "female";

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
     * @param gender     性别：{@link #GENDER_MALE} / {@link #GENDER_FEMALE}；
     *                   学籍号注册时必填，借书证号注册时可为 null（由序号推断）
     * @param turnstileToken 可选：Cloudflare Turnstile 校验令牌（未启用时为 null）
     */
    record RegistrationRequest(String username, String password, String realName,
                               String cardType, String cardNumber, String gender,
                               String turnstileToken) {

        /** 兼容不含性别的旧调用方。 */
        public RegistrationRequest(String username, String password, String realName,
                                   String cardType, String cardNumber, String turnstileToken) {
            this(username, password, realName, cardType, cardNumber, null, turnstileToken);
        }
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
