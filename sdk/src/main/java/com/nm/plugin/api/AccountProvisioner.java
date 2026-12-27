package com.nm.plugin.api;

/**
 * 扩展点：宿主账户创建能力。
 *
 * <p>供不经过 {@link RegistrationHandler} 的独立注册流程（如外校试点邀请码注册）复用
 * 宿主的密码哈希、账号落库与查询码发放逻辑，避免插件各自实现导致口径不一致
 * （例如哈希算法、查询码格式）。</p>
 *
 * <p>通过 {@link PluginContext#getExtension(Class)} 取得。</p>
 */
public interface AccountProvisioner {

    /** 用户名是否已存在（忽略大小写，与注册插件的查重口径一致）。 */
    boolean usernameExists(String username);

    /**
     * 创建普通账号（{@code role=user}），密码由宿主哈希后存储。
     *
     * @param account 新账号信息
     * @return 新用户 ID
     * @throws org.springframework.dao.DuplicateKeyException 用户名并发冲突时
     */
    long createUser(NewAccount account);

    /**
     * 为账号生成并保存申请查询码（{@code NM-} 开头 8 位），返回查询码；
     * 账号已有查询码时直接返回已有值。
     */
    String issueApplyCode(long userId);

    /**
     * 新账号信息。
     *
     * @param username  用户名
     * @param password  明文密码（由宿主负责哈希）
     * @param realName  真实姓名
     * @param studentNo 学号，可为 {@code null}（外校试点账号不参与学号体系）
     * @param schoolId  所属学校代码，可为 {@code null}（本校账号）
     * @param rep       是否为试点学校负责人
     */
    record NewAccount(String username, String password, String realName,
                      String studentNo, String schoolId, boolean rep) {

        /** 本校普通账号（无学号、无学校归属）。 */
        public NewAccount(String username, String password, String realName) {
            this(username, password, realName, null, null, false);
        }
    }
}
