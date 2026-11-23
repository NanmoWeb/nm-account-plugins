package com.nm.plugin.api;

/**
 * 敏感配置加解密能力。
 *
 * <p>某些第三方凭据（如 Cloudflare Turnstile 的 secret）必须能还原成明文去调用远端接口，
 * 因此不能像密码那样做单向哈希。这类值以 AES-GCM 加密后存入 {@code nm_setting}，
 * 由宿主统一提供密钥管理，插件只通过本接口加解密，不接触密钥本身。</p>
 *
 * <p>实现需保证：同一个明文重复加密得到不同密文（随机 IV），且 {@link #decrypt(String)}
 * 对非密文输入（历史遗留明文）原样返回，便于平滑迁移。</p>
 */
public interface SecretCipher {

    /**
     * 解密失败时的哨兵值。
     *
     * <p>不能用空串表示失败：空串在业务上意味着「用户主动清空该配置」，
     * 一旦把解密失败当成空串，管理页会显示为空，保存时就会把原密文覆盖掉，
     * 造成不可逆的配置丢失。调用方必须把该哨兵值当作「读取失败」处理。</p>
     */
    String DECRYPT_FAILED = "!decrypt-failed!";

    /** 加密明文，返回可直接入库的字符串。 */
    String encrypt(String plain);

    /** 解密入库值；若输入不是本实现产生的密文，则原样返回。 */
    String decrypt(String stored);

    /** 判断某个入库值是否已是密文。 */
    boolean isEncrypted(String stored);
}
