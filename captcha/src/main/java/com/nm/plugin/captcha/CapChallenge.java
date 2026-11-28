package com.nm.plugin.captcha;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * 内置 Cap 挑战签发/兑换/校验（对齐 {@code @cap.js/server} 4.x 协议）。
 *
 * <p>前端只加载 Cap 的核心 widget（含 wasm PoW），本站自己扮演 Cap 服务端：
 * 签发挑战 → 浏览器暴力求解 → 兑换一次性令牌 → 注册时校验，全程同源，
 * 不需要另外部署 Cap 实例，也不需要 siteverify 往返。</p>
 *
 * <p>协议要点（与 widget 0.0.8 完全对应）：</p>
 * <pre>
 *   POST {endpoint}challenge  → {"challenge":{"c":50,"s":32,"d":4},"token":"&lt;seed&gt;","expires":&lt;ms&gt;}
 *   POST {endpoint}redeem     ← {"token":"&lt;seed&gt;","solutions":[n1..nc]}
 *                             → {"success":true,"token":"&lt;id&gt;:&lt;vertoken&gt;","expires":&lt;ms&gt;}
 * </pre>
 *
 * <p>求解口径：对第 i 个挑战（i 从 1 开始）</p>
 * <pre>
 *   salt   = prng(seed + i,     s)
 *   target = prng(seed + i + "d", d)
 *   找到整数 n 使 sha256hex(salt + n) 以 target 开头
 * </pre>
 *
 * <p>校验口径：兑换令牌形如 {@code id:vertoken}，服务端存 {@code id + ":" + sha256hex(vertoken)}，
 * 命中即通过并立即删除（一次性，防重放）。</p>
 */
final class CapChallenge {

    /**
     * 默认参数：题量/盐长度与 Cap 服务端一致，难度取 3（约 4096 次哈希/题、总量 2^16）。
     *
     * <p>说明：难度 4（Cap 默认）对 GPU 机器人同样是毫秒级，真正的差距在浏览器侧体验——
     * 官方 widget 走 wasm 很快，但降级到主线程纯 JS 求解时要 20 秒以上。取 3 让两种路径
     * 都在可接受范围；需要更强难度可设置 {@code captcha.cap.difficulty=4}。</p>
     */
    static final int DEFAULT_COUNT = 50;
    static final int DEFAULT_SIZE = 32;
    static final int DEFAULT_DIFFICULTY = 3;

    /** 挑战有效期 10 分钟，令牌有效期 20 分钟（同 Cap 默认）。 */
    private static final long CHALLENGE_TTL_MS = 10 * 60 * 1000L;
    private static final long TOKEN_TTL_MS = 20 * 60 * 1000L;

    /** 内存上限，防止被刷爆（挑战很轻，但仍要兜底）。 */
    private static final int MAX_CHALLENGES = 20_000;
    private static final int MAX_TOKENS = 20_000;

    private final SecureRandom random = new SecureRandom();
    private final Map<String, Challenge> challenges = new ConcurrentHashMap<>();
    private final Map<String, Long> tokens = new ConcurrentHashMap<>();
    private final Consumer<String> log;
    private volatile long lastSweep;

    CapChallenge(Consumer<String> log) {
        this.log = log;
    }

    private record Challenge(int c, int s, int d, long expires) { }

    /* ---------------- 接口 ---------------- */

    /** 签发挑战。返回可直接序列化的 map（字段与 Cap 一致）。 */
    Map<String, Object> issue(int count, int size, int difficulty) {
        sweepIfNeeded();
        if (challenges.size() >= MAX_CHALLENGES) {
            throw new IllegalStateException("挑战池已满，请稍后再试");
        }
        int c = clamp(count, 10, 200, DEFAULT_COUNT);
        int s = clamp(size, 8, 64, DEFAULT_SIZE);
        int d = clamp(difficulty, 1, 6, DEFAULT_DIFFICULTY);

        String seed = randomHex(25);
        long expires = System.currentTimeMillis() + CHALLENGE_TTL_MS;
        challenges.put(seed, new Challenge(c, s, d, expires));

        Map<String, Object> params = new LinkedHashMap<>();
        params.put("c", c);
        params.put("s", s);
        params.put("d", d);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("challenge", params);
        body.put("token", seed);
        body.put("expires", expires);
        return body;
    }

    /**
     * 兑换：校验解，签发一次性令牌。
     *
     * @return 成功时 {@code {"success":true,"token":..,"expires":..}}，
     *         失败时 {@code {"success":false,"error":".."}}
     */
    Map<String, Object> redeem(String seed, List<Long> solutions) {
        if (seed == null || seed.isBlank() || solutions == null) {
            return fail("Invalid body");
        }
        // 挑战一次一用：先摘除再校验（即便失败也不允许重试，避免无限试错）
        Challenge challenge = challenges.remove(seed);
        if (challenge == null || challenge.expires() < System.currentTimeMillis()) {
            return fail("Challenge invalid or expired");
        }
        if (solutions.size() < challenge.c()) {
            return fail("Invalid solution");
        }
        for (int i = 1; i <= challenge.c(); i++) {
            Long value = solutions.get(i - 1);
            if (value == null) {
                return fail("Invalid solution");
            }
            String salt = prng(seed + i, challenge.s());
            String target = prng(seed + i + "d", challenge.d());
            String hash = sha256Hex(salt + value);
            if (!hash.startsWith(target)) {
                return fail("Invalid solution");
            }
        }
        sweepIfNeeded();
        if (tokens.size() >= MAX_TOKENS) {
            // 清掉过期令牌后再兜底拒绝，正常流量不会走到这里
            sweep(true);
            if (tokens.size() >= MAX_TOKENS) {
                return fail("Too many pending verifications");
            }
        }
        String id = randomHex(8);
        String vertoken = randomHex(15);
        long expires = System.currentTimeMillis() + TOKEN_TTL_MS;
        tokens.put(id + ":" + sha256Hex(vertoken), expires);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("token", id + ":" + vertoken);
        body.put("expires", expires);
        return body;
    }

    /** 校验并消费一次性令牌（注册守卫生效点）。 */
    boolean verifyAndConsume(String token) {
        if (token == null || token.isBlank()) {
            return false;
        }
        int idx = token.indexOf(':');
        if (idx <= 0 || idx == token.length() - 1) {
            return false;
        }
        String id = token.substring(0, idx);
        String vertoken = token.substring(idx + 1);
        if (id.length() > 64 || vertoken.length() > 128) {
            return false; // 明显不是我们签发的，别浪费一次 SHA-256
        }
        String key = id + ":" + sha256Hex(vertoken);
        Long expires = tokens.remove(key);
        return expires != null && expires > System.currentTimeMillis();
    }

    /* ---------------- 协议算法 ---------------- */

    /**
     * 与 Cap 服务端一致的确定性 PRNG：FNV-1a 播种 + xorshift32 迭代，
     * 每轮输出 8 位十六进制，截断到 {@code length}。
     */
    static String prng(String seed, int length) {
        int state = fnv1a(seed);
        StringBuilder out = new StringBuilder(length + 8);
        while (out.length() < length) {
            state ^= state << 13;
            state ^= state >>> 17;
            state ^= state << 5;
            String hex = Integer.toHexString(state); // 无符号语义：走 32 位补码的十六进制
            out.append("0".repeat(8 - hex.length())).append(hex);
        }
        return out.substring(0, length);
    }

    private static int fnv1a(String str) {
        int hash = 0x811C9DC5; // 2166136261 的 32 位补码形式
        for (int i = 0; i < str.length(); i++) {
            hash ^= str.charAt(i);
            hash += (hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) + (hash << 24);
        }
        return hash;
    }

    static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    private String randomHex(int bytes) {
        byte[] buf = new byte[bytes];
        random.nextBytes(buf);
        return HexFormat.of().formatHex(buf);
    }

    /* ---------------- 过期清理 ---------------- */

    private void sweepIfNeeded() {
        long now = System.currentTimeMillis();
        if (now - lastSweep > 60_000L) {
            sweep(false);
        }
    }

    private void sweep(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && now - lastSweep <= 60_000L) {
            return;
        }
        lastSweep = now;
        int before = challenges.size() + tokens.size();
        challenges.entrySet().removeIf(e -> e.getValue().expires() < now);
        tokens.entrySet().removeIf(e -> e.getValue() < now);
        int removed = before - (challenges.size() + tokens.size());
        if (removed > 0 && log != null) {
            log.accept("清理过期挑战/令牌 " + removed + " 条");
        }
    }

    private static int clamp(int value, int min, int max, int fallback) {
        if (value <= 0) {
            return fallback;
        }
        return Math.max(min, Math.min(max, value));
    }

    private static Map<String, Object> fail(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("error", message);
        return body;
    }

    /** 供调试/测试：当前待兑换挑战数。 */
    int pendingChallenges() {
        return challenges.size();
    }

    /** 供调试/测试：当前未消费令牌数。 */
    int pendingTokens() {
        return tokens.size();
    }

    /** 便于单测：把字符串按十六进制解成 solution 列表。 */
    static List<Long> asLongs(List<?> raw) {
        List<Long> out = new ArrayList<>(raw.size());
        for (Object o : raw) {
            if (o instanceof Number n) {
                out.add(n.longValue());
            } else if (o instanceof String s) {
                try {
                    out.add(Long.parseLong(s));
                } catch (NumberFormatException e) {
                    out.add(null);
                }
            } else {
                out.add(null);
            }
        }
        return out;
    }
}
