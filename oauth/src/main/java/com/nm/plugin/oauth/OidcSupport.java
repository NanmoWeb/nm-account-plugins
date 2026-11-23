package com.nm.plugin.oauth;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nm.plugin.api.SecretCipher;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * OIDC 支撑：RSA 签名密钥的持久化、JWKS 输出与 JWT（RS256）签名。
 *
 * <p>不引入 Nimbus/JJWT 等额外依赖，全部用 JDK 自带 JCA 实现，减小插件体积、
 * 也避免为 Halo 侧带来依赖冲突。</p>
 *
 * <p>密钥持久化：存放在 {@code oauth_signing_key} 表，私钥以 {@link SecretCipher}
 * 加密（AES-GCM）后入库。相比落文件的好处是随数据库备份一起保留，
 * 不会再出现「部署同步把密钥文件删掉导致签名失效」的事故。</p>
 */
final class OidcSupport {

    /** 签名算法（与 discovery 中声明的 alg 必须一致）。 */
    static final String ALG = "RS256";

    private OidcSupport() {
    }

    record KeyMaterial(String kid, RSAPrivateKey privateKey, RSAPublicKey publicKey) {
    }

    /** 读取现有签名密钥；不存在则生成一对并落库。 */
    static KeyMaterial loadOrCreate(JdbcTemplate jdbc, SecretCipher cipher) {
        KeyMaterial existing = load(jdbc, cipher);
        if (existing != null) {
            return existing;
        }
        KeyMaterial generated = generate();
        try {
            jdbc.update("INSERT INTO oauth_signing_key(kid, private_key, public_key) VALUES (?,?,?)",
                    generated.kid(),
                    cipher.encrypt(java.util.Base64.getEncoder()
                            .encodeToString(generated.privateKey().getEncoded())),
                    java.util.Base64.getEncoder().encodeToString(generated.publicKey().getEncoded()));
            return generated;
        } catch (DuplicateKeyException race) {
            // 多实例并发首次启动：以先写入的为准
            KeyMaterial winner = load(jdbc, cipher);
            return winner != null ? winner : generated;
        }
    }

    private static KeyMaterial load(JdbcTemplate jdbc, SecretCipher cipher) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT kid, private_key, public_key FROM oauth_signing_key "
                        + "ORDER BY created_at DESC LIMIT 1");
        if (rows.isEmpty()) {
            return null;
        }
        Map<String, Object> row = rows.get(0);
        try {
            byte[] pkcs8 = decodeBase64(cipher.decrypt(String.valueOf(row.get("private_key"))));
            byte[] x509 = decodeBase64(String.valueOf(row.get("public_key")));
            KeyFactory factory = KeyFactory.getInstance("RSA");
            RSAPrivateKey privateKey = (RSAPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            RSAPublicKey publicKey = (RSAPublicKey) factory.generatePublic(new X509EncodedKeySpec(x509));
            return new KeyMaterial(String.valueOf(row.get("kid")), privateKey, publicKey);
        } catch (Exception ex) {
            throw new IllegalStateException("OIDC 签名密钥加载失败（密钥可能已更换）: " + ex.getMessage(), ex);
        }
    }

    /** 兼容标准 Base64 与 Base64URL（历史数据可能用后者写入）。 */
    private static byte[] decodeBase64(String value) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException notStandard) {
            return Base64.getUrlDecoder().decode(value);
        }
    }

    private static KeyMaterial generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            RSAPrivateKey privateKey = (RSAPrivateKey) pair.getPrivate();
            RSAPublicKey publicKey = (RSAPublicKey) pair.getPublic();
            String kid = b64(MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded()))
                    .substring(0, 16);
            return new KeyMaterial(kid, privateKey, publicKey);
        } catch (Exception ex) {
            throw new IllegalStateException("OIDC 签名密钥生成失败: " + ex.getMessage(), ex);
        }
    }

    /** 输出 JWKS（JSON）。 */
    static String jwks(KeyMaterial key) {
        String json = "{\"keys\":[{"
                + "\"kty\":\"RSA\","
                + "\"use\":\"sig\","
                + "\"alg\":\"" + ALG + "\","
                + "\"kid\":\"" + key.kid() + "\","
                + "\"n\":\"" + b64(unsigned(key.publicKey().getModulus())) + "\","
                + "\"e\":\"" + b64(unsigned(key.publicKey().getPublicExponent())) + "\""
                + "}]}";
        return json;
    }

    /** 用 RS256 签发 JWT。 */
    static String signJwt(Map<String, Object> claims, KeyMaterial key) {
        String header = "{\"alg\":\"" + ALG + "\",\"typ\":\"JWT\",\"kid\":\"" + key.kid() + "\"}";
        String signingInput = b64(header.getBytes(StandardCharsets.UTF_8)) + "."
                + b64(toJson(claims).getBytes(StandardCharsets.UTF_8));
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key.privateKey());
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + b64(signature.sign());
        } catch (Exception ex) {
            throw new IllegalStateException("JWT 签名失败: " + ex.getMessage(), ex);
        }
    }

    /** 极简 JSON 序列化（只覆盖本项目用到的 Map/List/字符串/数字/布尔）。 */
    @SuppressWarnings("unchecked")
    static String toJson(Object value) {
        StringBuilder sb = new StringBuilder();
        writeJson(sb, value);
        return sb.toString();
    }

    private static void writeJson(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof String s) {
            sb.append('"').append(escape(s)).append('"');
        } else if (value instanceof Number || value instanceof Boolean) {
            sb.append(value);
        } else if (value instanceof Map<?, ?> map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append('"').append(escape(String.valueOf(entry.getKey()))).append("\":");
                writeJson(sb, entry.getValue());
            }
            sb.append('}');
        } else if (value instanceof Iterable<?> iterable) {
            sb.append('[');
            boolean first = true;
            for (Object item : iterable) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeJson(sb, item);
            }
            sb.append(']');
        } else {
            sb.append('"').append(escape(String.valueOf(value))).append('"');
        }
    }

    private static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    /** Base64URL（无 padding）。 */
    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** 去掉大整数的符号位前导 0x00，得到无符号大端字节序（JWK 的 n/e 要求）。 */
    private static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] trimmed = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return bytes;
    }

    /** 生成一个短随机 id（用于非签名场景，如错误追踪）。 */
    static String randomId() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    }

    /** 供调用方构造 claims 的便捷方法。 */
    static Map<String, Object> claims() {
        return new LinkedHashMap<>();
    }
}
