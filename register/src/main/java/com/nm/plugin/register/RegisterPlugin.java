package com.nm.plugin.register;

import java.sql.PreparedStatement;

import com.nm.plugin.api.Plugin;
import com.nm.plugin.api.PluginContext;
import com.nm.plugin.api.RegistrationHandler;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

/**
 * 注册模块插件 —— 借书证号校验 + 账号创建。
 *
 * <p>注册要求：用户名 / 密码 / 真实姓名 + 二选一证件：</p>
 * <ul>
 *   <li>学生证号：功能尚未完工，直接提示；</li>
 *   <li>借书证号：9 位纯数字 —— 前 4 位届数（仅支持 2029）、
 *       中间 4 位班级(01-10) + 学号(2 位)、末位校验码。
 *       校验码算法参考项目方提供的参考实现：
 *       {@code (2 + 8*d5 + 9*d6 + 8*d7 + 9*d8 + gd) % 10}，其中
 *       d5/d6 为班级两位、d7/d8 为学号两位、gd = 学号首位 &gt;= 5 ? 0 : 1。</li>
 * </ul>
 *
 * <p>校验全部通过后写入 nm_user 表（BCrypt 密码哈希），同一借书证号仅可注册一次。</p>
 */
public class RegisterPlugin implements Plugin {

    /** 仅支持的届数前缀。 */
    private static final String GRADE_PREFIX = "2029";

    /** 证件号重复注册的统一提示（前端据此定位到证件号输入框）。 */
    private static final String DUPLICATE_CARD_MESSAGE = "该借书证号已被注册，不能重复注册；如忘记密码请联系管理员";

    private JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    @Override
    public String id() {
        return "register";
    }

    @Override
    public String name() {
        return "注册模块";
    }

    @Override
    public String version() {
        return "1.2.0";
    }

    @Override
    public void init(PluginContext ctx) {
        this.jdbc = new JdbcTemplate(ctx.getDataSource());
        ctx.registerExtension(RegistrationHandler.class, new LibraryCardRegistrationHandler());
        ctx.log("注册模块插件已挂载（借书证号校验 + 账号创建）");
    }

    /** 借书证号注册实现。 */
    class LibraryCardRegistrationHandler implements RegistrationHandler {

        @Override
        public RegistrationResult register(RegistrationRequest req) {
            // ---- 基本字段 ----
            String username = trim(req.username());
            String password = req.password();
            String realName = trim(req.realName());
            String cardType = trim(req.cardType());
            String cardNumber = trim(req.cardNumber());

            if (username == null || !username.matches("[A-Za-z0-9_]{3,32}")) {
                return RegistrationResult.fail("用户名须为 3-32 位字母、数字或下划线");
            }
            if (password == null || password.length() < 6 || password.length() > 64) {
                return RegistrationResult.fail("密码长度须为 6-64 位");
            }
            if (realName == null || realName.isEmpty() || realName.length() > 32) {
                return RegistrationResult.fail("请填写真实姓名");
            }

            // ---- 证件二选一 ----
            if (CARD_TYPE_STUDENT.equals(cardType)) {
                return RegistrationResult.fail("该功能尚未完工，请使用借书证号注册");
            }
            if (!CARD_TYPE_LIBRARY.equals(cardType)) {
                return RegistrationResult.fail("请选择学生证号或借书证号");
            }

            // ---- 借书证号校验 ----
            String error = validateLibraryCard(cardNumber);
            if (error != null) {
                return RegistrationResult.fail(error);
            }

            // ---- 查重（不区分用户名大小写，避免 Admin/admin 绕过） ----
            if (!jdbc.queryForList(
                    "SELECT 1 FROM nm_user WHERE lower(username) = lower(?)", username).isEmpty()) {
                return RegistrationResult.fail("用户名已被占用，请更换一个");
            }
            // ---- 查重（借书证号/证件号全局唯一，已使用过的号码一律拒绝） ----
            if (isCardNumberUsed(cardNumber)) {
                return RegistrationResult.fail(DUPLICATE_CARD_MESSAGE);
            }

            // ---- 创建账号 ----
            KeyHolder keyHolder = new GeneratedKeyHolder();
            try {
                jdbc.update(con -> {
                    // 显式指定返回列 id：PostgreSQL 下 RETURN_GENERATED_KEYS 会返回全部列，
                    // 导致 keyHolder.getKey() 抛 "single key expected" 异常
                    PreparedStatement ps = con.prepareStatement(
                            "INSERT INTO nm_user(username, password_hash, real_name, card_type, card_number, role) "
                                    + "VALUES (?,?,?,?,?,'user')",
                            new String[] {"id"});
                    ps.setString(1, username);
                    ps.setString(2, encoder.encode(password));
                    ps.setString(3, realName);
                    ps.setString(4, CARD_TYPE_LIBRARY);
                    ps.setString(5, cardNumber);
                    return ps;
                }, keyHolder);
            } catch (DuplicateKeyException ex) {
                // 并发注册时唯一约束兜底：先判定是证件号还是用户名冲突
                if (isCardNumberUsed(cardNumber)) {
                    return RegistrationResult.fail(DUPLICATE_CARD_MESSAGE);
                }
                return RegistrationResult.fail("用户名已被占用，请更换一个");
            }
            Number id = keyHolder.getKey();

            return RegistrationResult.ok(id == null ? null : id.longValue(),
                    "注册成功，请前往登录");
        }

        /** 该证件号是否已被使用（不论证件类型）。 */
        private boolean isCardNumberUsed(String cardNumber) {
            return !jdbc.queryForList(
                    "SELECT 1 FROM nm_user WHERE card_number = ? AND card_number IS NOT NULL",
                    cardNumber).isEmpty();
        }

        /** 校验借书证号；通过返回 null，否则返回错误提示（与前端文案一致）。 */
        private String validateLibraryCard(String code) {
            if (code == null || !code.matches("\\d{9}")) {
                return "请输入 9 位数字";
            }
            if (!code.startsWith(GRADE_PREFIX)) {
                return "暂不开放：目前仅支持 2029 届自助注册";
            }
            int[] d = new int[9];
            for (int i = 0; i < 9; i++) {
                d[i] = code.charAt(i) - '0';
            }
            // 班级：第 5-6 位（索引 4/5），仅支持 01-10 班
            int cls = d[4] * 10 + d[5];
            if (cls < 1 || cls > 10) {
                return "班级仅支持 01-10 班";
            }
            // 校验码：第 9 位（索引 8）
            int gd = d[6] >= 5 ? 0 : 1;
            int expected = (2 + 8 * d[4] + 9 * d[5] + 8 * d[6] + 9 * d[7] + gd) % 10;
            if (d[8] != expected) {
                return "卡号不正确";
            }
            return null;
        }

        private static String trim(String s) {
            return s == null ? null : s.trim();
        }
    }
}
