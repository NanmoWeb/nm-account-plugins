package com.nm.plugin.register;

import java.sql.PreparedStatement;
import java.util.List;
import java.util.Map;

import com.nm.plugin.api.Plugin;
import com.nm.plugin.api.PluginContext;
import com.nm.plugin.api.RegistrationHandler;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

/**
 * 注册模块插件 —— 学籍号 / 借书证号校验 + 账号创建。
 *
 * <h3>学籍号（页面只采集后六位）</h3>
 * <pre>
 *   完整：31010420083 | 2026 | 0001
 *         └─ 固定前缀(11)┘ └级数(4)┘ └全班顺次序号(4)┘
 *   采集：               26 | 0001   ← 级数后两位 + 顺次序号（共 6 位）
 * </pre>
 * <ul>
 *   <li>级数 + 3 = 借书证届数（2026 级 → 2029 届）；</li>
 *   <li>末四位是<b>全班顺次序号</b>：学号 0101 的同学对应 0001，按学号升序连续排下去
 *       （先各班女生 01–50，再各班男生 51–99），由 {@code nm_class_roster} 的人数推算；</li>
 *   <li>学号（借书证号中间 4 位）= 班级(2) + 班内序号(2)，由顺次序号反查得到；</li>
 *   <li>必须同时提供性别，与反查出的性别比对，不一致则拒绝；</li>
 *   <li>为防枚举与信息泄露，<b>所有证件号相关的校验失败统一返回「卡号错误」</b>。</li>
 * </ul>
 *
 * <h3>借书证号（9 位数字）</h3>
 * <pre>
 *   2029 | 01 | 23 | 5
 *   └届数┘ └班┘ └序号┘ └校验位┘
 * </pre>
 * <p>校验位：{@code (2 + 8*d5 + 9*d6 + 8*d7 + 9*d8 + gd) % 10}，
 * 其中 gd = 序号首位 &ge; 5 ? 0 : 1（只由号码本身决定，与性别无关）。</p>
 *
 * <h3>派生学号</h3>
 * <p>两种证件都会算出 8 位「学号」= 届数(4) + 班级(2) + 序号(2)，即借书证号去掉校验位。
 * 该值写入 {@code nm_user.student_no} 并建唯一索引，作为学生的业务主键：
 * 同一名学生无论用学籍号还是借书证号注册，都只会成功一次。</p>
 */
public class RegisterPlugin implements Plugin {

    /** 借书证届数默认值（可由插件配置 plugins.register.cohort 覆盖）。 */
    private static final String DEFAULT_COHORT = "2029";

    /** 级数 → 届数的偏移量：2026 级 = 2029 届。 */
    private static final int GRADE_TO_COHORT_OFFSET = 3;

    /** 学籍号默认前缀（11 位，可由插件配置 plugins.register.student-prefix 覆盖）。 */
    private static final String DEFAULT_STUDENT_PREFIX = "31010420083";

    /** 学籍号总长度：11（前缀）+ 4（级数）+ 4（全班顺次序号）。 */
    private static final int STUDENT_NO_LENGTH = 19;

    /** 级数与顺次序号在学籍号中的起始下标（固定前缀 11 位之后）。 */
    private static final int GRADE_START = 11;
    private static final int ORDINAL_START = 15;

    /** 学号第一段上限：01–50 为女生，51–99 为男生。 */
    private static final int FEMALE_SEQ_MAX = 50;

    /** 证件号校验失败的统一提示（不区分具体原因，避免被用来枚举有效卡号）。 */
    private static final String CARD_ERROR = "卡号错误";

    /** 「姓名 + 学号」重复（同一名学生重复录入/注册）的提示。 */
    private static final String DUPLICATE_IDENTITY_MESSAGE =
            "该姓名与学号已被注册，不能重复注册；如忘记密码请联系管理员";

    /** 证件号重复注册的统一提示（前端据此定位到证件号输入框）。 */
    private static final String DUPLICATE_MESSAGE =
            "该证件号已被注册，不能重复注册；如忘记密码请联系管理员";

    private JdbcTemplate jdbc;
    private PluginContext ctx;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    /** 生效的届数与学籍号前缀（可在 application.yml 的 plugins.register 下配置，便于每年切换）。 */
    private String cohortPrefix = DEFAULT_COHORT;
    private String studentPrefix = DEFAULT_STUDENT_PREFIX;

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
        return "1.8.0";
    }

    @Override
    public void init(PluginContext ctx) {
        this.ctx = ctx;
        this.jdbc = new JdbcTemplate(ctx.getDataSource());
        String cohort = ctx.getConfig().get("cohort");
        if (cohort != null && cohort.matches("\\d{4}")) {
            this.cohortPrefix = cohort;
        }
        String prefix = ctx.getConfig().get("student-prefix");
        if (prefix != null && prefix.matches("\\d{11}")) {
            this.studentPrefix = prefix;
        }
        ctx.registerExtension(RegistrationHandler.class, new StudentRegistrationHandler());
        ctx.log("注册模块插件已挂载（学籍号 + 借书证号校验，派生 8 位学号；届数="
                + cohortPrefix + "，学籍号前缀=" + studentPrefix + "）");
    }

    /** 校验通过后派生出的身份信息。 */
    private record Derived(String studentNo, String cardNumber, int classNo, int seq, String gender) {
    }

    /** 注册实现：学籍号与借书证号共用一套派生与查重逻辑。 */
    class StudentRegistrationHandler implements RegistrationHandler {

        @Override
        public RegistrationResult register(RegistrationRequest req) {
            String username = trim(req.username());
            String password = req.password();
            String realName = trim(req.realName());
            String cardType = trim(req.cardType());
            String cardNumber = trim(req.cardNumber());
            String gender = normalizeGender(trim(req.gender()));

            if (username == null || !username.matches("[A-Za-z0-9_]{3,32}")) {
                return RegistrationResult.fail("用户名须为 3-32 位字母、数字或下划线");
            }
            if (password == null || password.length() < 6 || password.length() > 64) {
                return RegistrationResult.fail("密码长度须为 6-64 位");
            }
            if (realName == null || realName.isEmpty() || realName.length() > 32) {
                return RegistrationResult.fail("请填写真实姓名");
            }

            // ---- 按证件类型派生身份信息 ----
            Derived derived;
            if (CARD_TYPE_STUDENT.equals(cardType)) {
                if (gender == null) {
                    return RegistrationResult.fail("请选择性别");
                }
                Derived candidate;
                try {
                    candidate = deriveFromStudentNo(cardNumber, gender);
                } catch (IllegalArgumentException ex) {
                    return RegistrationResult.fail(ex.getMessage());
                }
                derived = candidate;
            } else if (CARD_TYPE_LIBRARY.equals(cardType)) {
                String error = validateLibraryCard(cardNumber);
                if (error != null) {
                    return RegistrationResult.fail(error);
                }
                String inferred = inferGenderFromSeq(Integer.parseInt(cardNumber.substring(6, 8)));
                if (gender != null && !gender.equals(inferred)) {
                    return RegistrationResult.fail(CARD_ERROR);
                }
                derived = buildDerived(cardNumber.substring(0, 8), inferred);
                String problem = validateRoster(derived);
                if (problem != null) {
                    return RegistrationResult.fail(problem);
                }
            } else {
                return RegistrationResult.fail("请选择学籍号或借书证号");
            }

            // ---- 查重 ----
            if (!jdbc.queryForList(
                    "SELECT 1 FROM nm_user WHERE lower(username) = lower(?)", username).isEmpty()) {
                return RegistrationResult.fail("用户名已被占用，请更换一个");
            }
            // 「姓名 + 学号」组合判重：与管理员创建账号共用同一口径，
            // 防止同一名学生既被管理员录入又自助注册一次
            if (identityExists(realName, derived.studentNo())) {
                return RegistrationResult.fail(DUPLICATE_IDENTITY_MESSAGE);
            }
            if (isStudentNoUsed(derived.studentNo()) || isCardNumberUsed(derived.cardNumber())) {
                return RegistrationResult.fail(DUPLICATE_MESSAGE);
            }

            // ---- 创建账号 ----
            KeyHolder keyHolder = new GeneratedKeyHolder();
            try {
                jdbc.update(con -> {
                    // 显式指定返回列 id：PostgreSQL 下 RETURN_GENERATED_KEYS 会返回全部列，
                    // 导致 keyHolder.getKey() 抛 "single key expected" 异常
                    PreparedStatement ps = con.prepareStatement(
                            "INSERT INTO nm_user(username, password_hash, real_name, card_type, "
                                    + "card_number, student_no, gender, role) "
                                    + "VALUES (?,?,?,?,?,?,?,'user')",
                            new String[] {"id"});
                    ps.setString(1, username);
                    ps.setString(2, encoder.encode(password));
                    ps.setString(3, realName);
                    ps.setString(4, cardType);
                    ps.setString(5, derived.cardNumber());
                    ps.setString(6, derived.studentNo());
                    ps.setString(7, derived.gender());
                    return ps;
                }, keyHolder);
            } catch (DuplicateKeyException ex) {
                // 并发注册时唯一约束兜底：先判定是学号/证件号还是用户名冲突
                if (identityExists(realName, derived.studentNo())) {
                    return RegistrationResult.fail(DUPLICATE_IDENTITY_MESSAGE);
                }
                if (isStudentNoUsed(derived.studentNo()) || isCardNumberUsed(derived.cardNumber())) {
                    return RegistrationResult.fail(DUPLICATE_MESSAGE);
                }
                return RegistrationResult.fail("用户名已被占用，请更换一个");
            }
            Number id = keyHolder.getKey();

            return RegistrationResult.ok(id == null ? null : id.longValue(),
                    "注册成功，请前往登录");
        }

        /* ---------------- 学籍号 ---------------- */

        /**
         * 学籍号 → 派生信息。
         *
         * <p>页面只采集<b>后六位</b>：级数后两位 + 全班顺次序号（如 2026 级的 0001 号为 {@code 260001}）。
         * 服务端用配置的届数与固定前缀补全，再用花名册把顺次序号反查成班级/序号/性别。
         * 为兼容运维导入，也接受完整 19 位学籍号。</p>
         *
         * <p>任何校验失败都抛出统一的「卡号错误」，不暴露具体原因。</p>
         */
        private Derived deriveFromStudentNo(String input, String gender) {
            int gradeYear = Integer.parseInt(cohortPrefix) - GRADE_TO_COHORT_OFFSET;
            int ordinal;
            if (input != null && input.matches("\\d{6}")) {
                // 后六位：级数末两位 + 顺次序号（级数 2026 → 前缀 26）
                String gradeTail = String.valueOf(gradeYear).substring(2);
                if (!input.startsWith(gradeTail)) {
                    throw new IllegalArgumentException(CARD_ERROR);
                }
                ordinal = parseOrFail(input.substring(2));
            } else if (input != null && input.matches("\\d{19}")) {
                if (!input.startsWith(studentPrefix)) {
                    throw new IllegalArgumentException(CARD_ERROR);
                }
                gradeYear = parseOrFail(input.substring(GRADE_START, GRADE_START + 4));
                if (gradeYear + GRADE_TO_COHORT_OFFSET != Integer.parseInt(cohortPrefix)) {
                    throw new IllegalArgumentException(CARD_ERROR);
                }
                ordinal = parseOrFail(input.substring(ORDINAL_START, ORDINAL_START + 4));
            } else {
                throw new IllegalArgumentException(CARD_ERROR);
            }

            Slot slot = resolveSlot(gradeYear, ordinal);
            if (slot == null) {
                Integer total = totalStudents(gradeYear);
                ctx.log("[register] 学籍号解析失败：grade=" + gradeYear + ", ordinal=" + ordinal
                        + ", 花名册总人数=" + (total == null ? "未登记" : total));
                throw new IllegalArgumentException(CARD_ERROR);
            }
            if (!gender.equals(slot.gender())) {
                throw new IllegalArgumentException(CARD_ERROR);
            }
            String studentNo8 = String.format("%s%02d%02d", cohortPrefix, slot.classNo(), slot.seq());
            return new Derived(studentNo8, studentNo8 + checkDigit(studentNo8),
                    slot.classNo(), slot.seq(), slot.gender());
        }

        private int parseOrFail(String digits) {
            try {
                return Integer.parseInt(digits);
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException(CARD_ERROR);
            }
        }

        /** 该级数在册学生总数；花名册缺失返回 null。 */
        private Integer totalStudents(int gradeYear) {
            List<Map<String, Object>> rows = jdbc.queryForList(
                    "SELECT coalesce(sum(male_count + female_count), 0) AS total "
                            + "FROM nm_class_roster WHERE grade_year = ?", gradeYear);
            if (rows.isEmpty()) {
                return null;
            }
            Number total = (Number) rows.get(0).get("total");
            return total == null ? null : total.intValue();
        }

        /** 学号槽位：顺次序号反查出的班级 / 班内序号 / 性别。 */
        private record Slot(int classNo, int seq, String gender) {
        }

        /**
         * 顺次序号（1 起）→ 班级/班内序号/性别。
         *
         * <p>排序规则与学号升序一致：按班级依次排「男生 01–M」再「女生 51–(50+F)」。
         * 花名册缺失或序号越界返回 null。</p>
         */
        private Slot resolveSlot(int gradeYear, int ordinal) {
            List<Map<String, Object>> rows = jdbc.queryForList(
                    "SELECT class_no, male_count, female_count FROM nm_class_roster "
                            + "WHERE grade_year = ? ORDER BY class_no", gradeYear);
            int cursor = 0;
            for (Map<String, Object> row : rows) {
                int classNo = ((Number) row.get("class_no")).intValue();
                int maleCount = ((Number) row.get("male_count")).intValue();
                int femaleCount = ((Number) row.get("female_count")).intValue();
                if (ordinal <= cursor + femaleCount) {
                    return new Slot(classNo, ordinal - cursor, "female");
                }
                cursor += femaleCount;
                if (ordinal <= cursor + maleCount) {
                    return new Slot(classNo, FEMALE_SEQ_MAX + (ordinal - cursor), "male");
                }
                cursor += maleCount;
            }
            return null;
        }

        /** 借书证号（9 位）校验：届数 / 班级 / 校验位。 */
        private String validateLibraryCard(String code) {
            if (code == null || !code.matches("\\d{9}")) {
                return CARD_ERROR;
            }
            if (!code.startsWith(cohortPrefix)) {
                return CARD_ERROR;
            }
            String base8 = code.substring(0, 8);
            if (code.charAt(8) - '0' != checkDigit(base8)) {
                return CARD_ERROR;
            }
            return null;
        }

        /**
         * 借书证 8 位基数 → 派生信息（校验位按算法补回，性别由序号推断）。
         */
        private Derived buildDerived(String base8, String gender) {
            int classNo = Integer.parseInt(base8.substring(4, 6));
            int seq = Integer.parseInt(base8.substring(6, 8));
            return new Derived(base8, base8 + checkDigit(base8), classNo, seq, gender);
        }

        /* ---------------- 花名册校验 ---------------- */

        /**
         * 校验序号是否落在该班该性别的人数范围内。
         *
         * <p>级数从派生学号的前 4 位（届数）反推。若该级数/班级没有登记花名册（例如未来年级），
         * 只做结构性校验（女 01-50、男 51-99）。</p>
         */
        private String validateRoster(Derived derived) {
            int cohort = Integer.parseInt(derived.studentNo().substring(0, 4));
            int gradeYear = cohort - GRADE_TO_COHORT_OFFSET;
            List<Map<String, Object>> rows = jdbc.queryForList(
                    "SELECT male_count, female_count FROM nm_class_roster "
                            + "WHERE grade_year = ? AND class_no = ?",
                    gradeYear, derived.classNo());
            if (rows.isEmpty()) {
                return null;
            }
            int maleCount = ((Number) rows.get(0).get("male_count")).intValue();
            int femaleCount = ((Number) rows.get(0).get("female_count")).intValue();
            if (GENDER_FEMALE.equals(derived.gender())) {
                if (derived.seq() > femaleCount) {
                    return CARD_ERROR;
                }
            } else if (derived.seq() > FEMALE_SEQ_MAX + maleCount) {
                return CARD_ERROR;
            }
            return null;
        }

        /* ---------------- 工具 ---------------- */

        /** 8 位基数的校验位：{@code (2 + 8*d5 + 9*d6 + 8*d7 + 9*d8 + gd) % 10}。 */
        private int checkDigit(String base8) {
            int d5 = base8.charAt(4) - '0';
            int d6 = base8.charAt(5) - '0';
            int d7 = base8.charAt(6) - '0';
            int d8 = base8.charAt(7) - '0';
            int gd = d7 >= 5 ? 0 : 1;
            return (2 + 8 * d5 + 9 * d6 + 8 * d7 + 9 * d8 + gd) % 10;
        }

        /** 序号 01–50 为女生，51–99 为男生。 */
        private String inferGenderFromSeq(int seq) {
            return seq > FEMALE_SEQ_MAX ? GENDER_MALE : GENDER_FEMALE;
        }

        private String normalizeGender(String gender) {
            if (gender == null) {
                return null;
            }
            return switch (gender.toLowerCase()) {
                case "male", "m", "男" -> GENDER_MALE;
                case "female", "f", "女" -> GENDER_FEMALE;
                default -> null;
            };
        }

        /** 「姓名 + 学号」组合是否已存在（与管理员创建账号的口径一致）。 */
        private boolean identityExists(String realName, String studentNo) {
            return !jdbc.queryForList(
                    "SELECT 1 FROM nm_user WHERE real_name = ? AND student_no = ?",
                    realName, studentNo).isEmpty();
        }

        /** 该校内学号是否已被使用（学生唯一性以此为准）。 */
        private boolean isStudentNoUsed(String studentNo) {
            return !jdbc.queryForList(
                    "SELECT 1 FROM nm_user WHERE student_no = ?", studentNo).isEmpty();
        }

        /** 该证件号是否已被使用（不论证件类型）。 */
        private boolean isCardNumberUsed(String cardNumber) {
            return !jdbc.queryForList(
                    "SELECT 1 FROM nm_user WHERE card_number = ? AND card_number IS NOT NULL",
                    cardNumber).isEmpty();
        }

        private static String trim(String s) {
            return s == null ? null : s.trim();
        }
    }
}
