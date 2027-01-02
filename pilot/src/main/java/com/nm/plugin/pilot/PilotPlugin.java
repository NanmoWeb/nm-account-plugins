package com.nm.plugin.pilot;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.nm.plugin.api.AccountProvisioner;
import com.nm.plugin.api.Plugin;
import com.nm.plugin.api.PluginContext;
import com.nm.plugin.api.SessionAuth;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * 外校试点插件 —— 试点学校名额、一次性邀请码注册、负责人设置与自助管理、管理端接口。
 *
 * <p>试点学校不参与南模学籍号 / 借书证号校验，凭一次性邀请码注册：注册后
 * {@code student_no} 为空、{@code school_id} 指向所属学校，供 Ginkgo 展示学校标识。
 * 每所学校的名额决定邀请码总池（已发放邀请码数不得超过名额），管理员可在后台
 * 建校、调名额、生成与作废邀请码；负责人可在自助面板查看本校成员并管理本校邀请码。</p>
 *
 * <h3>提供的路由</h3>
 * <ul>
 *   <li>{@code GET  /api/pilot/info} —— 公开：试点学校与剩余名额（不披露邀请码本身）</li>
 *   <li>{@code POST /api/pilot/register} —— 公开：邀请码注册（核销 + 建号 + 查询码）</li>
 *   <li>{@code GET  /api/pilot/rep} —— 负责人：本校名额、邀请码与成员名单</li>
 *   <li>{@code POST /api/pilot/rep/codes} —— 负责人：批量生成本校邀请码</li>
 *   <li>{@code DELETE /api/pilot/rep/codes/{code}} —— 负责人：作废本校未使用邀请码</li>
 *   <li>{@code GET  /api/admin/pilot} —— 管理员：学校名额与邀请码使用情况</li>
 *   <li>{@code POST /api/admin/pilot/rep} —— 管理员：登记学校负责人</li>
 *   <li>{@code POST /api/admin/pilot/schools} —— 管理员：新增学校并发放初始邀请码</li>
 *   <li>{@code PATCH /api/admin/pilot/schools/{code}} —— 管理员：修改校名 / 名额 / 负责人</li>
 *   <li>{@code POST /api/admin/pilot/codes} —— 管理员：批量生成邀请码</li>
 *   <li>{@code DELETE /api/admin/pilot/codes/{code}} —— 管理员：作废未使用邀请码</li>
 * </ul>
 *
 * <h3>与宿主的分工</h3>
 * <p>会话鉴权（{@link SessionAuth}）与建号/查询码发放（{@link AccountProvisioner}）
 * 由宿主以扩展点提供，本插件不自行解析 Cookie、不自行实现密码哈希；
 * {@code nm_school / nm_invite_code} 与 {@code nm_user.school_id / is_rep}
 * 由宿主 {@code schema.sql} 统一建表。宿主未提供上述扩展时插件自动停用（不注册路由）。</p>
 */
public class PilotPlugin implements Plugin {

    /** 邀请码格式：两位学校前缀 + 短横线 + 8 位【大写字母或 2-9】（不含易混淆的 0/1/I/O/L）。 */
    static final String INVITE_CODE_PATTERN = "[A-Z]{2}-[A-Z2-9]{8}";

    /** 学校代码：小写字母/数字/下划线/短横线，2-16 位。 */
    static final String SCHOOL_CODE_PATTERN = "[a-z0-9][a-z0-9_-]{1,15}";

    /** 邀请码前缀：两位大写字母。 */
    static final String PREFIX_PATTERN = "[A-Z]{2}";

    /** 邀请码随机部分字符集（去掉易混淆的 0/1/I/O/L）。 */
    private static final String CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    /** 邀请码随机部分长度。 */
    private static final int CODE_LENGTH = 8;

    /** 单所学校名额上限。 */
    private static final int MAX_QUOTA = 200;

    /** 单次生成邀请码数量上限。 */
    private static final int MAX_GENERATE_PER_REQUEST = 100;

    /** 单 IP 限流窗口（毫秒）。 */
    private static final long RATE_WINDOW_MS = 60_000L;

    /** 单个 IP 的计数窗口。 */
    private static final class HitWindow {
        long start;
        int count;
    }

    /** 负责人自助上下文。 */
    private record RepContext(String username, String schoolCode, Map<String, Object> school) {
    }

    private JdbcTemplate jdbc;
    private TransactionTemplate tx;
    private SessionAuth sessionAuth;
    private AccountProvisioner provisioner;
    private int maxPerMinute = 20;
    private final Map<String, HitWindow> hits = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    @Override
    public String id() {
        return "pilot";
    }

    @Override
    public String name() {
        return "外校试点";
    }

    @Override
    public String version() {
        return "2.0.0";
    }

    @Override
    public void init(PluginContext ctx) {
        this.jdbc = new JdbcTemplate(ctx.getDataSource());
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(ctx.getDataSource()));
        String limit = ctx.getConfig().get("max-per-minute");
        if (limit != null && limit.matches("\\d{1,4}")) {
            this.maxPerMinute = Math.max(1, Integer.parseInt(limit));
        }

        this.sessionAuth = ctx.getExtension(SessionAuth.class).orElse(null);
        this.provisioner = ctx.getExtension(AccountProvisioner.class).orElse(null);
        if (sessionAuth == null || provisioner == null) {
            ctx.log("外校试点插件未启用：宿主未提供 SessionAuth / AccountProvisioner 扩展（请升级宿主核心）");
            return;
        }

        // 公开接口
        ctx.registerRoute("/api/pilot/info", "GET", this::pilotInfo);
        ctx.registerRoute("/api/pilot/register", "POST", this::pilotRegister);
        // 负责人自助接口
        ctx.registerRoute("/api/pilot/rep", "GET", this::repOverview);
        ctx.registerRoute("/api/pilot/rep/codes", "POST", this::repGenerateCodes);
        ctx.registerRoute("/api/pilot/rep/codes/{code}", "DELETE", this::repDeleteCode);
        // 管理端接口
        ctx.registerRoute("/api/admin/pilot", "GET", this::adminList);
        ctx.registerRoute("/api/admin/pilot/rep", "POST", this::setRep);
        ctx.registerRoute("/api/admin/pilot/schools", "POST", this::createSchool);
        ctx.registerRoute("/api/admin/pilot/schools/{code}", "PATCH", this::updateSchool);
        ctx.registerRoute("/api/admin/pilot/codes", "POST", this::adminGenerateCodes);
        ctx.registerRoute("/api/admin/pilot/codes/{code}", "DELETE", this::adminDeleteCode);
        ctx.log("外校试点插件已挂载（邀请码注册 / 负责人自助 / 多校管理；单 IP 限流 " + maxPerMinute + " 次/分钟）");
    }

    /* ---------- 公开：试点信息与剩余名额 ---------- */

    private ServerResponse pilotInfo(ServerRequest request) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT code, name, quota, rep_username FROM nm_school ORDER BY created_at, code");
        if (rows.isEmpty()) {
            return okJson(Map.of("open", false, "schools", List.of()));
        }
        List<Map<String, Object>> schools = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            int used = usedQuota(String.valueOf(row.get("code")));
            int quota = ((Number) row.get("quota")).intValue();
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("code", row.get("code"));
            item.put("name", row.get("name"));
            item.put("quota", quota);
            item.put("used", used);
            item.put("remaining", Math.max(0, quota - used));
            item.put("hasRep", row.get("rep_username") != null);
            schools.add(item);
        }
        return okJson(Map.of("open", true, "schools", schools));
    }

    private int usedQuota(String schoolCode) {
        Integer used = jdbc.queryForObject(
                "SELECT count(*) FROM nm_invite_code WHERE school_code = ? AND used_by IS NOT NULL",
                Integer.class, schoolCode);
        return used == null ? 0 : used;
    }

    /* ---------- 公开：邀请码注册 ---------- */

    /** 邀请码注册请求体。 */
    public record PilotRegisterRequest(String code, String username, String password, String realName) {
    }

    /** 并发核销失败（邀请码刚被他人用掉），用于回滚已创建的账号。 */
    private static final class InviteRedeemException extends RuntimeException {
    }

    private ServerResponse pilotRegister(ServerRequest request) {
        if (!allow(clientIp(request))) {
            return fail(429, "请求过于频繁，请稍后再试");
        }
        PilotRegisterRequest req = readBody(request, PilotRegisterRequest.class);
        if (req == null) {
            return fail(400, "请求格式有误");
        }

        String code = req.code() == null ? "" : req.code().trim().toUpperCase(Locale.ROOT);
        String username = req.username() == null ? "" : req.username().trim();
        String realName = req.realName() == null ? "" : req.realName().trim();
        String password = req.password();

        if (!username.matches("[A-Za-z0-9_]{3,32}")) {
            return fail(400, "用户名须为 3-32 位字母、数字或下划线");
        }
        if (password == null || password.length() < 6 || password.length() > 64) {
            return fail(400, "密码长度须为 6-64 位");
        }
        if (realName.isEmpty() || realName.length() > 32) {
            return fail(400, "请填写真实姓名");
        }
        if (!code.matches(INVITE_CODE_PATTERN)) {
            return fail(400, "邀请码无效或已使用");
        }

        try {
            return tx.execute(status -> issueAndCreate(code, username, password, realName));
        } catch (DuplicateKeyException ex) {
            return fail(409, "用户名已被占用，请更换一个");
        } catch (InviteRedeemException ex) {
            // 事务已回滚：新建账号不会遗留
            return fail(400, "邀请码无效或已使用");
        }
    }

    /** 事务内：校验名额与邀请码 → 创建账号 → 核销邀请码 → 发放查询码。 */
    private ServerResponse issueAndCreate(String code, String username, String password, String realName) {
        List<Map<String, Object>> codes = jdbc.queryForList(
                "SELECT school_code, used_by FROM nm_invite_code WHERE code = ? FOR UPDATE", code);
        if (codes.isEmpty() || codes.get(0).get("used_by") != null) {
            return fail(400, "邀请码无效或已使用");
        }
        String schoolCode = String.valueOf(codes.get(0).get("school_code"));

        List<Map<String, Object>> schools = jdbc.queryForList(
                "SELECT name, quota, rep_username FROM nm_school WHERE code = ? FOR UPDATE", schoolCode);
        if (schools.isEmpty()) {
            return fail(400, "邀请码无效或已使用");
        }
        Map<String, Object> school = schools.get(0);
        int quota = ((Number) school.get("quota")).intValue();
        if (usedQuota(schoolCode) >= quota) {
            return fail(400, "该校试点名额已满");
        }
        if (provisioner.usernameExists(username)) {
            return fail(409, "用户名已被占用，请更换一个");
        }

        Object repUsername = school.get("rep_username");
        boolean isRep = repUsername != null && username.equalsIgnoreCase(String.valueOf(repUsername));

        long userId = provisioner.createUser(new AccountProvisioner.NewAccount(
                username, password, realName, null, schoolCode, isRep));
        if (userId < 0) {
            throw new IllegalStateException("创建用户失败");
        }
        int redeemed = jdbc.update(
                "UPDATE nm_invite_code SET used_by = ?, used_at = now() WHERE code = ? AND used_by IS NULL",
                userId, code);
        if (redeemed != 1) {
            throw new InviteRedeemException();
        }
        String applyCode = provisioner.issueApplyCode(userId);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("userId", userId);
        body.put("school", school.get("name"));
        body.put("schoolCode", schoolCode);
        body.put("isRep", isRep);
        body.put("applyCode", applyCode);
        body.put("message", "注册申请已提交");
        return okJson(body);
    }

    /* ---------- 负责人自助 ---------- */

    /**
     * 解析当前登录用户是否为本校负责人：返回 {@link RepContext}，
     * 未登录 / 非负责人 / 无学校归属时直接返回错误响应（由调用方透传）。
     */
    private Object resolveRep(ServerRequest request) {
        String username = sessionAuth.currentUsername(request);
        if (username == null) {
            return adminError(401, "未登录");
        }
        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT username, school_id, is_rep FROM nm_user WHERE lower(username) = lower(?)", username);
        if (users.isEmpty() || users.get(0).get("school_id") == null) {
            return adminError(403, "仅试点学校负责人可使用");
        }
        Map<String, Object> user = users.get(0);
        String schoolCode = String.valueOf(user.get("school_id"));
        Map<String, Object> school = fetchSchool(schoolCode);
        if (school == null) {
            return adminError(403, "仅试点学校负责人可使用");
        }
        boolean repFlag = Boolean.TRUE.equals(user.get("is_rep"));
        Object repName = school.get("rep_username");
        boolean named = repName != null && username.equalsIgnoreCase(String.valueOf(repName));
        if (!repFlag && !named) {
            return adminError(403, "仅试点学校负责人可使用");
        }
        return new RepContext(String.valueOf(user.get("username")), schoolCode, school);
    }

    private ServerResponse repOverview(ServerRequest request) {
        Object resolved = resolveRep(request);
        if (resolved instanceof ServerResponse denied) {
            return denied;
        }
        RepContext ctx = (RepContext) resolved;
        Map<String, Object> school = schoolView(ctx.schoolCode());
        List<Map<String, Object>> codes = jdbc.queryForList(
                "SELECT i.code, i.created_at, i.used_at, u.username AS used_by, u.real_name "
                        + "FROM nm_invite_code i LEFT JOIN nm_user u ON u.id = i.used_by "
                        + "WHERE i.school_code = ? ORDER BY (i.used_by IS NOT NULL), i.code",
                ctx.schoolCode());
        List<Map<String, Object>> members = jdbc.queryForList(
                "SELECT id, username, real_name, is_rep, created_at FROM nm_user "
                        + "WHERE school_id = ? ORDER BY id", ctx.schoolCode());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("school", school);
        body.put("codes", codes);
        body.put("members", members);
        return okJson(body);
    }

    private ServerResponse repGenerateCodes(ServerRequest request) {
        Object resolved = resolveRep(request);
        if (resolved instanceof ServerResponse denied) {
            return denied;
        }
        RepContext ctx = (RepContext) resolved;
        GenerateCodesRequest req = readBody(request, GenerateCodesRequest.class);
        if (req == null) {
            return adminError(400, "请求格式有误");
        }
        int count = req.count() == null ? 1 : req.count();
        if (count < 1 || count > MAX_GENERATE_PER_REQUEST) {
            return adminError(400, "单次生成数量须为 1-" + MAX_GENERATE_PER_REQUEST);
        }
        return generateCodesForSchool(ctx.schoolCode(), count);
    }

    private ServerResponse repDeleteCode(ServerRequest request) {
        Object resolved = resolveRep(request);
        if (resolved instanceof ServerResponse denied) {
            return denied;
        }
        RepContext ctx = (RepContext) resolved;
        String code = request.pathVariable("code") == null ? ""
                : request.pathVariable("code").trim().toUpperCase(Locale.ROOT);
        return revokeCode(code, ctx.schoolCode());
    }

    /* ---------- 管理员：试点名额与邀请码 ---------- */

    private ServerResponse adminList(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        List<Map<String, Object>> schools = jdbc.queryForList(
                "SELECT s.code, s.name, s.quota, s.rep_username, s.prefix, "
                        + "(SELECT count(*) FROM nm_invite_code i WHERE i.school_code = s.code) AS issued, "
                        + "(SELECT count(*) FROM nm_invite_code i "
                        + " WHERE i.school_code = s.code AND i.used_by IS NOT NULL) AS used "
                        + "FROM nm_school s ORDER BY s.created_at, s.code");
        for (Map<String, Object> s : schools) {
            decorateCounts(s);
        }
        List<Map<String, Object>> codes = jdbc.queryForList(
                "SELECT i.code, i.school_code, i.used_at, i.created_at, u.username AS used_by, u.real_name "
                        + "FROM nm_invite_code i LEFT JOIN nm_user u ON u.id = i.used_by "
                        + "ORDER BY i.school_code, i.code");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("schools", schools);
        body.put("codes", codes);
        return okJson(body);
    }

    /** 登记负责人请求体。 */
    public record SetRepRequest(String schoolCode, String username) {
    }

    private ServerResponse setRep(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        SetRepRequest req = readBody(request, SetRepRequest.class);
        if (req == null) {
            return adminError(400, "请求格式有误");
        }
        String schoolCode = req.schoolCode() == null ? "" : req.schoolCode().trim().toLowerCase(Locale.ROOT);
        String username = req.username() == null ? "" : req.username().trim();
        if (!schoolCode.matches(SCHOOL_CODE_PATTERN)) {
            return adminError(400, "学校代码无效");
        }
        if (!username.isEmpty() && !username.matches("[A-Za-z0-9_]{3,32}")) {
            return adminError(400, "用户名格式无效");
        }
        if (fetchSchool(schoolCode) == null) {
            return adminError(404, "学校代码不存在");
        }
        // 允许提前登记尚未注册的用户名：该用户凭邀请码注册时自动带上负责人标识
        jdbc.update("UPDATE nm_school SET rep_username = ? WHERE code = ?",
                username.isEmpty() ? null : username, schoolCode);
        syncRepFlag(schoolCode, username);
        return okJson(Map.of("message", "负责人已更新"));
    }

    /** 新增学校请求体。{@code prefix} 可空（从学校代码推断两位前缀）。 */
    public record CreateSchoolRequest(String code, String name, String prefix, Integer quota, String repUsername) {
    }

    private ServerResponse createSchool(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        CreateSchoolRequest req = readBody(request, CreateSchoolRequest.class);
        if (req == null) {
            return adminError(400, "请求格式有误");
        }
        String code = req.code() == null ? "" : req.code().trim().toLowerCase(Locale.ROOT);
        String name = req.name() == null ? "" : req.name().trim();
        if (!code.matches(SCHOOL_CODE_PATTERN)) {
            return adminError(400, "学校代码须为 2-16 位小写字母、数字、下划线或短横线");
        }
        if (name.isEmpty() || name.length() > 32) {
            return adminError(400, "学校名称须为 1-32 个字符");
        }
        int quota = req.quota() == null ? 10 : req.quota();
        if (quota < 1 || quota > MAX_QUOTA) {
            return adminError(400, "名额须为 1-" + MAX_QUOTA + " 的整数");
        }
        String prefix = normalizePrefix(req.prefix(), code);
        if (prefix == null) {
            return adminError(400, "邀请码前缀须为 2 位大写字母（学校代码无法推断时请手动填写）");
        }
        String repUsername = req.repUsername() == null ? "" : req.repUsername().trim();
        if (!repUsername.isEmpty() && !repUsername.matches("[A-Za-z0-9_]{3,32}")) {
            return adminError(400, "负责人用户名格式无效");
        }
        if (fetchSchool(code) != null) {
            return adminError(409, "学校代码已存在");
        }
        Integer sameName = jdbc.queryForObject(
                "SELECT count(*) FROM nm_school WHERE lower(name) = lower(?)", Integer.class, name);
        if (sameName != null && sameName > 0) {
            return adminError(409, "已存在同名学校");
        }
        try {
            return tx.execute(status -> {
                jdbc.update("INSERT INTO nm_school(code, name, quota, rep_username, prefix) VALUES (?,?,?,?,?)",
                        code, name, quota, repUsername.isEmpty() ? null : repUsername, prefix);
                if (!repUsername.isEmpty()) {
                    syncRepFlag(code, repUsername);
                }
                List<String> codes = insertCodes(code, prefix, quota);
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("message", "学校已创建，并生成 " + codes.size() + " 个邀请码");
                body.put("school", schoolView(code));
                body.put("codes", codes);
                return okJson(body);
            });
        } catch (DuplicateKeyException ex) {
            return adminError(409, "学校代码已存在");
        } catch (RuntimeException ex) {
            return adminError(500, "创建学校失败，请重试");
        }
    }

    /** 修改学校请求体：null 表示保持不变，{@code repUsername} 传空串表示清空负责人。 */
    public record UpdateSchoolRequest(String name, Integer quota, String repUsername) {
    }

    private ServerResponse updateSchool(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        String code = request.pathVariable("code") == null ? ""
                : request.pathVariable("code").trim().toLowerCase(Locale.ROOT);
        UpdateSchoolRequest req = readBody(request, UpdateSchoolRequest.class);
        if (req == null) {
            return adminError(400, "请求格式有误");
        }
        return tx.execute(status -> {
            Map<String, Object> existing = fetchSchoolForUpdate(code);
            if (existing == null) {
                return adminError(404, "学校代码不存在");
            }
            String name = existing.get("name") == null ? "" : String.valueOf(existing.get("name"));
            if (req.name() != null && !req.name().trim().isEmpty()) {
                name = req.name().trim();
                if (name.length() > 32) {
                    return adminError(400, "学校名称最多 32 个字符");
                }
            }
            int quota = ((Number) existing.get("quota")).intValue();
            if (req.quota() != null) {
                quota = req.quota();
                if (quota < 1 || quota > MAX_QUOTA) {
                    return adminError(400, "名额须为 1-" + MAX_QUOTA + " 的整数");
                }
                int issued = countCodes(code, false);
                int used = countCodes(code, true);
                if (quota < used) {
                    return adminError(400, "名额不能低于已使用数量（" + used + "）");
                }
                if (quota < issued) {
                    return adminError(400, "名额不能低于已发放邀请码数（" + issued + "），请先作废多余邀请码");
                }
            }
            String rep = existing.get("rep_username") == null ? "" : String.valueOf(existing.get("rep_username"));
            if (req.repUsername() != null) {
                rep = req.repUsername().trim();
                if (!rep.isEmpty() && !rep.matches("[A-Za-z0-9_]{3,32}")) {
                    return adminError(400, "负责人用户名格式无效");
                }
            }
            jdbc.update("UPDATE nm_school SET name = ?, quota = ?, rep_username = ? WHERE code = ?",
                    name, quota, rep.isEmpty() ? null : rep, code);
            syncRepFlag(code, rep);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("message", "已保存");
            body.put("school", schoolView(code));
            return okJson(body);
        });
    }

    /** 批量生成邀请码请求体；负责人自助接口只读取 {@code count}，忽略 {@code schoolCode}。 */
    public record GenerateCodesRequest(String schoolCode, Integer count) {
    }

    private ServerResponse adminGenerateCodes(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        GenerateCodesRequest req = readBody(request, GenerateCodesRequest.class);
        if (req == null) {
            return adminError(400, "请求格式有误");
        }
        String schoolCode = req.schoolCode() == null ? ""
                : req.schoolCode().trim().toLowerCase(Locale.ROOT);
        if (!schoolCode.matches(SCHOOL_CODE_PATTERN)) {
            return adminError(400, "请选择学校");
        }
        int count = req.count() == null ? 1 : req.count();
        if (count < 1 || count > MAX_GENERATE_PER_REQUEST) {
            return adminError(400, "单次生成数量须为 1-" + MAX_GENERATE_PER_REQUEST);
        }
        return generateCodesForSchool(schoolCode, count);
    }

    private ServerResponse adminDeleteCode(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        String code = request.pathVariable("code") == null ? ""
                : request.pathVariable("code").trim().toUpperCase(Locale.ROOT);
        return revokeCode(code, null);
    }

    /* ---------- 邀请码池公共逻辑 ---------- */

    /**
     * 事务内为指定学校生成邀请码：锁定学校行，校验已发放数 + 本次数量不超过名额。
     */
    private ServerResponse generateCodesForSchool(String schoolCode, int count) {
        try {
            return tx.execute(status -> {
                Map<String, Object> school = fetchSchoolForUpdate(schoolCode);
                if (school == null) {
                    return adminError(404, "学校代码不存在");
                }
                int quota = ((Number) school.get("quota")).intValue();
                int issued = countCodes(schoolCode, false);
                if (issued + count > quota) {
                    int can = Math.max(0, quota - issued);
                    return adminError(400, "超出名额：已发放 " + issued + " 个邀请码，名额 " + quota
                            + "，最多还能生成 " + can + " 个");
                }
                String prefix = storedPrefix(school, schoolCode);
                List<String> codes = insertCodes(schoolCode, prefix, count);
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("message", "已生成 " + codes.size() + " 个邀请码");
                body.put("codes", codes);
                return okJson(body);
            });
        } catch (RuntimeException ex) {
            return adminError(500, "生成邀请码失败，请重试");
        }
    }

    /**
     * 作废邀请码：仅允许作废未使用的邀请码；{@code requiredSchoolCode} 非空时校验归属（负责人自助）。
     */
    private ServerResponse revokeCode(String code, String requiredSchoolCode) {
        if (!code.matches(INVITE_CODE_PATTERN)) {
            return adminError(400, "邀请码格式无效");
        }
        try {
            return tx.execute(status -> {
                List<Map<String, Object>> rows = jdbc.queryForList(
                        "SELECT school_code, used_by FROM nm_invite_code WHERE code = ? FOR UPDATE", code);
                if (rows.isEmpty()) {
                    return adminError(404, "邀请码不存在");
                }
                Map<String, Object> row = rows.get(0);
                if (requiredSchoolCode != null
                        && !requiredSchoolCode.equalsIgnoreCase(String.valueOf(row.get("school_code")))) {
                    return adminError(403, "无权操作其他学校的邀请码");
                }
                if (row.get("used_by") != null) {
                    return adminError(400, "已使用的邀请码不能作废");
                }
                int deleted = jdbc.update(
                        "DELETE FROM nm_invite_code WHERE code = ? AND used_by IS NULL", code);
                if (deleted != 1) {
                    return adminError(409, "邀请码状态已变化，请刷新后重试");
                }
                return okJson(Map.of("message", "邀请码已作废"));
            });
        } catch (RuntimeException ex) {
            return adminError(500, "作废邀请码失败，请重试");
        }
    }

    /** 事务内锁定学校行并读取。 */
    private Map<String, Object> fetchSchoolForUpdate(String schoolCode) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT code, name, quota, rep_username, prefix, created_at FROM nm_school"
                        + " WHERE code = ? FOR UPDATE", schoolCode);
        return rows.isEmpty() ? null : rows.get(0);
    }

    private Map<String, Object> fetchSchool(String schoolCode) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT code, name, quota, rep_username, prefix, created_at FROM nm_school WHERE code = ?",
                schoolCode);
        return rows.isEmpty() ? null : rows.get(0);
    }

    /** 学校汇总视图：名额、已发放、已使用、未使用、剩余名额。 */
    private Map<String, Object> schoolView(String schoolCode) {
        Map<String, Object> row = fetchSchool(schoolCode);
        if (row == null) {
            return null;
        }
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("code", row.get("code"));
        item.put("name", row.get("name"));
        item.put("quota", ((Number) row.get("quota")).intValue());
        item.put("rep_username", row.get("rep_username"));
        item.put("prefix", row.get("prefix"));
        addCounts(item, schoolCode);
        return item;
    }

    /** 向学校行补上 issued / used / unused / remaining 统计。 */
    private void decorateCounts(Map<String, Object> school) {
        String code = String.valueOf(school.get("code"));
        int issued = toInt(school.get("issued"));
        int used = toInt(school.get("used"));
        int quota = toInt(school.get("quota"));
        school.put("issued", issued);
        school.put("used", used);
        school.put("unused", Math.max(0, issued - used));
        school.put("remaining", Math.max(0, quota - used));
    }

    private void addCounts(Map<String, Object> item, String schoolCode) {
        int issued = countCodes(schoolCode, false);
        int used = countCodes(schoolCode, true);
        int quota = toInt(item.get("quota"));
        item.put("issued", issued);
        item.put("used", used);
        item.put("unused", Math.max(0, issued - used));
        item.put("remaining", Math.max(0, quota - used));
    }

    private int countCodes(String schoolCode, boolean usedOnly) {
        String sql = usedOnly
                ? "SELECT count(*) FROM nm_invite_code WHERE school_code = ? AND used_by IS NOT NULL"
                : "SELECT count(*) FROM nm_invite_code WHERE school_code = ?";
        Integer count = jdbc.queryForObject(sql, Integer.class, schoolCode);
        return count == null ? 0 : count;
    }

    private static int toInt(Object value) {
        return value instanceof Number n ? n.intValue() : 0;
    }

    /** 生成并插入 count 个不重复邀请码，返回新码列表。 */
    private List<String> insertCodes(String schoolCode, String prefix, int count) {
        List<String> created = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            boolean ok = false;
            for (int attempt = 0; attempt < 8 && !ok; attempt++) {
                String code = prefix + "-" + randomCode();
                int inserted = jdbc.update(
                        "INSERT INTO nm_invite_code(code, school_code) VALUES (?, ?)"
                                + " ON CONFLICT (code) DO NOTHING", code, schoolCode);
                if (inserted == 1) {
                    created.add(code);
                    ok = true;
                }
            }
            if (!ok) {
                throw new IllegalStateException("邀请码随机生成冲突");
            }
        }
        return created;
    }

    private String randomCode() {
        StringBuilder sb = new StringBuilder(CODE_LENGTH);
        for (int i = 0; i < CODE_LENGTH; i++) {
            sb.append(CODE_ALPHABET.charAt(random.nextInt(CODE_ALPHABET.length())));
        }
        return sb.toString();
    }

    /** 已存前缀优先；历史学校缺前缀时从学校代码推断。 */
    private static String storedPrefix(Map<String, Object> school, String schoolCode) {
        Object stored = school.get("prefix");
        if (stored != null && String.valueOf(stored).matches(PREFIX_PATTERN)) {
            return String.valueOf(stored);
        }
        String derived = derivePrefix(schoolCode);
        return derived == null ? "NM" : derived;
    }

    /** 规范化前缀：显式传入优先，否则从学校代码中取两位大写字母。 */
    private static String normalizePrefix(String raw, String schoolCode) {
        if (raw != null && !raw.isBlank()) {
            String prefix = raw.trim().toUpperCase(Locale.ROOT);
            return prefix.matches(PREFIX_PATTERN) ? prefix : null;
        }
        return derivePrefix(schoolCode);
    }

    private static String derivePrefix(String schoolCode) {
        StringBuilder letters = new StringBuilder();
        for (int i = 0; i < schoolCode.length() && letters.length() < 2; i++) {
            char c = schoolCode.charAt(i);
            if (c >= 'a' && c <= 'z') {
                letters.append(Character.toUpperCase(c));
            }
        }
        return letters.length() == 2 ? letters.toString() : null;
    }

    /** 同步某校用户的 is_rep 标识：只有负责人用户名为 true。 */
    private void syncRepFlag(String schoolCode, String repUsername) {
        if (repUsername == null || repUsername.isEmpty()) {
            jdbc.update("UPDATE nm_user SET is_rep = false WHERE school_id = ?", schoolCode);
        } else {
            jdbc.update("UPDATE nm_user SET is_rep = (school_id = ? AND lower(username) = lower(?))",
                    schoolCode, repUsername);
        }
    }

    /** 管理员校验：未登录 401，已登录但非管理员 403，通过返回 null。 */
    private ServerResponse requireAdmin(ServerRequest request) {
        if (sessionAuth.currentUsername(request) == null) {
            return adminError(401, "未登录");
        }
        if (!sessionAuth.isAdmin(request)) {
            return adminError(403, "需要管理员权限");
        }
        return null;
    }

    /* ---------- 限流与请求辅助 ---------- */

    /** 单 IP 每分钟计数：窗口内首次请求开窗，超过上限拒绝。 */
    private boolean allow(String ip) {
        long now = System.currentTimeMillis();
        HitWindow window = hits.compute(ip, (key, prev) -> {
            if (prev == null || now - prev.start > RATE_WINDOW_MS) {
                HitWindow fresh = new HitWindow();
                fresh.start = now;
                fresh.count = 1;
                return fresh;
            }
            prev.count++;
            return prev;
        });
        if (hits.size() > 2048) {
            hits.entrySet().removeIf(e -> now - e.getValue().start > RATE_WINDOW_MS);
        }
        return window.count <= maxPerMinute;
    }

    /**
     * 客户端真实 IP：{@code CF-Connecting-IP} → {@code X-Real-IP} →
     * {@code X-Forwarded-For} 最后一段（由自家反代追加，客户端无法伪造）→ remoteAddr。
     */
    private static String clientIp(ServerRequest request) {
        String cloudflare = request.headers().firstHeader("CF-Connecting-IP");
        if (cloudflare != null && !cloudflare.isBlank()) {
            return cloudflare.trim();
        }
        String realIp = request.headers().firstHeader("X-Real-IP");
        if (realIp != null && !realIp.isBlank()) {
            return realIp.trim();
        }
        String forwarded = request.headers().firstHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            String[] parts = forwarded.split(",");
            return parts[parts.length - 1].trim();
        }
        HttpServletRequest servlet = request.servletRequest();
        return servlet == null || servlet.getRemoteAddr() == null ? "unknown" : servlet.getRemoteAddr();
    }

    /** 解析 JSON 请求体；格式错误或为空返回 null，由调用方回 400。 */
    private static <T> T readBody(ServerRequest request, Class<T> type) {
        try {
            return request.body(type);
        } catch (Exception ex) {
            return null;
        }
    }

    private static ServerResponse okJson(Object body) {
        return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /** 注册接口失败响应：{@code {"success": false, "message": ...}}。 */
    private static ServerResponse fail(int status, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("message", message);
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /** 管理 / 负责人接口失败响应：{@code {"error": ...}}（与后台既有约定一致）。 */
    private static ServerResponse adminError(int status, String message) {
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("error", message));
    }
}
