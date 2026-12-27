package com.nm.plugin.pilot;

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
 * 外校试点插件 —— 试点学校名额、一次性邀请码注册、负责人设置与管理端接口。
 *
 * <p>试点学校不参与南模学籍号 / 借书证号校验，凭一次性邀请码注册：注册后
 * {@code student_no} 为空、{@code school_id} 指向所属学校，供 Ginkgo 展示学校标识。
 * 邀请码由管理员在数据库中发放，核销后即失效。</p>
 *
 * <h3>提供的路由</h3>
 * <ul>
 *   <li>{@code GET  /api/pilot/info} —— 公开：试点学校与剩余名额（不披露邀请码本身）</li>
 *   <li>{@code POST /api/pilot/register} —— 公开：邀请码注册（核销 + 建号 + 查询码）</li>
 *   <li>{@code GET  /api/admin/pilot} —— 管理员：学校名额与邀请码使用情况</li>
 *   <li>{@code POST /api/admin/pilot/rep} —— 管理员：登记学校负责人</li>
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

    /** 单 IP 限流窗口（毫秒）。 */
    private static final long RATE_WINDOW_MS = 60_000L;

    /** 单个 IP 的计数窗口。 */
    private static final class HitWindow {
        long start;
        int count;
    }

    private JdbcTemplate jdbc;
    private TransactionTemplate tx;
    private SessionAuth sessionAuth;
    private AccountProvisioner provisioner;
    private int maxPerMinute = 20;
    private final Map<String, HitWindow> hits = new ConcurrentHashMap<>();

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
        return "1.0.0";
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

        ctx.registerRoute("/api/pilot/info", "GET", this::pilotInfo);
        ctx.registerRoute("/api/pilot/register", "POST", this::pilotRegister);
        ctx.registerRoute("/api/admin/pilot", "GET", this::adminList);
        ctx.registerRoute("/api/admin/pilot/rep", "POST", this::setRep);
        ctx.log("外校试点插件已挂载（邀请码注册；单 IP 限流 " + maxPerMinute + " 次/分钟）");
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
                "SELECT school_code, used_by FROM nm_invite_code WHERE code = ?", code);
        if (codes.isEmpty() || codes.get(0).get("used_by") != null) {
            return fail(400, "邀请码无效或已使用");
        }
        String schoolCode = String.valueOf(codes.get(0).get("school_code"));

        List<Map<String, Object>> schools = jdbc.queryForList(
                "SELECT name, quota, rep_username FROM nm_school WHERE code = ?", schoolCode);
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

    /* ---------- 管理员：试点名额与邀请码 ---------- */

    private ServerResponse adminList(ServerRequest request) {
        ServerResponse denied = requireAdmin(request);
        if (denied != null) {
            return denied;
        }
        List<Map<String, Object>> schools = jdbc.queryForList(
                "SELECT s.code, s.name, s.quota, s.rep_username, "
                        + "(SELECT count(*) FROM nm_invite_code i "
                        + " WHERE i.school_code = s.code AND i.used_by IS NOT NULL) AS used "
                        + "FROM nm_school s ORDER BY s.created_at, s.code");
        List<Map<String, Object>> codes = jdbc.queryForList(
                "SELECT i.code, i.school_code, i.used_at, i.created_at, u.username AS used_by, u.real_name "
                        + "FROM nm_invite_code i LEFT JOIN nm_user u ON u.id = i.used_by "
                        + "ORDER BY i.school_code, i.code");
        return okJson(Map.of("schools", schools, "codes", codes));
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
        String schoolCode = req.schoolCode() == null ? "" : req.schoolCode().trim();
        String username = req.username() == null ? "" : req.username().trim();
        if (!schoolCode.matches("[A-Za-z0-9_-]{1,32}")) {
            return adminError(400, "学校代码无效");
        }
        if (!username.isEmpty() && !username.matches("[A-Za-z0-9_]{3,32}")) {
            return adminError(400, "用户名格式无效");
        }
        if (!username.isEmpty() && !provisioner.usernameExists(username)) {
            return adminError(404, "该用户名尚未注册");
        }
        Integer schools = jdbc.queryForObject(
                "SELECT count(*) FROM nm_school WHERE code = ?", Integer.class, schoolCode);
        if (schools == null || schools == 0) {
            return adminError(404, "学校代码不存在");
        }
        jdbc.update("UPDATE nm_school SET rep_username = ? WHERE code = ?",
                username.isEmpty() ? null : username, schoolCode);
        jdbc.update("UPDATE nm_user SET is_rep = (school_id = ? AND lower(username) = lower(?))",
                schoolCode, username);
        return okJson(Map.of("message", "负责人已更新"));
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

    /** 管理接口失败响应：{@code {"error": ...}}（与后台既有约定一致）。 */
    private static ServerResponse adminError(int status, String message) {
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("error", message));
    }
}
