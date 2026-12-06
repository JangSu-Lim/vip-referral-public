// auth.js
const jwt = require('jsonwebtoken');

function signToken(payload, expiresIn = '2h') {
    return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn, algorithm: 'HS256' });   // ⭐ 서명 알고리즘 고정
}

// 고객(소개자) 토큰 검증
function requireReferrer(req, res, next) {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });   // ⭐ HS256 외 거부
        if (decoded.type !== 'referrer') throw new Error();
        req.referrerId = decoded.referrerId;
        next();
    } catch {
        res.status(401).json({ success: false, message: '로그인이 필요합니다.' });
    }
}

// ⭐ 관리자 계정 상태 확인 (활성 여부 + 토큰 무효화 기준 시각)
//    AdminAccounts.TokenValidAfter(BIGINT, 초) 이전에 발급된 토큰은 무효
//    → revoke-admin-sessions.js / change-admin-password.js 실행 시 기존 로그인이 끊김
//    DB 부담을 줄이기 위해 관리자별 15초 캐시 (끊기 명령 반영까지 최대 15초)
//    ※ db.js는 함수 안에서 불러옴 — 맨 위에서 불러오면 app.js의 .env 파싱보다 먼저 실행돼 환경변수 처리 순서가 바뀜
const ADMIN_STATE_TTL = 15 * 1000;
const adminStateCache = new Map();   // adminId → { at, exists, active, validAfter }

async function getAdminState(adminId) {
    const cached = adminStateCache.get(adminId);
    if (cached && Date.now() - cached.at < ADMIN_STATE_TTL) return cached;
    const { pool, poolConnect, sql } = require('./db');
    await poolConnect;
    const r = await pool.request()
        .input('id', sql.Int, adminId)
        .query('SELECT IsActive, TokenValidAfter FROM AdminAccounts WHERE AdminID = @id');
    const row = r.recordset[0];
    const state = {
        at: Date.now(),
        exists: !!row,
        active: !!row && (row.IsActive === true || row.IsActive === 1),
        validAfter: row && row.TokenValidAfter != null ? Number(row.TokenValidAfter) : 0
    };
    adminStateCache.set(adminId, state);
    return state;
}

// 관리자 상태 캐시 즉시 비우기 (텔레그램 '로그인 끊기'처럼 같은 서버 안에서 끊을 때 15초 대기 없이 반영)
function invalidateAdminState(adminId) {
    if (adminId == null) adminStateCache.clear();
    else adminStateCache.delete(adminId);
}

// 관리자 토큰 검증
async function requireAdmin(req, res, next) {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    let decoded;
    try {
        decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });   // ⭐ HS256 외 거부
        if (decoded.type !== 'admin') throw new Error();
    } catch {
        return res.status(401).json({ success: false, message: '관리자 인증이 필요합니다.' });
    }
    try {
        const st = await getAdminState(decoded.adminId);
        // ⭐ 비활성화된 계정 또는 끊기 명령 이전에 발급된 토큰은 즉시 거부
        if (!st.exists || !st.active || (decoded.iat || 0) < st.validAfter) {
            return res.status(401).json({ success: false, revoked: true, message: '로그인이 만료되었습니다. 다시 로그인해주세요.' });
        }
    } catch (e) {
        console.error('[requireAdmin] 계정 상태 확인 실패:', e.message);
        return res.status(503).json({ success: false, message: '잠시 후 다시 시도해주세요.' });
    }
    req.admin = decoded;
    next();
}

// 서버 측 마스킹
function maskName(n) { if (!n) return n; return n.length <= 1 ? n : n[0] + '*' + n.slice(2); }
function maskPhone(p) {
    if (!p) return p;
    const d = p.replace(/\D/g, '');
    if (d.length < 7) return p;
    return d.slice(0, 3) + '-****-' + d.slice(-4);
}

module.exports = { signToken, requireReferrer, requireAdmin, invalidateAdminState, maskName, maskPhone };