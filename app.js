const fs = require('fs');
const path = require('path');
const morgan = require('morgan');
const { signToken, requireReferrer, requireAdmin, invalidateAdminState, maskName, maskPhone } = require('./auth');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');    // ⭐ 추가
const jwt = require('jsonwebtoken');   // ⭐ 신청용 토큰(applyToken) 검증

// .env 파일 직접 파싱
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
    const lines = fs.readFileSync(envPath, 'utf8').split('\n');
    lines.forEach(line => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return;
        const idx = trimmed.indexOf('=');
        if (idx === -1) return;
        const key = trimmed.slice(0, idx).trim();
        const val = trimmed.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
        if (!process.env[key]) process.env[key] = val;
    });
}

//console.log('KEY:', process.env.SOLAPI_API_KEY);
//console.log('SECRET:', process.env.SOLAPI_API_SECRET);
//console.log('FROM:', process.env.SOLAPI_FROM);

// API 연동 서버 실행
const express = require("express");
const app = express();
app.set('trust proxy', 1);   // 프록시(nginx 등) 1대 뒤 — 실제 IP 획득 + rate limit 우회 방지

// ⭐ 보안 헤더 (helmet) — 클릭재킹·MIME스니핑·XSS 등 방어
//    CSP는 기존 페이지의 인라인 스크립트/스타일 호환을 위해 비활성화
const helmet = require("helmet");
app.use(helmet({
    contentSecurityPolicy: false,           // 인라인 코드 많은 기존 페이지 호환
    crossOriginEmbedderPolicy: false,       // 외부 리소스(폰트 등) 호환
    crossOriginResourcePolicy: false        // 정적 파일 로딩 호환
}));

const logDir = path.join(__dirname, 'logs');

if (!fs.existsSync(logDir)) {
    fs.mkdirSync(logDir);
}

// ⭐ 접속 로그: 일자별 파일 로테이션 + 1년 보관 (쿠팡식 로그 소실 방지)
const rfs = require('rotating-file-stream');
const accessLogStream = rfs.createStream(
    (time, index) => {
        if (!time) return 'access.log';
        const d = new Date(time);
        const p = n => String(n).padStart(2, '0');
        // ⭐ 같은 이름 파일이 이미 있으면 rfs가 index를 올려 다시 부름 → .2, .3 … 을 붙여 충돌 회피
        //    (같은 이름 파일이 겹치면 'Too many destination file attempts' 오류가 나는 것을 막음)
        return `access-${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}${index > 1 ? '.' + index : ''}.log`;
    },
    {
        interval: '1d',            // 매일 새 파일
        intervalBoundary: true,    // ⭐ 파일명에 '로그가 쌓인 날짜'를 사용 (기존: 다음 날짜로 하루 밀림)
        path: logDir,
        maxFiles: 730,             // ⭐ 730개(2년) 초과분 자동 삭제 — 민감정보(병력) 처리 시스템 접속기록 2년 보관
        compress: 'gzip'           // 지난 로그는 gzip 압축 (용량 절약)
    }
);

// ⭐ 접속로그 개인정보 보호
//    - IP 뒤에 붙는 :포트 제거
//    - URL·리퍼러의 토큰/이름/번호/검색어 값을 *** 로 마스킹 (로그 파일만으로 예약링크 열람·개인정보 노출 방지)
const LOG_MASK_PARAMS = /([?&](?:token|ref|name|phone|keyword|q|search)=)[^&#\s"]*/gi;
const LOG_MASK_PATHS = /(\/api\/(?:reservation-info|ref)\/)[^/?#\s"]+/gi;
function maskLogUrl(u) {
    return String(u || '').replace(LOG_MASK_PARAMS, '$1***').replace(LOG_MASK_PATHS, '$1***');
}
morgan.token('ip', (req) => {
    const ip = String(req.ip || '').replace('::ffff:', '');
    const m = ip.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);   // IPv4:포트 형태만 포트 제거
    return m ? m[1] : ip;
});
morgan.token('safe-url', (req) => maskLogUrl(req.originalUrl || req.url));
morgan.token('safe-referrer', (req) => maskLogUrl(req.headers['referer'] || req.headers['referrer'] || '-'));

app.use(morgan(':ip - :remote-user [:date[clf]] ":method :safe-url HTTP/:http-version" :status :res[content-length] ":safe-referrer" ":user-agent"', {
    stream: accessLogStream
}));

// ⭐ 보안 이벤트 로그 (security-YYYY-MM-DD.log, 2년 보관)
//    한 줄 = JSON 1건 → 관제 대시보드가 그대로 파싱. 환자 이름·번호·인증번호 값은 기록하지 않는다.
//    이벤트: ADMIN_LOGIN_SUCCESS / ADMIN_LOGIN_FAIL / ADMIN_LOCKED / ADMIN_UNLOCK / ADMIN_UNLOCK_RESEND
//           OTP_DISCARDED(kind: referrer·review·admin_unlock) / ADMIN_API / ADMIN_API_DENIED
const securityLogStream = rfs.createStream(
    (time, index) => {
        if (!time) return 'security.log';
        const d = new Date(time);
        const p = n => String(n).padStart(2, '0');
        return `security-${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}${index > 1 ? '.' + index : ''}.log`;
    },
    {
        interval: '1d',
        intervalBoundary: true,
        path: logDir,
        maxFiles: 730,             // 접속기록과 동일하게 2년 보관
        compress: 'gzip'
    }
);
// ⭐ 로그 파일 교체(로테이션) 오류가 서버 전체를 멈추지 않도록 — 오류는 기록만 하고 서비스는 계속
accessLogStream.on('error', e => console.error('[access-log] 로테이션 오류:', e.code || '', e.message));
securityLogStream.on('error', e => console.error('[security-log] 로테이션 오류:', e.code || '', e.message));
accessLogStream.on('warning', e => console.warn('[access-log] 경고:', e.message));
securityLogStream.on('warning', e => console.warn('[security-log] 경고:', e.message));

function kstNow() {
    return new Date(Date.now() + 9 * 60 * 60 * 1000);   // 서버 시간대와 무관하게 한국시간 기준
}
function kstIso() {
    return kstNow().toISOString().replace('Z', '+09:00');
}
function secLog(event, data) {
    try {
        securityLogStream.write(JSON.stringify({ ts: kstIso(), event, ...data }) + '\n');
    } catch (e) { console.error('[secLog] 기록 실패:', e.message); }
}
// 내부망(사설 IP) / 외부망 구분
function netType(ip) {
    const s = String(ip || '');
    if (/^(10\.|192\.168\.|127\.)/.test(s) || /^172\.(1[6-9]|2\d|3[01])\./.test(s) || s === '::1') return 'internal';
    return 'external';
}
// 야간(한국시간 22시~07시) 여부
const NIGHT_START_HOUR = 22;
const NIGHT_END_HOUR = 7;
function isNightKst() {
    const h = kstNow().getUTCHours();
    return h >= NIGHT_START_HOUR || h < NIGHT_END_HOUR;
}

// ⭐ 검색엔진·AI 수집 차단 — 관리자 화면, API, 개인 링크(예약·소개자 현황·인플루언서) 화면
//    공개 신청 화면(VIP/apply.html, general-apply.html)과 후기 목록은 검색 유입이 있어 제외
//    robots.txt(public/robots.txt)와 함께 사용: robots.txt는 '수집하지 말라', 이 헤더는 '검색 결과에 싣지 말라'
const NOINDEX_RE = /^\/(admin(\/|$)|api\/|statistics\.html|reservation\.html|VIP\/(list|list-login|vip-contacts)\.html|general\/review-login\.html|influencer\/)/i;
app.use((req, res, next) => {
    if (NOINDEX_RE.test(req.path)) res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
    next();
});

app.use(express.static('public'));

app.get('/', (req, res) => {
    res.redirect('/VIP/apply.html');
});

const sql = require("mssql");

const cors = require("cors");
// ⭐ 요청 속도 제한 (무차별 조회·대입 방어)
const { rateLimit, ipKeyGenerator } = require("express-rate-limit");
// IP에서 포트를 떼어내는 키 생성기 (이 환경은 req.ip에 포트가 붙어 들어옴)
const stripPortKey = (req, res) => {
    const ip = String(req.ip || '').replace(/:\d+[^:]*$/, '');  // 끝의 :포트 제거
    return ipKeyGenerator(ip);
};
// 무인증 토큰 조회 API: 1분당 30회 (정상 사용자는 안 걸리는 수준, 대량 조회 차단)
const publicApiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: stripPortKey,
    message: { success: false, message: '요청이 너무 많습니다. 잠시 후 다시 시도해주세요.' }
});
// 로그인·인증 API: 1분당 10회 (5회 잠금과 별개의 이중 방어)
const authLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: stripPortKey,
    message: { success: false, message: '요청이 너무 많습니다. 잠시 후 다시 시도해주세요.' }
});
// 소개 신청 API: IP당 1분 5회 (문자 대량 발송 악용 방지)
const referralLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: stripPortKey,
    message: { success: false, message: '요청이 너무 많습니다. 잠시 후 다시 시도해주세요.' }
});
// ⭐ XSS 이중 방어: 입력값에 < > 가 있으면 거부 (화면 이스케이프와 별개로 서버에서도 차단)
const ANGLE_MSG = '특수문자 < > 는 입력할 수 없습니다.';
function hasAngle(...vals) {
    return vals.some(v => v != null && /[<>]/.test(String(v)));
}
// ⭐ 신청용 토큰(applyToken): 소개자 조회 결과를 서버가 서명해 발급 → 신청 시 소개자 ID 위조 방지
//    기존 소개자: { type:'apply', referrerId }   신규 소개자: { type:'apply', newName, newPhone } (신청 시점에 등록)
const APPLY_TOKEN_TTL = '2h';
function verifyApplyToken(token) {
    try {
        const p = jwt.verify(String(token || ''), process.env.JWT_SECRET, { algorithms: ['HS256'] });   // ⭐ HS256 외 거부
        return p && p.type === 'apply' ? p : null;
    } catch (e) { return null; }
}
const PHONE_TAKEN_MSG = '이미 다른 이름으로 등록된 번호입니다. 담당자에게 문의해주세요.';

// 인증번호 입력 허용 횟수 (초과 시 코드 폐기 → 재발송 필요)
const CODE_MAX_TRIES = 5;
function genSecureCode() {
    return String(crypto.randomInt(100000, 1000000));   // ⭐ 보안 난수 6자리 (Math.random 대체)
}

// ⭐ CORS 제한: 자사 도메인만 허용 (외부 사이트의 무단 API 호출 차단)
//    같은 서버에서 직접 여는 경우(origin 없음)와 아래 허용 목록만 통과
const ALLOWED_ORIGINS = [
    'https://example.com',
    'https://www.example.com'
];
app.use(cors({
    origin: function (origin, callback) {
        // origin이 없는 요청(같은 서버 직접 접근, 앱 내부 호출 등)은 허용
        if (!origin) return callback(null, true);
        if (ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
        return callback(new Error('CORS 차단: 허용되지 않은 출처'));
    }
}));

// ⭐ 압축된 요청 본문 거부 — VIP 화면은 압축 요청을 보내지 않음.
//    압축 해제 과정의 취약점(예: 2026-10 Node.js Brotli 원격 코드 실행)이 로그인 없는 API로 닿는 경로를 앞단에서 차단
app.use((req, res, next) => {
    const enc = String(req.headers['content-encoding'] || '').trim().toLowerCase();
    if (enc && enc !== 'identity') {
        return res.status(415).json({ success: false, message: '지원하지 않는 요청 형식입니다.' });
    }
    next();
});
app.use(express.json({ limit: '100kb', inflate: false }));   // 요청 본문 100kb 제한 + 압축 본문 해제 안 함(이중 방어)   // 요청 본문 100kb 제한 (텍스트 신청이라 충분, 대용량 공격 차단)

const { pool, poolConnect } = require("./db");

// ⭐ 텔레그램 알림 모듈 (소개 신청 / 예약 완료 / 예약 미완료 리마인드)
const {
    notifyNewReferral,
    notifyReservationDone,
    startReminderScheduler,
    sendTelegram
} = require('./notify');
// ⭐ 텔레그램 버튼 처리 (관리자 로그인 알림의 [⛔ 로그인 끊기])
const { startTelegramActions, revokeKeyboard } = require('./telegram-actions');

// ⭐ 이상 접근 탐지: 무인증 조회 API를 한 IP가 1분에 너무 많이 호출하면 텔레그램 알림
//    (rate limit이 30회에서 차단하기 전, 20회 초과 시 관리자에게 미리 알림)
const ANOMALY_WINDOW = 60 * 1000;     // 1분
const ANOMALY_THRESHOLD = 20;         // 1분 20회 초과 시 알림
const ANOMALY_ALERT_COOLDOWN = 10 * 60 * 1000;  // 같은 IP 알림은 10분에 1번
const anomalyHits = new Map();        // ip → [timestamps]
const anomalyAlertedAt = new Map();   // ip → 마지막 알림 시각

function detectAnomaly(req, res, next) {
    try {
        const ip = (req.ip || '').replace(/:\d+[^:]*$/, '').replace('::ffff:', '') || 'unknown';
        const now = Date.now();
        const arr = (anomalyHits.get(ip) || []).filter(ts => now - ts < ANOMALY_WINDOW);
        arr.push(now);
        anomalyHits.set(ip, arr);

        if (arr.length > ANOMALY_THRESHOLD) {
            const last = anomalyAlertedAt.get(ip) || 0;
            if (now - last > ANOMALY_ALERT_COOLDOWN) {
                anomalyAlertedAt.set(ip, now);
                sendTelegram(
                    `🚨 <b>이상 접근 감지</b>\n\n` +
                    `무인증 조회 API가 짧은 시간에 대량 호출되었습니다.\n` +
                    `• IP: ${ip}\n` +
                    `• 호출: 최근 1분 ${arr.length}회\n` +
                    `• 경로: ${req.originalUrl}\n` +
                    `• 시각: ${new Date().toLocaleString('ko-KR')}\n\n` +
                    `자동 차단(속도 제한)이 적용 중이나, 지속되면 해당 IP 차단을 검토하세요.`
                ).catch(() => { });
            }
        }
    } catch (e) { /* 탐지 실패해도 요청은 정상 진행 */ }
    next();
}

// ⭐ 관리자 API 조회 기록 — 누가(관리자 ID) 언제 어떤 화면·데이터를 호출했는지 보안 로그에 남김
//    대상: /api/admin/*, /api/vip/*, /api/surgery/* (로그인·잠금해제는 별도 이벤트로 기록)
const ADMIN_API_RE = /^\/api\/(admin|vip|surgery)(\/|$)/;
const ADMIN_AUTH_RE = /^\/api\/admin\/(login|unlock)(\/|$)/;
app.use((req, res, next) => {
    const p = String(req.originalUrl || '').split('?')[0];
    if (!ADMIN_API_RE.test(p) || ADMIN_AUTH_RE.test(p)) return next();
    const started = Date.now();
    let adminId = null;
    try {
        const t = (req.headers.authorization || '').replace('Bearer ', '');
        const d = jwt.verify(t, process.env.JWT_SECRET, { algorithms: ['HS256'] });   // ⭐ HS256 외 거부
        if (d && d.type === 'admin') adminId = d.adminId;
    } catch (e) { /* 토큰 없음·만료 → DENIED로 기록 */ }
    res.on('finish', () => {
        const ip = getClientIp(req);
        // 토큰은 있었지만 끊김·비활성으로 거부된 경우 ADMIN_API_REJECTED
        const ev = !adminId ? 'ADMIN_API_DENIED' : (res.statusCode === 401 ? 'ADMIN_API_REJECTED' : 'ADMIN_API');
        secLog(ev, {
            adminId,
            method: req.method,
            path: maskLogUrl(req.originalUrl),
            status: res.statusCode,
            bytes: Number(res.getHeader('content-length')) || null,
            ms: Date.now() - started,
            ip,
            net: netType(ip)
        });
    });
    next();
});

// VIP 연락처 관리 라우터
const vipContactsRouter = require('./vip-contacts');
app.use('/api/vip', vipContactsRouter);

// VIP 문자 라우터 (템플릿·발송·이력)
const vipSmsRouter = require('./vip-sms');
app.use('/api/vip', vipSmsRouter);

// ⭐ 수술후기 라우터 (공개 목록/등록 + 관리자 검토/공개)
const ReviewsRouter = require('./reviews');
app.use('/api', ReviewsRouter);

// ⭐ 관리자 로그인 잠금 관리 (아이디+IP 조합 기준)
//    5회 실패 시 잠금 → 텔레그램 인증코드 발송 → 코드 입력으로만 해제
const LOGIN_MAX_FAIL = 5;
const LOGIN_CODE_TTL = 5 * 60 * 1000;   // 코드 유효 5분
const loginFailStore = new Map();       // key: loginId|ip → { fails, locked, code, codeAt }

function loginKey(loginId, ip) {
    return `${loginId || ''}|${ip || ''}`;
}
function getClientIp(req) {
    // ⭐ 프록시가 넘기는 'IP:포트'에서 포트 제거 — 포트가 붙으면 접속마다 키가 달라져 5회 잠금이 동작하지 않음
    const ip = String(req.ip || req.connection?.remoteAddress || '').replace('::ffff:', '');
    const m = ip.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
    return (m ? m[1] : ip) || 'unknown';
}
function genCode() {
    return genSecureCode();   // ⭐ 보안 난수 6자리
}
async function sendLockCode(loginId, ip, entry) {
    entry.code = genCode();
    entry.codeAt = Date.now();
    entry.codeTries = 0;
    await sendTelegram(
        `🔒 <b>관리자 로그인 잠금</b>\n\n` +
        `5회 이상 로그인 실패로 계정이 잠겼습니다.\n` +
        `• 아이디: ${loginId}\n` +
        `• IP: ${ip}\n` +
        `• 시각: ${new Date().toLocaleString('ko-KR')}\n\n` +
        `본인이 맞다면 아래 인증코드를 입력해 잠금을 해제하세요.\n` +
        `• 인증코드: <b>${entry.code}</b>\n` +
        `(5분간 유효)`
    ).catch(e => console.error('잠금 코드 발송 실패:', e.message));
}

// 관리자 로그인 API
app.post("/api/admin/login", authLimiter, async (req, res) => {

    const { loginId, password } = req.body;
    const ip = getClientIp(req);
    const key = loginKey(loginId, ip);
    const entry = loginFailStore.get(key) || { fails: 0, locked: false, code: null, codeAt: 0 };

    // 잠금 상태면 로그인 자체를 막고 잠금 응답
    if (entry.locked) {
        return res.json({ success: false, locked: true, message: '계정이 잠겼습니다. 텔레그램으로 받은 인증코드를 입력해주세요.' });
    }

    try {

        await poolConnect;

        const result = await pool.request()
            .input("loginId", loginId)
            .query(`
        SELECT *
        FROM AdminAccounts
        WHERE LoginID = @loginId
          AND IsActive = 1
      `);

        const fail = async (reason) => {
            entry.fails += 1;
            secLog('ADMIN_LOGIN_FAIL', { loginId: String(loginId || '').slice(0, 50), reason, fails: entry.fails, ip, net: netType(ip) });
            // 실패 알림 (텔레그램)
            sendTelegram(
                `⚠️ <b>관리자 로그인 실패</b> (${entry.fails}/${LOGIN_MAX_FAIL})\n` +
                `• 아이디: ${loginId || '(빈값)'}\n` +
                `• IP: ${ip}\n` +
                `• 시각: ${new Date().toLocaleString('ko-KR')}`
            ).catch(() => { });
            // 5회 도달 시 잠금 + 코드 발송
            if (entry.fails >= LOGIN_MAX_FAIL) {
                entry.locked = true;
                secLog('ADMIN_LOCKED', { loginId: String(loginId || '').slice(0, 50), ip, net: netType(ip) });
                await sendLockCode(loginId, ip, entry);
                loginFailStore.set(key, entry);
                return res.json({ success: false, locked: true, message: '5회 이상 실패로 계정이 잠겼습니다. 텔레그램 인증코드를 입력해주세요.' });
            }
            loginFailStore.set(key, entry);
            return res.json({ success: false, remaining: LOGIN_MAX_FAIL - entry.fails });
        };

        if (result.recordset.length === 0) {
            return await fail('no_account');
        }

        const admin = result.recordset[0];

        // ⭐ bcrypt로 비번 검증
        const ok = await bcrypt.compare(password, admin.PasswordHash);
        if (!ok) {
            return await fail('wrong_password');
        }

        // 성공 → 실패 카운트 초기화
        loginFailStore.delete(key);

        // ⭐ 외부망 로그인은 2차 인증: 텔레그램 인증코드 확인 후에만 로그인 완료
        if (netType(ip) === 'external') {
            return await startAdminOtp(admin, ip, res);
        }

        return await completeAdminLogin(admin, ip, res, { mfa: false });

    } catch (err) {

        const errorMessage = `
      [${new Date().toISOString()}]
      ${err.stack || err}
      `;

        fs.appendFileSync(
            path.join(logDir, 'error.log'),
            errorMessage
        );

        console.error(err);

        res.status(500).json({
            success: false
        });

    }

});

// ⭐ 관리자 로그인 완료 처리 (토큰 발급 + 기록 + 외부망·야간 알림) — 일반 로그인·2차 인증 공통
async function completeAdminLogin(admin, ip, res, { mfa }) {
    // 마지막 로그인 시간 업데이트
    await pool.request()
        .input("adminId", admin.AdminID)
        .query(`
        UPDATE AdminAccounts
        SET LastLoginAt = GETDATE()
        WHERE AdminID = @adminId
      `);

    const token = signToken({
        type: 'admin',
        adminId: admin.AdminID,
        role: admin.AdminRole
    }, '8h');   // 관리자 토큰 8시간 만료 (탈취 시 수명 제한)

    // ⭐ 로그인 성공 기록 + 외부망·야간 로그인은 텔레그램 알림
    const net = netType(ip);
    const night = isNightKst();
    secLog('ADMIN_LOGIN_SUCCESS', { adminId: admin.AdminID, loginId: admin.LoginID, ip, net, night, mfa: !!mfa });
    if (net === 'external' || night) {
        sendTelegram(
            `🔐 <b>관리자 로그인 (${net === 'external' ? '외부망' : '내부망'}${night ? '·야간' : ''}${mfa ? '·2차 인증 완료' : ''})</b>\n` +
            `• 관리자: ${String(admin.AdminName || '').replace(/[<>&]/g, '')} (${String(admin.LoginID || '').replace(/[<>&]/g, '')})\n` +
            `• IP: ${ip}\n` +
            `• 시각: ${new Date().toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' })}\n\n` +
            `정상 로그인이면 그대로 두세요. 본인이 아니면 아래 버튼으로 끊을 수 있습니다.`,
            { reply_markup: revokeKeyboard(admin.AdminID, Math.floor(Date.now() / 1000)) }
        ).catch(() => { });
    }

    return res.json({
        success: true,
        token,                    // ⭐ 토큰 추가
        adminName: admin.AdminName,
        adminRole: admin.AdminRole,
        DeptName: admin.DeptName
    });
}

// ⭐ 외부망 관리자 2차 인증 (텔레그램 인증코드)
//    비밀번호가 맞으면 코드를 VIP 알림방으로 보내고, 로그인 화면에서 코드 입력 → /api/admin/login/otp 에서 로그인 완료
const ADMIN_OTP_TTL = 5 * 60 * 1000;   // 5분 유효
const adminOtpStore = new Map();       // ticket → { admin, ip, code, exp, tries }
setInterval(() => {                    // 만료된 요청 정리
    const now = Date.now();
    for (const [t, v] of adminOtpStore) if (v.exp < now) adminOtpStore.delete(t);
}, 10 * 60 * 1000).unref();

const ADMIN_OTP_REUSE_MS = 60 * 1000;  // 같은 관리자·같은 IP의 연속 요청은 1분간 같은 코드 재사용(중복 발송 방지)

async function startAdminOtp(admin, ip, res) {
    // ⭐ 로그인 버튼 두 번 누름·키보드 Enter 중복 등으로 연달아 들어온 요청 → 새 코드를 보내지 않고 기존 요청 재사용
    const now = Date.now();
    for (const [t, v] of adminOtpStore) {
        if (v.admin.AdminID !== admin.AdminID) continue;
        if (v.ip === ip && v.exp > now && now - v.createdAt < ADMIN_OTP_REUSE_MS) {
            return res.json({ success: false, otpRequired: true, otpTicket: t, message: '텔레그램으로 받은 인증코드 6자리를 입력해주세요.' });
        }
        adminOtpStore.delete(t);   // 그 외 이전 요청은 폐기 → 항상 마지막 코드 하나만 유효
    }

    const code = genSecureCode();
    const ticket = crypto.randomBytes(24).toString('hex');
    // 발송 전에 먼저 등록 — 거의 동시에 들어온 두 번째 요청도 이 요청을 재사용하게 함
    adminOtpStore.set(ticket, {
        admin: { AdminID: admin.AdminID, LoginID: admin.LoginID, AdminName: admin.AdminName, AdminRole: admin.AdminRole, DeptName: admin.DeptName },
        ip, code, exp: Date.now() + ADMIN_OTP_TTL, tries: 0, createdAt: Date.now()
    });
    const safeName = String(admin.AdminName || '').replace(/[<>&]/g, '');
    const safeId = String(admin.LoginID || '').replace(/[<>&]/g, '');
    const sent = await sendTelegram(
        `🔑 <b>외부망 로그인 인증코드</b>\n\n` +
        `• 관리자: ${safeName} (${safeId})\n` +
        `• IP: ${ip}\n` +
        `• 인증코드: <b>${code}</b> (5분 유효)\n\n` +
        `본인이 요청한 로그인이 아니면 코드를 입력하지 마세요.\n` +
        `비밀번호가 맞게 입력된 상태이므로 서버에서 비밀번호를 바꾸세요: node change-admin-password.js ${safeId}`
    );
    if (!sent) {
        adminOtpStore.delete(ticket);
        secLog('ADMIN_OTP_SEND_FAIL', { adminId: admin.AdminID, loginId: admin.LoginID, ip, net: 'external' });
        return res.json({ success: false, message: '인증코드 발송에 실패했습니다. 잠시 후 다시 시도하거나 병원 내부에서 로그인해주세요.' });
    }
    secLog('ADMIN_OTP_SENT', { adminId: admin.AdminID, loginId: admin.LoginID, ip, net: 'external' });
    return res.json({ success: false, otpRequired: true, otpTicket: ticket, message: '텔레그램으로 받은 인증코드 6자리를 입력해주세요.' });
}

app.post("/api/admin/login/otp", authLimiter, async (req, res) => {
    const { otpTicket, code } = req.body || {};
    const ip = getClientIp(req);
    const entry = adminOtpStore.get(String(otpTicket || ''));
    if (!entry) {
        return res.json({ success: false, restart: true, message: '인증 요청이 없거나 만료되었습니다. 다시 로그인해주세요.' });
    }
    if (Date.now() > entry.exp) {
        adminOtpStore.delete(String(otpTicket));
        return res.json({ success: false, restart: true, message: '인증코드가 만료되었습니다(5분). 다시 로그인해주세요.' });
    }
    if (String(code || '').trim() !== entry.code) {
        entry.tries += 1;
        secLog('ADMIN_OTP_FAIL', { adminId: entry.admin.AdminID, loginId: entry.admin.LoginID, tries: entry.tries, ip, net: netType(ip) });
        if (entry.tries >= CODE_MAX_TRIES) {
            adminOtpStore.delete(String(otpTicket));
            secLog('OTP_DISCARDED', { kind: 'admin_login', loginId: entry.admin.LoginID, ip, net: netType(ip) });
            return res.json({ success: false, restart: true, message: '인증코드를 5회 틀렸습니다. 다시 로그인해주세요.' });
        }
        return res.json({ success: false, message: `인증코드가 일치하지 않습니다. (${CODE_MAX_TRIES - entry.tries}회 남음)` });
    }
    adminOtpStore.delete(String(otpTicket));
    try {
        return await completeAdminLogin(entry.admin, ip, res, { mfa: true });
    } catch (err) {
        console.error(err);
        return res.status(500).json({ success: false });
    }
});

// ⭐ 관리자 로그인 잠금 해제 (텔레그램 인증코드 입력)
app.post("/api/admin/unlock", authLimiter, async (req, res) => {
    const { loginId, code } = req.body;
    const ip = getClientIp(req);
    const key = loginKey(loginId, ip);
    const entry = loginFailStore.get(key);

    if (!entry || !entry.locked) {
        return res.json({ success: false, message: '잠금 상태가 아닙니다.' });
    }
    if (!entry.code) {
        return res.json({ success: false, message: '인증코드가 없습니다. 재발송을 요청해주세요.' });
    }
    // 코드 만료(5분) 체크
    if (Date.now() - entry.codeAt > LOGIN_CODE_TTL) {
        return res.json({ success: false, expired: true, message: '인증코드가 만료되었습니다. 재발송을 요청해주세요.' });
    }
    if (String(code) !== entry.code) {
        entry.codeTries = (entry.codeTries || 0) + 1;
        if (entry.codeTries >= CODE_MAX_TRIES) {
            entry.code = null;   // ⭐ 5회 실패 시 코드 폐기 (재발송 필요)
            secLog('OTP_DISCARDED', { kind: 'admin_unlock', loginId: String(loginId || '').slice(0, 50), ip, net: netType(ip) });
            loginFailStore.set(key, entry);
            return res.json({ success: false, message: '인증코드 입력 횟수를 초과했습니다. 재발송을 요청해주세요.' });
        }
        loginFailStore.set(key, entry);
        return res.json({ success: false, message: `인증코드가 일치하지 않습니다. (${CODE_MAX_TRIES - entry.codeTries}회 남음)` });
    }

    // 해제: 실패 카운트·잠금 초기화
    loginFailStore.delete(key);
    secLog('ADMIN_UNLOCK', { loginId: String(loginId || '').slice(0, 50), ip, net: netType(ip) });
    sendTelegram(
        `🔓 <b>관리자 로그인 잠금 해제</b>\n` +
        `• 아이디: ${loginId}\n• IP: ${ip}\n• 시각: ${new Date().toLocaleString('ko-KR')}`
    ).catch(() => { });
    res.json({ success: true, message: '잠금이 해제되었습니다. 다시 로그인해주세요.' });
});

// ⭐ 관리자 로그인 잠금 인증코드 재발송 (5분 경과 후)
app.post("/api/admin/unlock/resend", authLimiter, async (req, res) => {
    const { loginId } = req.body;
    const ip = getClientIp(req);
    const key = loginKey(loginId, ip);
    const entry = loginFailStore.get(key);

    if (!entry || !entry.locked) {
        return res.json({ success: false, message: '잠금 상태가 아닙니다.' });
    }
    // 직전 발송 후 5분이 지나야 재발송 허용
    if (entry.codeAt && Date.now() - entry.codeAt < LOGIN_CODE_TTL) {
        const wait = Math.ceil((LOGIN_CODE_TTL - (Date.now() - entry.codeAt)) / 1000);
        return res.json({ success: false, message: `${wait}초 후 재발송할 수 있습니다.` });
    }
    await sendLockCode(loginId, ip, entry);
    loginFailStore.set(key, entry);
    secLog('ADMIN_UNLOCK_RESEND', { loginId: String(loginId || '').slice(0, 50), ip, net: netType(ip) });
    res.json({ success: true, message: '인증코드를 다시 발송했습니다.' });
});

// 신청 API
/* ── 소개 신청 입력 유효성 검사 (테스트/장난 입력 차단) ── */
const BANNED_NAME = ['테스트', 'test', '시험', '샘플', 'sample', 'asdf', 'qwer', 'ㅁㄴㅇ', 'ㅁㄴㅇㄹ', 'ㅌㅅㅌ', 'ㅋㅋ', 'ㅎㅎ', 'ㅇㅇ', 'abc', 'aaa', '111'];

function validateName(raw) {
    const n = (raw || '').trim();
    if (n.length < 2) return '이름을 정확히 입력해주세요.';
    // 자음/모음만 (완성되지 않은 한글) 거부
    if (/^[ㄱ-ㅎㅏ-ㅣ]+$/.test(n)) return '이름을 정확히 입력해주세요.';
    // 숫자/특수문자만 거부 (한글 또는 영문 글자가 하나도 없으면)
    if (!/[가-힣a-zA-Z]/.test(n)) return '이름을 정확히 입력해주세요.';
    // 같은 글자 반복 (ㅋㅋㅋ, aaaa, 하하하 등 3자 이상 동일)
    if (/^(.)\1{2,}$/.test(n.replace(/\s/g, ''))) return '이름을 정확히 입력해주세요.';
    // 금지어 포함
    const low = n.toLowerCase().replace(/\s/g, '');
    if (BANNED_NAME.some(b => low.includes(b.toLowerCase()))) return '이름을 정확히 입력해주세요.';
    return null;
}

function validatePhone(raw) {
    const p = (raw || '').replace(/[^0-9]/g, '');
    // 한국 휴대폰: 010 + 8자리 = 11자리
    if (!/^010[0-9]{8}$/.test(p)) return '휴대폰 번호를 정확히 입력해주세요.';
    // 같은 숫자 반복 (01011111111, 01000000000 등)
    if (/^010(\d)\1{7}$/.test(p)) return '휴대폰 번호를 정확히 입력해주세요.';
    return null;
}

app.post("/api/referrals", referralLimiter, async (req, res) => {


    const {
        applyToken,   // ⭐ 소개자 확인 시 서버가 발급한 서명 토큰 (referrerId를 직접 받지 않음)
        relation,
        desiredDoctor,
        patientName,
        patientPhone,
        isPrivacyAgree,
        reservationType,
        customerType   // ⭐ 추가: 'VIP' / 'GENERAL'
    } = req.body;



    // ⭐ 소개자 확인 토큰 검증 (없거나 만료·위조면 거부)
    const applyInfo = verifyApplyToken(applyToken);
    if (!applyInfo) {
        return res.json({ success: false, referrerExpired: true, message: '소개자 확인이 만료되었습니다. 소개자 조회를 다시 해주세요.' });
    }
    let referrerId = applyInfo.referrerId || null;

    // ⭐ 개인정보 수집·이용 동의 필수 (서버에서 재확인)
    if (!(isPrivacyAgree === true || isPrivacyAgree === 'true' || isPrivacyAgree === 1 || isPrivacyAgree === '1')) {
        return res.json({ success: false, message: '개인정보 수집 및 이용 동의가 필요합니다.' });
    }
    // ⭐ < > 입력 차단
    if (hasAngle(patientName, patientPhone, relation, desiredDoctor, reservationType, customerType)) {
        return res.json({ success: false, message: ANGLE_MSG });
    }

    // ⭐ 입력 유효성 검사 (테스트/장난 입력 차단)
    const nameErr = validateName(patientName);
    if (nameErr) return res.json({ success: false, message: nameErr });
    const phoneErr = validatePhone(patientPhone);
    if (phoneErr) return res.json({ success: false, message: phoneErr });

    // ⭐ 필드 길이 제한 (비정상적으로 긴 입력 차단)
    const lenLimit = [
        [patientName, 40, '이름'],
        [patientPhone, 20, '연락처'],
        [relation, 50, '소개 관계'],
        [desiredDoctor, 50, '희망 의료진'],
        [reservationType, 20, '예약 구분'],
        [customerType, 20, '고객 구분']
    ];
    for (const [val, max, label] of lenLimit) {
        if (val && String(val).length > max) {
            return res.json({ success: false, message: `${label} 입력이 너무 깁니다.` });
        }
    }

    try {
        await poolConnect;
        console.log("👉 DB 연결 OK");

        // ⭐ 신규 소개자는 '실제 신청 시점'에만 등록 (조회만 하고 떠난 입력은 DB에 남지 않음)
        if (!referrerId) {
            const newName = String(applyInfo.newName || '').trim();
            const newPhone = String(applyInfo.newPhone || '').replace(/-/g, '');
            if (!newName || !newPhone) {
                return res.json({ success: false, referrerExpired: true, message: '소개자 확인이 필요합니다. 소개자 조회를 다시 해주세요.' });
            }
            const exist = await pool.request()
                .input('PHONE', sql.NVarChar, newPhone)
                .query(`SELECT TOP 1 ReferrerID, Name FROM Referrers WHERE REPLACE(CALL_NUM, '-', '') = @PHONE`);
            if (exist.recordset.length > 0) {
                // 그사이 같은 번호가 등록된 경우: 이름이 같으면 그 소개자로, 다르면 거부
                if (String(exist.recordset[0].Name || '').trim() !== newName) {
                    return res.json({ success: false, message: PHONE_TAKEN_MSG });
                }
                referrerId = exist.recordset[0].ReferrerID;
            } else {
                const ins = await pool.request()
                    .input('NAME', sql.NVarChar, newName)
                    .input('PHONE', sql.NVarChar, newPhone)
                    .query(`INSERT INTO Referrers (Name, CALL_NUM) OUTPUT INSERTED.ReferrerID VALUES (@NAME, @PHONE)`);
                referrerId = ins.recordset[0].ReferrerID;
            }
        }

        // 오늘 동일 신청 존재 여부 체크
        const duplicateCheck = await pool.request()
            .input("patientName", patientName)
            .input("patientPhone", patientPhone)
            .query(`
        SELECT TOP 1 *
        FROM ReferralApplications
        WHERE PatientName = @patientName
          AND PatientPhone = @patientPhone
          AND CAST(RegDate AS DATE) = CAST(GETDATE() AS DATE)
      `);

        if (duplicateCheck.recordset.length > 0) {

            return res.json({
                success: false,
                message: "금일 신청내역이 존재합니다 담당자에게 문의해주세요"
            });
        }

        // ⭐ 예약 링크용 랜덤 토큰 생성
        const accessToken = crypto.randomUUID();

        const result = await pool.request()

            .input("referrerId", referrerId)
            .input("relation", relation)
            .input("desiredDoctor", desiredDoctor)
            .input("patientName", patientName)
            .input("patientPhone", patientPhone)
            .input("isPrivacyAgree", isPrivacyAgree)
            .input("reservationType", reservationType)
            .input("accessToken", accessToken)        // ⭐ 추가
            .input("customerType", customerType || 'VIP')   // ⭐ 추가
            .query(`
      INSERT INTO ReferralApplications (
          ReferrerId,
          Status,
          Relationship,
          DesiredStaff,
          PatientName,
          PatientPhone,
          PrivacyAgreed,
          RegDate,
          RESERVATION_TYPE,
          AccessToken,
          CustomerType
      )

      OUTPUT INSERTED.AppID

      VALUES (
          @referrerId,
          '접수대기',
          @relation,
          @desiredDoctor,
          @patientName,
          @patientPhone,
          @isPrivacyAgree,
          GETDATE(),
          @reservationType,
          @accessToken,
          @customerType
      )
    `);



        /* 생성된 AppID */
        const appId = result.recordset[0].AppID;

        /* 예약 링크 생성 (⭐ appId 대신 token) */
        const reservationLink =
            `${process.env.BASE_URL}/reservation.html?token=${accessToken}`;

        /* ⭐ 소개자 이름 조회 (문자·텔레그램 알림 공통 사용) */
        let referrerName = '소개자';
        try {
            const referrerResult = await pool.request()
                .input("referrerId", sql.Int, referrerId)
                .query(`
      SELECT Name
      FROM Referrers
      WHERE ReferrerID = @referrerId
    `);
            referrerName = referrerResult.recordset[0]?.Name || '소개자';
        } catch (nameErr) {
            console.error('소개자 이름 조회 실패:', nameErr.message);
        }

        /* ⭐ 텔레그램 알림 (실패해도 신청은 유지) */
        notifyNewReferral({
            appId,
            patientName,
            patientPhone,
            customerType: customerType || 'VIP',
            reservationType,
            referrerName,
            relation,
            desiredStaff: desiredDoctor
        }).catch(e => console.error('텔레그램 알림 실패:', e.message));


        if (reservationType === 'SURGERY') {

            /* 문자 발송 */
            const messageService = new SolapiMessageService(
                process.env.SOLAPI_API_KEY,
                process.env.SOLAPI_API_SECRET
            );

            // 문자 발송 시도 (실패해도 신청은 유지)
            try {

                await messageService.send({
                    to: patientPhone.replace(/-/g, ''),
                    from: process.env.SOLAPI_FROM,
                    text:
                        `[샘플안과]

안녕하세요 ${patientName}님.

${referrerName}님의 소개로 소개 등록이 완료되었습니다.

아래 링크에서 예약 희망 정보를 입력해주시면,
확인 후 업무시간 내 담당자가 연락드려
예약 가능 일정 안내 및 예약 확정을 도와드릴 예정입니다.

※ 현재는 예약 접수 단계이며,
예약 확정 상태는 아닙니다.

${reservationLink}

감사합니다.`
                });

                console.log('예약 링크 문자 발송 성공');

            } catch (smsErr) {

                console.error(
                    '예약 링크 문자 발송 실패:',
                    smsErr.message
                );

            }
            console.log(
                '예약구분:',
                reservationType
            );
        }

        res.json({
            success: true,
            appId,
            reservationLink
        });

    } catch (err) {
        console.error("🔥 에러:", err);
        res.status(500).json({ success: false });   // 내부 에러메시지 노출 제거
    }
});


// 조회 API
app.get("/api/referrals", requireReferrer, async (req, res) => {
    try {
        await poolConnect;
        const referrerId = req.referrerId;   // ⭐ 토큰에서만. 쿼리값 안 씀
        const { name, phone, status } = req.query;

        const request = pool.request();
        let query = `
      SELECT A.AppID, A.Status, A.Relationship, A.DesiredStaff,
             A.PatientName, A.PatientPhone, A.PrivacyAgreed, A.RegDate,
             A.ReferrerId, A.RESERVATION_TYPE, A.CustomerType,
             R.Name AS ReferrerName,
             S.RecordID, S.SurgeryMethod, S.SurgeryDate, S.Result1Month, S.Satisfaction
      FROM ReferralApplications A
      LEFT JOIN SurgeryRecords S ON A.AppID = S.AppID
      LEFT JOIN Referrers R ON A.ReferrerId = R.ReferrerId
      WHERE 1=1
        AND ISNULL(RESERVATION_TYPE,'SURGERY') <> 'GENERAL'
        AND A.ReferrerId = @referrerId
    `;
        request.input("referrerId", sql.Int, referrerId);

        if (name) { query += ` AND A.PatientName LIKE '%' + @name + '%' `; request.input("name", name); }
        if (phone) { query += ` AND A.PatientPhone LIKE '%' + @phone + '%' `; request.input("phone", phone); }
        if (status) { query += ` AND A.Status = @status `; request.input("status", status); }
        query += ` ORDER BY A.AppID DESC`;

        const result = await request.query(query);

        // ⭐ 응답 전에 서버에서 마스킹 + 불필요 필드 제거(ReferrerPhone 등은 아예 제외)
        const masked = result.recordset.map(r => ({
            ...r,
            PatientName: maskName(r.PatientName),
            PatientPhone: maskPhone(r.PatientPhone)
        }));

        res.json({ success: true, data: masked });

    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });   // err.message 노출 제거
    }
});

// 관리자 전용 — 전체 환자 조회 (마스킹 없음)
app.get("/api/admin/referrals", requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const { keyword } = req.query;

        const request = pool.request();
        let query = `
      SELECT A.AppID, A.Status, A.Relationship, A.DesiredStaff,
             A.PatientName, A.PatientPhone, A.PrivacyAgreed, A.RegDate,
             A.ReferrerId, A.RESERVATION_TYPE, A.CustomerType,
             A.ReservationCompleted,
             R.Name AS ReferrerName,
             S.RecordID, S.SurgeryMethod, S.SurgeryDate, S.Result1Month, S.Satisfaction,
             D.IsLensWorn, D.LensOffPeriod, D.MedicalHistory, D.SameDaySurgery,
             D.PrefSurgery, D.PrefResDate, D.ScheduleDetail, D.BirthDate
      FROM ReferralApplications A
      LEFT JOIN SurgeryRecords S ON A.AppID = S.AppID
      LEFT JOIN Referrers R ON A.ReferrerId = R.ReferrerId
      LEFT JOIN RESERVATIONDETAILS D ON A.AppID = D.AppID
      WHERE 1=1
        AND ISNULL(RESERVATION_TYPE,'SURGERY') <> 'GENERAL'
    `;

        if (keyword) {
            query += ` AND (A.PatientName LIKE '%' + @keyword + '%'
                   OR S.SurgeryMethod LIKE '%' + @keyword + '%') `;
            request.input("keyword", keyword);
        }

        query += ` ORDER BY A.AppID DESC`;

        const result = await request.query(query);

        res.json({ success: true, data: result.recordset });   // 관리자는 원본 그대로

    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });
    }
});

app.post('/api/reservations', publicApiLimiter, detectAnomaly, async (req, res) => {

    // ⭐ < > 입력 차단
    const b = req.body || {};
    if (hasAngle(b.lens, b.lensPeriod, b.surgery, b.disease, b.schedule, b.oneday, b.birth, b.reserveDate, b.doctor)) {
        return res.json({ success: false, message: ANGLE_MSG });
    }

    // ⭐ 필드 길이 제한 (비정상적으로 긴 입력 차단)
    const resLenLimit = [
        [req.body.lens, 50, '렌즈 정보'],
        [req.body.lensPeriod, 50, '렌즈 해제 기간'],
        [req.body.surgery, 50, '희망 수술'],
        [req.body.disease, 1000, '질환/병력'],
        [req.body.schedule, 1000, '일정 상세'],
        [req.body.oneday, 10, '당일 수술 여부']
    ];
    for (const [val, max, label] of resLenLimit) {
        if (val && String(val).length > max) {
            return res.json({ success: false, message: `${label} 입력이 너무 깁니다.` });
        }
    }

    try {

        await poolConnect;

        // ⭐ 토큰 검증: 예약 링크 토큰이 해당 appId의 것과 일치해야만 저장 허용
        //    (토큰 없이 appId만으로 남의 예약에 저장하는 것을 차단)
        const token = req.body.token;
        if (!token) {
            return res.status(401).json({ success: false, message: '유효하지 않은 접근입니다.' });
        }
        const tokenCheck = await pool.request()
            .input('AppID', sql.Int, req.body.appId)
            .input('token', sql.NVarChar, token)
            .query(`
        SELECT AppID, RegDate FROM ReferralApplications
        WHERE AppID = @AppID AND AccessToken = @token
      `);
        if (tokenCheck.recordset.length === 0) {
            return res.status(403).json({ success: false, message: '유효하지 않은 예약 링크입니다.' });
        }
        // ⭐ 링크 만료(7일) — 조회 API와 동일 기준을 저장에도 적용
        const regAt = new Date(tokenCheck.recordset[0].RegDate);
        if ((Date.now() - regAt.getTime()) / (1000 * 60 * 60 * 24) > 7) {
            return res.json({ success: false, expired: true, message: '예약 링크가 만료되었습니다.' });
        }

        // ⭐ 이미 예약 완료 여부 확인
        const check = await pool.request()
            .input('AppID', sql.Int, req.body.appId)
            .query(`
        SELECT ReservationCompleted
        FROM ReferralApplications
        WHERE AppID = @AppID
      `);

        if (
            check.recordset.length > 0 &&
            check.recordset[0].ReservationCompleted === true
        ) {

            return res.json({
                success: false,
                completed: true,
                message: '이미 예약 완료된 신청입니다.'
            });

        }


        // 예약 저장
        await pool.request()
            .input('AppID', sql.Int, req.body.appId)
            .input('BirthDate', sql.Date, req.body.birth)
            .input('IsLensWorn', sql.NVarChar, req.body.lens)
            .input('LensOffPeriod', sql.NVarChar, req.body.lensPeriod)
            .input('PrefSurgery', sql.NVarChar, req.body.surgery)
            .input('MedicalHistory', sql.NVarChar, req.body.disease)
            .input('ScheduleDetail', sql.NVarChar, req.body.schedule)
            .input('PrefResDate', sql.Date, req.body.reserveDate)
            .input('SameDaySurgery', sql.NVarChar, req.body.oneday)
            .query(`
        INSERT INTO RESERVATIONDETAILS (
          AppID,
          BirthDate,
          IsLensWorn,
          LensOffPeriod,
          PrefSurgery,
          MedicalHistory,
          ScheduleDetail,
          PrefResDate,
          SameDaySurgery
        )
        VALUES (
          @AppID,
          @BirthDate,
          @IsLensWorn,
          @LensOffPeriod,
          @PrefSurgery,
          @MedicalHistory,
          @ScheduleDetail,
          @PrefResDate,
          @SameDaySurgery
        )
      `);

        // ⭐ 예약 완료 처리 + 상태 전환
        //    접수대기 → 예약신청완료 (수술완료 등 이후 상태는 덮어쓰지 않음)
        await pool.request()
            .input('AppID', sql.Int, req.body.appId)
            .query(`
        UPDATE ReferralApplications
        SET ReservationCompleted = 1,
            Status = CASE WHEN Status = N'접수대기' THEN N'예약신청완료' ELSE Status END
        WHERE AppID = @AppID
      `);

        // ⭐ 텔레그램 알림 (실패해도 예약은 유지)
        try {
            const info = await pool.request()
                .input('AppID', sql.Int, req.body.appId)
                .query(`
          SELECT PatientName, PatientPhone, DesiredStaff
          FROM ReferralApplications
          WHERE AppID = @AppID
        `);

            const row = info.recordset[0] || {};

            notifyReservationDone({
                appId: req.body.appId,
                patientName: row.PatientName,
                patientPhone: row.PatientPhone,
                birthDate: req.body.birth,
                lens: req.body.lens,
                lensPeriod: req.body.lensPeriod,
                medicalHistory: req.body.disease,
                sameDaySurgery: req.body.oneday,
                desiredStaff: row.DesiredStaff || req.body.doctor,
                prefSurgery: req.body.surgery,
                prefResDate: req.body.reserveDate
            }).catch(e => console.error('텔레그램 알림 실패:', e.message));

        } catch (notifyErr) {
            console.error('예약 완료 알림 준비 실패:', notifyErr.message);
        }

        res.json({
            success: true
        });

    } catch (err) {

        console.error(err);

        res.json({
            success: false
        });

    }

});

// 수술기록 저장 API
app.post("/api/surgery/save", requireAdmin, async (req, res) => {

    const {
        appId,
        surgeryMethod,
        surgeryDate,
        result1Month,
        satisfaction
    } = req.body;

    try {

        await poolConnect;

        // 기존 기록 확인
        const check = await pool.request()
            .input("appId", appId)
            .query(`
        SELECT *
        FROM SurgeryRecords
        WHERE AppID = @appId
      `);

        // 있으면 UPDATE
        if (check.recordset.length > 0) {

            await pool.request()
                .input("appId", appId)
                .input("surgeryMethod", surgeryMethod)
                .input("surgeryDate", surgeryDate)
                .input("result1Month", result1Month)
                .input("satisfaction", satisfaction)
                .query(`
          UPDATE SurgeryRecords
          SET
            SurgeryMethod = @surgeryMethod,
            SurgeryDate = @surgeryDate,
            Result1Month = @result1Month,
            Satisfaction = @satisfaction
          WHERE AppID = @appId
        `);

        } else {

            // 없으면 INSERT
            await pool.request()
                .input("appId", appId)
                .input("surgeryMethod", surgeryMethod)
                .input("surgeryDate", surgeryDate)
                .input("result1Month", result1Month)
                .input("satisfaction", satisfaction)
                .query(`
          INSERT INTO SurgeryRecords (
            AppID,
            SurgeryMethod,
            SurgeryDate,
            Result1Month,
            Satisfaction
          )
          VALUES (
            @appId,
            @surgeryMethod,
            @surgeryDate,
            @result1Month,
            @satisfaction
          )
        `);
        }

        // 수술방법이 입력되면 상태 변경
        if (surgeryMethod && surgeryMethod.trim() !== '') {

            await pool.request()
                .input("appId", appId)
                .query(`
      UPDATE ReferralApplications
      SET Status = N'수술완료'
      WHERE AppID = @appId
    `);

        }

        res.json({
            success: true
        });

    } catch (err) {

        console.error(err);

        res.status(500).json({
            success: false
        });
    }

});

// 예약 페이지 환자 정보 조회 (⭐ token 방식)
app.get("/api/reservation-info/:token", publicApiLimiter, detectAnomaly, async (req, res) => {

    const { token } = req.params;

    try {

        await poolConnect;

        const result = await pool.request()
            .input("token", token)
            .query(`
        SELECT
          AppID,
          PatientName,
          PatientPhone,
          DesiredStaff,
          RegDate,
          ReservationCompleted
        FROM ReferralApplications
        WHERE AccessToken = @token
      `);

        if (result.recordset.length === 0) {
            return res.json({
                success: false,
                message: '신청 정보가 존재하지 않습니다.'
            });
        }

        const data = result.recordset[0];

        // 링크 만료 체크 (7일)
        const regDate = new Date(data.RegDate);
        const now = new Date();
        const diffDays = (now - regDate) / (1000 * 60 * 60 * 24);

        if (diffDays > 7) {
            return res.json({
                success: false,
                expired: true,
                message: '예약 링크가 만료되었습니다.'
            });
        }

        // 이미 예약 완료
        if (data.ReservationCompleted) {
            return res.json({
                success: false,
                completed: true,
                message: '신청된 내역이 존재합니다. 수정을 원하시면 담당자에게 문의 부탁드립니다.'
            });
        }

        res.json({ success: true, data });

    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });
    }
});

/* ========================================================
   ⭐ 인플루언서 소개 링크 (관리자 등록 / 방문 추적 / 성과 집계)
   ======================================================== */
const crypto2 = require('crypto');

// 1) 인플루언서 등록 + 전용 링크 발급 (관리자)
app.post('/api/admin/influencer', requireAdmin, async (req, res) => {
    const { name, phone } = req.body;
    if (!name || !name.trim()) return res.json({ success: false, message: '이름을 입력하세요.' });
    if (hasAngle(name, phone)) return res.json({ success: false, message: ANGLE_MSG });

    const cleanPhone = (phone || '').replace(/-/g, '');
    try {
        await poolConnect;

        // 번호로 기존 소개자 조회 (일반 소개자든 인플루언서든)
        const exist = await pool.request()
            .input('phone', sql.NVarChar, cleanPhone)
            .query(`
        SELECT TOP 1 ReferrerID, RefToken, RefType FROM Referrers
        WHERE REPLACE(ISNULL(CALL_NUM,''),'-','') = @phone
        ORDER BY ReferrerID DESC
      `);

        let token;

        if (exist.recordset.length > 0) {
            // 이미 있는 번호 → 그 소개자를 인플루언서로 만들고 토큰 부여/재사용
            const row = exist.recordset[0];
            if (row.RefToken) {
                token = row.RefToken;   // 이미 토큰 있으면 재사용 (1인 1링크)
            } else {
                token = crypto2.randomBytes(16).toString('hex');
            }
            await pool.request()
                .input('id', sql.Int, row.ReferrerID)
                .input('name', sql.NVarChar, name.trim())
                .input('token', sql.NVarChar, token)
                .query(`
          UPDATE Referrers
          SET Name = @name, RefToken = @token, RefType = 'influencer'
          WHERE ReferrerID = @id
        `);
        } else {
            // 새 번호 → 신규 생성
            token = crypto2.randomBytes(16).toString('hex');
            await pool.request()
                .input('name', sql.NVarChar, name.trim())
                .input('phone', sql.NVarChar, cleanPhone)
                .input('token', sql.NVarChar, token)
                .query(`
          INSERT INTO Referrers (Name, CALL_NUM, RefToken, RefType, VisitCount)
          VALUES (@name, @phone, @token, 'influencer', 0)
        `);
        }

        const link = `${process.env.BASE_URL}/influencer/influencer-apply.html?ref=${token}`;
        res.json({ success: true, token, link });

    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });   // 내부 에러메시지 노출 제거
    }
});

// 2) 토큰으로 소개자 확인 (apply.html이 ?ref= 로 열릴 때)
app.get('/api/ref/:token', publicApiLimiter, detectAnomaly, async (req, res) => {
    const { token } = req.params;
    try {
        await poolConnect;
        const result = await pool.request()
            .input('token', sql.NVarChar, token)
            .query(`
        SELECT ReferrerID, Name FROM Referrers
        WHERE RefToken = @token AND RefType = 'influencer'
      `);

        if (result.recordset.length === 0) {
            return res.json({ success: false, message: '유효하지 않은 링크입니다.' });
        }
        const row = result.recordset[0];
        // ⭐ 신청용 서명 토큰 발급 (신청 시 referrerId 대신 사용)
        const applyToken = signToken({ type: 'apply', referrerId: row.ReferrerID }, APPLY_TOKEN_TTL);
        res.json({ success: true, name: row.Name, applyToken });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });
    }
});

// 3) 방문 카운트 (링크 열람 시 1회) — 세션당 중복 방지는 프론트에서
app.post('/api/ref-visit', publicApiLimiter, detectAnomaly, async (req, res) => {
    const { token } = req.body;
    if (!token) return res.json({ success: false });
    try {
        await poolConnect;
        await pool.request()
            .input('token', sql.NVarChar, token)
            .query(`
        UPDATE Referrers SET VisitCount = ISNULL(VisitCount,0) + 1
        WHERE RefToken = @token AND RefType = 'influencer'
      `);
        res.json({ success: true });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });
    }
});

// 4) 인플루언서별 성과 집계 (관리자 대시보드)
app.get('/api/admin/influencer/stats', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const result = await pool.request().query(`
      SELECT
        R.ReferrerID,
        R.Name,
        R.CALL_NUM,
        R.RefToken,
        ISNULL(R.VisitCount, 0)                                     AS Visits,
        COUNT(A.AppID)                                              AS Applied,
        SUM(CASE WHEN A.ReservationCompleted = 1 THEN 1 ELSE 0 END) AS Reserved,
        SUM(CASE WHEN A.Status = N'수술완료'      THEN 1 ELSE 0 END) AS Surgery
      FROM Referrers R
      LEFT JOIN ReferralApplications A ON A.ReferrerId = R.ReferrerID
      WHERE R.RefType = 'influencer'
      GROUP BY R.ReferrerID, R.Name, R.CALL_NUM, R.RefToken, R.VisitCount
      ORDER BY Visits DESC, Applied DESC
    `);
        res.json({ success: true, data: result.recordset });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });
    }
});

/* ── 소개 신청 삭제 (관리자) ──
   - 비밀번호 재확인 필수 (loginId + password)
   - 예약상세(RESERVATIONDETAILS)·수술기록(SurgeryRecords) 함께 삭제
   - 소개자(Referrers)는 남김
   - 삭제 이력(DeletionLog) 기록
   ⚠️ 사전: DeletionLog 테이블 필요 (deletion_log_setup.sql) */
app.post('/api/admin/referrals/:appId/delete', requireAdmin, async (req, res) => {
    const appId = parseInt(req.params.appId, 10);
    const { loginId, password } = req.body;

    if (!appId) return res.json({ success: false, message: '잘못된 요청입니다.' });
    if (!loginId || !password) return res.json({ success: false, message: '비밀번호 확인이 필요합니다.' });

    try {
        await poolConnect;

        // 1) 비밀번호 재확인
        const adm = await pool.request()
            .input('loginId', sql.NVarChar, loginId)
            .query(`SELECT TOP 1 AdminID, AdminName, PasswordHash FROM AdminAccounts WHERE LoginID = @loginId AND IsActive = 1`);
        if (adm.recordset.length === 0)
            return res.json({ success: false, message: '관리자 계정을 확인할 수 없습니다.' });

        const admin = adm.recordset[0];
        const ok = await bcrypt.compare(password, admin.PasswordHash);
        if (!ok) return res.json({ success: false, message: '비밀번호가 일치하지 않습니다.' });

        // 2) 삭제 대상 스냅샷 (이력 기록용)
        const snap = await pool.request()
            .input('appId', sql.Int, appId)
            .query(`
        SELECT A.AppID, A.PatientName, A.PatientPhone, A.Status, R.Name AS ReferrerName
        FROM ReferralApplications A
        LEFT JOIN Referrers R ON A.ReferrerId = R.ReferrerID
        WHERE A.AppID = @appId`);
        if (snap.recordset.length === 0)
            return res.json({ success: false, message: '이미 삭제되었거나 존재하지 않는 신청입니다.' });
        const info = snap.recordset[0];

        // 3) 트랜잭션으로 자식 → 부모 삭제 + 이력 기록
        const tx = new sql.Transaction(pool);
        await tx.begin();
        try {
            const rq = () => new sql.Request(tx).input('appId', sql.Int, appId);

            const d1 = await rq().query(`DELETE FROM RESERVATIONDETAILS WHERE AppID = @appId`);
            const d2 = await rq().query(`DELETE FROM SurgeryRecords WHERE AppID = @appId`);
            await rq().query(`DELETE FROM ReferralApplications WHERE AppID = @appId`);

            await new sql.Request(tx)
                .input('appId', sql.Int, appId)
                .input('pName', sql.NVarChar, maskName(info.PatientName))     // ⭐ 삭제이력은 마스킹 보관 (홍*동)
                .input('pPhone', sql.NVarChar, maskPhone(info.PatientPhone))  // ⭐ 010-****-1234
                .input('rName', sql.NVarChar, info.ReferrerName)
                .input('status', sql.NVarChar, info.Status)
                .input('detailCnt', sql.Int, d1.rowsAffected[0] || 0)
                .input('surgeryCnt', sql.Int, d2.rowsAffected[0] || 0)
                .input('by', sql.NVarChar, admin.AdminName)
                .input('byId', sql.Int, admin.AdminID)
                .query(`
          INSERT INTO DeletionLog
            (DeletedAppID, PatientName, PatientPhone, ReferrerName, Status, DetailCount, SurgeryCount, DeletedBy, DeletedByID)
          VALUES
            (@appId, @pName, @pPhone, @rName, @status, @detailCnt, @surgeryCnt, @by, @byId)`);

            await tx.commit();
        } catch (e) {
            await tx.rollback();
            throw e;
        }

        res.json({ success: true, message: `${info.PatientName} (#${appId}) 삭제 완료` });

    } catch (err) {
        console.error('[삭제 실패]', err.message);
        res.status(500).json({ success: false, message: '삭제 중 오류가 발생했습니다.' });
    }
});

/* ── 환자 정보(이름·연락처) 수정 + 예약링크 문자 재발송 (관리자) ──
   보호자가 자녀 대신 신청하며 본인 이름/번호를 넣은 경우 등 정정용.
   sendSms=true면 기존 AccessToken 링크로 예약정보 입력 문자를 (새) 연락처로 재발송. */
app.post('/api/admin/referrals/:appId/patient', requireAdmin, async (req, res) => {
    const appId = parseInt(req.params.appId, 10);
    const { patientName, patientPhone, sendSms } = req.body;

    if (!appId) return res.json({ success: false, message: '잘못된 요청입니다.' });
    if (!patientName || !patientPhone)
        return res.json({ success: false, message: '이름과 연락처를 모두 입력해주세요.' });

    if (hasAngle(patientName, patientPhone)) return res.json({ success: false, message: ANGLE_MSG });
    const nameErr = validateName(patientName);
    if (nameErr) return res.json({ success: false, message: nameErr });
    const phoneErr = validatePhone(patientPhone);
    if (phoneErr) return res.json({ success: false, message: phoneErr });

    const cleanPhone = patientPhone.replace(/-/g, '');

    try {
        await poolConnect;

        const cur = await pool.request()
            .input('appId', sql.Int, appId)
            .query(`
        SELECT A.AppID, A.AccessToken, A.RESERVATION_TYPE, R.Name AS ReferrerName
        FROM ReferralApplications A
        LEFT JOIN Referrers R ON A.ReferrerId = R.ReferrerID
        WHERE A.AppID = @appId`);
        if (cur.recordset.length === 0)
            return res.json({ success: false, message: '존재하지 않는 신청입니다.' });
        const info = cur.recordset[0];

        await pool.request()
            .input('appId', sql.Int, appId)
            .input('name', sql.NVarChar, patientName.trim())
            .input('phone', sql.NVarChar, cleanPhone)
            .query(`
        UPDATE ReferralApplications
        SET PatientName = @name, PatientPhone = @phone
        WHERE AppID = @appId`);

        let smsResult = 'skip';
        if (sendSms) {
            if (!info.AccessToken) {
                smsResult = 'no_token';
            } else {
                const reservationLink = `${process.env.BASE_URL}/reservation.html?token=${info.AccessToken}`;
                const referrerName = info.ReferrerName || '소개자';
                try {
                    const messageService = new SolapiMessageService(
                        process.env.SOLAPI_API_KEY, process.env.SOLAPI_API_SECRET);
                    await messageService.send({
                        to: cleanPhone,
                        from: process.env.SOLAPI_FROM,
                        text:
                            `[샘플안과]

안녕하세요 ${patientName.trim()}님.

${referrerName}님의 소개로 소개 등록이 완료되었습니다.

아래 링크에서 예약 희망 정보를 입력해주시면,
확인 후 업무시간 내 담당자가 연락드려
예약 가능 일정 안내 및 예약 확정을 도와드릴 예정입니다.

※ 현재는 예약 접수 단계이며,
예약 확정 상태는 아닙니다.

${reservationLink}

감사합니다.`
                    });
                    smsResult = 'sent';
                    console.log('예약 링크 문자 재발송 성공: #' + appId);
                } catch (smsErr) {
                    smsResult = 'fail';
                    console.error('예약 링크 문자 재발송 실패:', smsErr.message);
                }
            }
        }

        res.json({ success: true, smsResult });

    } catch (err) {
        console.error('[환자정보 수정 실패]', err.message);
        res.status(500).json({ success: false, message: '수정 중 오류가 발생했습니다.' });
    }
});

/* 고객 로그인 — 소개자 확인
   ⭐ 조회 시점에는 DB에 저장하지 않고, 서버 서명 토큰(applyToken)만 발급한다.
      - 기존 소개자(번호+이름 일치): applyToken { referrerId }
      - 처음 온 소개자: applyToken { newName, newPhone } → 실제 신청 시 /api/referrals에서 등록
      - 번호는 있는데 이름이 다름: 안내 후 거부 (CALL_NUM UNIQUE — 기존엔 여기서 500 에러) */
app.post('/api/referrer/check', authLimiter, async (req, res) => {

    const { name, phone } = req.body;

    // ⭐ 입력 확인 + < > 차단 (소개자 이름은 관리자·통계 화면에 표시됨)
    if (!name || !phone) return res.json({ success: false, message: '이름과 연락처를 입력하세요.' });
    if (hasAngle(name, phone) || String(name).length > 40 || String(phone).length > 20) {
        return res.json({ success: false, message: hasAngle(name, phone) ? ANGLE_MSG : '입력이 너무 깁니다.' });
    }
    const cleanName = String(name).trim();
    const cleanPhone = String(phone).replace(/[^0-9]/g, '');
    if (!cleanName || !/^0\d{8,10}$/.test(cleanPhone)) {
        return res.json({ success: false, message: '이름과 연락처를 정확히 입력해주세요.' });
    }

    try {

        await poolConnect;

        const result = await pool.request()
            .input('PHONE', sql.NVarChar, cleanPhone)
            .query(`
        SELECT TOP 1 ReferrerID, Name
        FROM Referrers
        WHERE REPLACE(CALL_NUM, '-', '') = @PHONE
      `);

        if (result.recordset.length === 0) {
            // 처음 온 소개자 → DB 저장 없이 토큰만 발급
            const applyToken = signToken({ type: 'apply', newName: cleanName, newPhone: cleanPhone }, APPLY_TOKEN_TTL);
            return res.json({ success: true, applyToken, isNew: true });
        }

        const row = result.recordset[0];
        if (String(row.Name || '').trim() !== cleanName) {
            return res.json({ success: false, message: PHONE_TAKEN_MSG });
        }

        const applyToken = signToken({ type: 'apply', referrerId: row.ReferrerID }, APPLY_TOKEN_TTL);
        return res.json({ success: true, applyToken });

    } catch (err) {

        console.error(err);

        res.status(500).json({
            success: false
        });
    }
});

/* 인증번호 발송 */
const { SolapiMessageService } = require("solapi");

const authStore = new Map();
const resendStore = new Map();

app.post('/api/auth/send-code', authLimiter, async (req, res) => {

    try {

        const { name, phone } = req.body;

        const lastRequest = resendStore.get(phone);

        if (lastRequest && Date.now() - lastRequest < 30000) {

            return res.json({
                success: false,
                message: '30초 후 다시 요청해주세요.'
            });

        }

        resendStore.set(phone, Date.now());

        if (!name || !phone) {

            return res.json({
                success: false,
                message: '이름/연락처 누락'
            });

        }



        const code = genSecureCode();   // ⭐ 보안 난수

        authStore.set(phone, {
            code,
            expire: Date.now() + (1000 * 60 * 3),
            tries: 0
        });

        // ✅ v6 방식
        const messageService = new SolapiMessageService(
            process.env.SOLAPI_API_KEY,
            process.env.SOLAPI_API_SECRET
        )

        const result = await messageService.send({
            to: phone.replace(/-/g, ''),
            from: process.env.SOLAPI_FROM,
            text: `[샘플안과] 인증번호는 ${code} 입니다.`
        });

        console.log('인증번호 문자 발송 성공');

        res.json({
            success: true
        });

    } catch (err) {

        console.error('솔라피 에러:', err);

        res.status(500).json({
            success: false
        });

    }

});

app.post('/api/auth/verify', authLimiter, async (req, res) => {
    const { phone, code } = req.body;

    const stored = authStore.get(phone);

    if (!stored) {
        return res.json({ success: false, message: '인증번호를 먼저 요청해주세요.' });
    }

    if (Date.now() > stored.expire) {
        authStore.delete(phone);
        return res.json({ success: false, message: '인증번호가 만료되었습니다.' });
    }

    if (stored.code !== String(code)) {
        stored.tries = (stored.tries || 0) + 1;
        if (stored.tries >= CODE_MAX_TRIES) {
            authStore.delete(phone);   // ⭐ 5회 실패 시 코드 폐기
            secLog('OTP_DISCARDED', { kind: 'referrer', ip: getClientIp(req), net: netType(getClientIp(req)) });
            return res.json({ success: false, message: '인증번호 입력 횟수를 초과했습니다. 인증번호를 다시 요청해주세요.' });
        }
        return res.json({ success: false, message: '인증번호가 올바르지 않습니다.' });
    }

    authStore.delete(phone);

    try {
        await poolConnect;

        const result = await pool.request()
            .input('PHONE', sql.NVarChar, phone.replace(/-/g, ''))
            .query(`
        SELECT TOP 1 ReferrerID
        FROM Referrers
        WHERE REPLACE(CALL_NUM, '-', '') = @PHONE
      `);

        if (result.recordset.length === 0) {
            return res.json({ success: false, message: '등록되지 않은 소개자입니다.' });
        }

        const referrerId = result.recordset[0].ReferrerID;
        const token = signToken({ type: 'referrer', referrerId }, '2h');   // 소개자 토큰 2시간 만료

        res.json({
            success: true,
            token            // ⭐ referrerId 대신 토큰을 내려줌
        });

    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false });   // 내부 에러메시지 노출 제거
    }
});

// ========================================================
// ⭐ 수술후기 전용 문자 인증 (기존 인증 로직 재사용)
//    소개자 등록 여부와 무관하게, 본인 확인용 인증만 수행
// ========================================================
const reviewAuthStore = new Map();
const reviewResendStore = new Map();

app.post('/api/review-auth/send', authLimiter, async (req, res) => {
    try {
        const { phone } = req.body;
        if (!phone) return res.json({ success: false, message: '연락처를 입력하세요.' });

        const last = reviewResendStore.get(phone);
        if (last && Date.now() - last < 30000) {
            return res.json({ success: false, message: '30초 후 다시 요청해주세요.' });
        }
        reviewResendStore.set(phone, Date.now());

        const code = genSecureCode();   // ⭐ 보안 난수
        reviewAuthStore.set(phone, { code, expire: Date.now() + (1000 * 60 * 3), tries: 0 });

        const messageService = new SolapiMessageService(
            process.env.SOLAPI_API_KEY,
            process.env.SOLAPI_API_SECRET
        );
        await messageService.send({
            to: phone.replace(/-/g, ''),
            from: process.env.SOLAPI_FROM,
            text: `[샘플안과] 수술후기 인증번호는 ${code} 입니다.`
        });

        res.json({ success: true });
    } catch (err) {
        console.error('후기 인증 발송 에러:', err);
        res.status(500).json({ success: false });   // 내부 에러메시지 노출 제거
    }
});

app.post('/api/review-auth/verify', authLimiter, async (req, res) => {
    const { phone, code } = req.body;
    const stored = reviewAuthStore.get(phone);

    if (!stored) return res.json({ success: false, message: '인증번호를 먼저 요청해주세요.' });
    if (Date.now() > stored.expire) {
        reviewAuthStore.delete(phone);
        return res.json({ success: false, message: '인증번호가 만료되었습니다.' });
    }
    if (stored.code !== String(code)) {
        stored.tries = (stored.tries || 0) + 1;
        if (stored.tries >= CODE_MAX_TRIES) {
            reviewAuthStore.delete(phone);   // ⭐ 5회 실패 시 코드 폐기
            secLog('OTP_DISCARDED', { kind: 'review', ip: getClientIp(req), net: netType(getClientIp(req)) });
            return res.json({ success: false, message: '인증번호 입력 횟수를 초과했습니다. 인증번호를 다시 요청해주세요.' });
        }
        return res.json({ success: false, message: '인증번호가 올바르지 않습니다.' });
    }
    reviewAuthStore.delete(phone);

    // 후기 작성 허용 토큰(2시간) — 후기 등록 시 프론트에서 보관
    const token = signToken({ type: 'review', phone: phone.replace(/-/g, '') }, '2h');
    res.json({ success: true, token });
});


// ⭐ 텔레그램 '로그인 끊기' 실행: 해당 관리자의 기존 토큰 무효화 + 인증 캐시 즉시 비우기
async function revokeAdminById(adminId) {
    await poolConnect;
    const r = await pool.request()
        .input('id', sql.Int, adminId)
        .input('now', sql.BigInt, Math.floor(Date.now() / 1000))
        .query(`UPDATE AdminAccounts SET TokenValidAfter = @now OUTPUT INSERTED.LoginID WHERE AdminID = @id`);
    if (!r.recordset || !r.recordset.length) return null;
    invalidateAdminState(adminId);
    return { loginId: r.recordset[0].LoginID };
}

// ⭐ 같은 서버의 IIS(프록시)에서만 접속 — 외부에서 3000번 직접 접속 차단
app.listen(3000, '127.0.0.1', () => {

    // ⭐ 예약 미완료 리마인드 스케줄러 시작
    startReminderScheduler({ pool, poolConnect, sql });

    // ⭐ 텔레그램 버튼 처리 시작 (VIP 전용 봇이어야 함 — 다른 프로그램과 같은 봇이면 충돌)
    startTelegramActions({ revokeAdmin: revokeAdminById, secLog });

});