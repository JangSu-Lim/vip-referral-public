// notify.js — 텔레그램 알림 모듈
// 1) 소개자 신청 완료 알림  2) 예약 신청 완료 알림  3) 예약 미완료 리마인드(주기 점검)
// 알림 실패가 본 로직(예약 저장 등)에 영향을 주지 않도록 항상 안전하게 실패합니다.
const https = require('https');

const TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const CHAT_ID = process.env.TELEGRAM_CHAT_ID;

// 예약 미완료 리마인드 기준 (기본 2일 후 1회 알림)
const REMINDER_AFTER_DAYS = parseInt(process.env.REMINDER_AFTER_DAYS || '2');
// 리마인드 점검 주기 (기본 60분)
const REMINDER_INTERVAL_MIN = parseInt(process.env.REMINDER_INTERVAL_MIN || '60');

const ENABLED = !!(TOKEN && CHAT_ID);

/* ── 공통: 텔레그램 전송 (의존성 없이 https 모듈 사용) ──
   ⭐ 일시 오류(텔레그램 5xx·429·네트워크/타임아웃)면 잠시 후 1회 재시도 → 인증코드·로그인 알림이 일시 장애에 묻히지 않게
      (400 같은 요청 오류는 재시도해도 같으므로 재시도 안 함) */
function sendOnce(payload) {
    return new Promise((resolve) => {
        const req = https.request({
            hostname: 'api.telegram.org',
            path: `/bot${TOKEN}/sendMessage`,
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload)
            },
            timeout: 10000
        }, (res) => {
            let body = '';
            res.on('data', c => body += c);
            res.on('end', () => {
                try {
                    const j = JSON.parse(body);
                    if (j.ok) return resolve({ ok: true });
                    resolve({ ok: false, code: j.error_code, desc: j.description, retryAfter: j.parameters && j.parameters.retry_after });
                } catch (e) {
                    resolve({ ok: false, code: res.statusCode || 'PARSE', desc: '응답 파싱 실패: ' + body.slice(0, 120) });
                }
            });
        });
        req.on('timeout', () => { req.destroy(); resolve({ ok: false, code: 'NET', desc: '타임아웃' }); });
        req.on('error', (e) => resolve({ ok: false, code: 'NET', desc: e.message }));
        req.write(payload);
        req.end();
    });
}

function isRetryable(r) {
    return r.code === 'NET' || r.code === 429 || (typeof r.code === 'number' && r.code >= 500);
}

async function sendTelegram(text, extra) {
    if (!ENABLED) {
        console.warn('[notify] TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID 미설정 — 알림 생략');
        return false;
    }
    const payload = JSON.stringify({
        chat_id: CHAT_ID,
        text,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        ...(extra || {})          // ⭐ reply_markup(버튼) 등 추가 옵션
    });

    const first = await sendOnce(payload);
    if (first.ok) return true;
    if (!isRetryable(first)) {
        console.error('[notify] 텔레그램 실패:', first.desc);
        return false;
    }
    const waitMs = Math.min(10000, first.retryAfter ? first.retryAfter * 1000 + 500 : 3000);
    console.error(`[notify] 텔레그램 일시 실패(${first.desc}) — ${Math.round(waitMs / 1000)}초 후 재시도`);
    await new Promise(r => setTimeout(r, waitMs));
    const second = await sendOnce(payload);
    if (second.ok) { console.log('[notify] 텔레그램 재시도 성공'); return true; }
    console.error('[notify] 텔레그램 재시도 실패:', second.desc);
    return false;
}

/* ── 공통: HTML 이스케이프 (parse_mode: HTML) ── */
function esc(s) {
    return String(s == null ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/* ── 공통: 날짜 표기 ── */
function fmt(d) {
    const dt = d ? new Date(d) : new Date();
    const p = n => String(n).padStart(2, '0');
    return `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())} ${p(dt.getHours())}:${p(dt.getMinutes())}`;
}

/* ── 1) 소개자 신청 완료 알림 (apply.html / general-apply.html) ── */
async function notifyNewReferral({ appId, patientName, patientPhone, customerType, reservationType, referrerName, relation, desiredStaff }) {
    const customer = (customerType === 'GENERAL') ? '일반 소개' : 'VIP 소개';
    const reservation = (reservationType === 'GENERAL') ? '일반 진료' : '수술 상담';

    const text =
        `🆕 <b>소개 신청 접수</b>\n\n` +
        `• 고객: ${esc(customer)}\n` +
        `• 예약: ${esc(reservation)}\n` +
        `• 환자: <b>${esc(patientName)}</b>\n` +
        `• 연락처: ${esc(patientPhone)}\n` +
        `• 소개자: ${esc(referrerName || '-')}\n` +
        `• 소개관계: ${esc(relation || '-')}\n` +
        `• 희망 의료진: ${esc(desiredStaff || '-')}\n` +
        `• 접수: ${fmt()}\n` +
        `• 신청번호: #${esc(appId)}`;

    return sendTelegram(text);
}

/* ── 공통: 수술 코드 → 표시명 ── */
const SURGERY_LABEL = {
    'SMILE': '스마일 / 스마일 PRO',
    'LASIK/LASEK': '라식 / 라섹',
    'ICL/KPL': '렌즈 삽입술 (ICL/KPL)',
    'Viva': '노안수술 (VIVA ICL)',
    'CATARACT': '백내장 수술',
    'Custom': '눈에 맞는 수술'
};
function surgeryLabel(code) {
    if (!code) return '-';
    return SURGERY_LABEL[code] || code;
}

/* ── 공통: 렌즈 정보 (착용 종류 + 해제 기간) ── */
function lensLabel(lens, lensPeriod) {
    if (!lens) return '-';
    if (lens === '미착용') return '미착용';
    return lensPeriod ? `${lens} (해제 ${lensPeriod})` : lens;
}

/* ── 공통: 당일 수술 희망 여부 ── */
function onedayLabel(v) {
    if (v === 'Y') return '희망';
    if (v === 'N') return '미희망';
    return '-';
}

/* ── 공통: 날짜만 (YYYY-MM-DD) ── */
function dateOnly(v) {
    if (!v) return '-';
    const s = String(v);
    return s.includes('T') ? s.split('T')[0] : s.slice(0, 10);
}

/* ── 2) 예약 신청 완료 알림 (reservation.html) ── */
async function notifyReservationDone({
    appId, patientName, patientPhone, birthDate,
    lens, lensPeriod, medicalHistory, sameDaySurgery,
    desiredStaff, prefSurgery, prefResDate
}) {
    const text =
        `✅ <b>예약 신청 완료</b>\n\n` +
        `• 환자: <b>${esc(patientName)}</b>\n` +
        `• 생년월일: ${esc(dateOnly(birthDate))}\n` +
        `• 연락처: ${esc(patientPhone)}\n` +
        `• 렌즈정보: ${esc(lensLabel(lens, lensPeriod))}\n` +
        `• 질환/약: ${esc(medicalHistory || '없음')}\n` +
        `• 당일 수술: ${esc(onedayLabel(sameDaySurgery))}\n` +
        `• 희망 의료진: ${esc(desiredStaff || '-')}\n` +
        `• 희망 수술: ${esc(surgeryLabel(prefSurgery))}\n` +
        `• 희망 예약일: ${esc(dateOnly(prefResDate))}\n` +
        `• 완료: ${fmt()}\n` +
        `• 신청번호: #${esc(appId)}`;

    return sendTelegram(text);
}

/* ── 3) 예약 미완료 리마인드 ──
   수술 상담 소개 신청(SURGERY)은 됐는데 N일이 지나도 예약 신청이 안 들어온 건을 모아 1회만 알립니다.
   VIP 소개·일반 소개 모두 포함하며, 일반 진료(GENERAL) 예약은 링크 흐름이 없어 제외합니다.
   ⚠️ 사전 준비: ReferralApplications에 ReminderSentAt 컬럼 필요
      ALTER TABLE ReferralApplications ADD ReminderSentAt DATETIME NULL; */
async function checkPendingReservations({ pool, poolConnect, sql }) {
    try {
        await poolConnect;

        const result = await pool.request()
            .input('days', sql.Int, REMINDER_AFTER_DAYS)
            .query(`
        SELECT AppID, PatientName, PatientPhone, RegDate,
               DATEDIFF(day, RegDate, GETDATE()) AS DaysElapsed
        FROM ReferralApplications
        WHERE ISNULL(ReservationCompleted, 0) = 0
          AND ISNULL(RESERVATION_TYPE, 'SURGERY') = 'SURGERY'
          AND ReminderSentAt IS NULL
          AND RegDate < DATEADD(day, -@days, GETDATE())
          AND RegDate > DATEADD(day, -7, GETDATE())
        ORDER BY RegDate ASC
      `);

        const rows = result.recordset;
        if (!rows.length) return 0;

        const lines = rows.map(r => {
            const days = Math.max(0, r.DaysElapsed || 0);
            const elapsed = days === 0 ? '당일' : `${days}일 경과`;
            return `• ${esc(r.PatientName)} (${esc(r.PatientPhone)}) — ${elapsed} · #${r.AppID}`;
        }).join('\n');

        const period = REMINDER_AFTER_DAYS === 0
            ? '수술 상담 소개 신청 후 예약 신청이 없습니다.'
            : `수술 상담 소개 신청 후 ${REMINDER_AFTER_DAYS}일이 지나도 예약 신청이 없습니다.`;

        const text =
            `⏰ <b>예약 미완료 안내</b>\n` +
            `${period}\n` +
            `(예약 링크는 신청일로부터 7일 후 만료)\n\n${lines}`;

        const ok = await sendTelegram(text);
        if (!ok) return 0;

        // 중복 알림 방지: 발송 성공한 건만 표시
        const ids = rows.map(r => r.AppID).join(',');
        await pool.request().query(`
      UPDATE ReferralApplications
      SET ReminderSentAt = GETDATE()
      WHERE AppID IN (${ids})
    `);

        console.log(`[notify] 예약 미완료 리마인드 ${rows.length}건 발송`);
        return rows.length;

    } catch (err) {
        console.error('[notify] 리마인드 점검 실패:', err.message);
        return 0;
    }
}

/* ── 리마인드 스케줄러 시작 ── */
function startReminderScheduler(deps) {
    if (!ENABLED) {
        console.warn('[notify] 텔레그램 미설정 — 리마인드 스케줄러 미실행');
        return;
    }
    // 서버 기동 직후 1분 뒤 1회, 이후 주기 실행
    setTimeout(() => checkPendingReservations(deps), 60 * 1000);
    setInterval(() => checkPendingReservations(deps), REMINDER_INTERVAL_MIN * 60 * 1000);
    console.log(`[notify] 리마인드 스케줄러 시작 (기준 ${REMINDER_AFTER_DAYS}일 / 점검 ${REMINDER_INTERVAL_MIN}분)`);
}

/* ── 공통: 텔레그램 Bot API 호출 (버튼 응답 처리용) ──
   결과 JSON의 result를 돌려주고, 실패하면 null. 서버에서 '밖으로 나가는' 연결만 사용 */
// 마지막 Bot API 오류 (getUpdates 실패 원인 판단용: 409 봇 충돌 / 429 대기 / 5xx 텔레그램 일시 장애)
let lastTgError = null;
function getLastTgError() { return lastTgError; }

function tgApi(method, params, timeoutMs) {
    return new Promise((resolve) => {
        if (!TOKEN) return resolve(null);
        const payload = JSON.stringify(params || {});
        const fail = (err) => {
            lastTgError = { method, ...err };
            // getUpdates 실패는 telegram-actions.js가 묶어서 기록 (매번 찍지 않음)
            if (method !== 'getUpdates') console.error(`[notify] ${method} 실패:`, err.desc);
            resolve(null);
        };
        const req = https.request({
            hostname: 'api.telegram.org',
            path: `/bot${TOKEN}/${method}`,
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
            timeout: timeoutMs || 10000
        }, (res) => {
            let body = '';
            res.on('data', c => body += c);
            res.on('end', () => {
                try {
                    const j = JSON.parse(body);
                    if (!j.ok) return fail({ code: j.error_code, desc: j.description, retryAfter: j.parameters && j.parameters.retry_after });
                    resolve(j.result);
                } catch (e) { fail({ code: res.statusCode || 'PARSE', desc: '응답 파싱 실패' }); }
            });
        });
        req.on('timeout', () => { req.destroy(); fail({ code: 'NET', desc: '타임아웃' }); });
        req.on('error', (e) => fail({ code: 'NET', desc: e.message }));
        req.write(payload);
        req.end();
    });
}

module.exports = {
    sendTelegram,
    tgApi,
    getLastTgError,
    TELEGRAM_CHAT_ID: CHAT_ID,
    notifyNewReferral,
    notifyReservationDone,
    checkPendingReservations,
    startReminderScheduler
};