// telegram-actions.js — 텔레그램 버튼 처리 (관리자 로그인 알림의 [⛔ 로그인 끊기])
// 동작: 서버가 텔레그램에 '눌린 버튼'을 주기적으로 물어보는 방식(long polling, getUpdates)
//       → 서버에서 밖으로 나가는 연결만 사용하므로 방화벽 해외 IP 차단과 충돌하지 않음
// 흐름: [⛔ 로그인 끊기] → [끊기 / 취소] 확인 → 끊기 시 해당 관리자의 기존 로그인 즉시 무효화
// 권한: 알림방(TELEGRAM_CHAT_ID)에서 누른 버튼만 처리.
//       .env에 TELEGRAM_ALLOWED_USER_IDS=123,456 을 넣으면 그 사용자만 허용 (없으면 알림방 구성원 전체)
// ※ 이 봇 토큰으로 다른 프로그램이 getUpdates/webhook을 쓰면 충돌하므로 VIP 전용 봇이어야 함
const { tgApi, getLastTgError, TELEGRAM_CHAT_ID } = require('./notify');

const BUTTON_TTL_SEC = 8 * 60 * 60;   // 관리자 토큰 유효시간과 동일(8시간) — 지난 알림의 버튼은 무효
const ALLOWED = String(process.env.TELEGRAM_ALLOWED_USER_IDS || '')
    .split(',').map(s => s.trim()).filter(Boolean);

let started = false;
let offset = 0;

function revokeKeyboard(adminId, loginTs) {
    return { inline_keyboard: [[{ text: '⛔ 로그인 끊기', callback_data: `rv:${adminId}:${loginTs}` }]] };
}
function confirmKeyboard(adminId, loginTs) {
    return {
        inline_keyboard: [[
            { text: '⛔ 끊기', callback_data: `rvc:${adminId}:${loginTs}` },
            { text: '취소', callback_data: `rvx:${adminId}:${loginTs}` }
        ]]
    };
}
function who(from) {
    const name = [from.last_name, from.first_name].filter(Boolean).join('') || from.username || 'unknown';
    return String(name).replace(/[<>&]/g, '');
}
function kstTime() {
    return new Date().toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' });
}

async function handleCallback(cb, deps) {
    const msg = cb.message || {};
    const chatId = msg.chat && msg.chat.id;
    const data = String(cb.data || '');
    const user = cb.from || {};

    // 알림방 밖에서 온 버튼·허용되지 않은 사용자 → 거부
    if (String(chatId) !== String(TELEGRAM_CHAT_ID) || (ALLOWED.length && !ALLOWED.includes(String(user.id)))) {
        deps.secLog('TG_ACTION_DENIED', { tgUserId: user.id, tgName: who(user), data: data.slice(0, 40) });
        return tgApi('answerCallbackQuery', { callback_query_id: cb.id, text: '권한이 없습니다.', show_alert: true });
    }

    const m = data.match(/^(rv|rvc|rvx):(\d+):(\d+)$/);
    if (!m) return tgApi('answerCallbackQuery', { callback_query_id: cb.id });
    const [, action, adminIdStr, loginTsStr] = m;
    const adminId = parseInt(adminIdStr, 10);
    const loginTs = parseInt(loginTsStr, 10);
    const ref = { chat_id: chatId, message_id: msg.message_id };

    // 8시간이 지난 알림 → 그 로그인은 이미 만료됨, 버튼 제거
    if (Math.floor(Date.now() / 1000) - loginTs > BUTTON_TTL_SEC) {
        await tgApi('editMessageReplyMarkup', { ...ref, reply_markup: { inline_keyboard: [] } });
        return tgApi('answerCallbackQuery', { callback_query_id: cb.id, text: '8시간이 지나 이미 만료된 로그인입니다.', show_alert: true });
    }

    if (action === 'rv') {          // 1단계: 확인 버튼으로 교체
        await tgApi('editMessageReplyMarkup', { ...ref, reply_markup: confirmKeyboard(adminId, loginTs) });
        return tgApi('answerCallbackQuery', { callback_query_id: cb.id, text: '정말 이 관리자의 로그인을 끊을까요?' });
    }
    if (action === 'rvx') {         // 취소: 원래 버튼으로 복구
        await tgApi('editMessageReplyMarkup', { ...ref, reply_markup: revokeKeyboard(adminId, loginTs) });
        return tgApi('answerCallbackQuery', { callback_query_id: cb.id, text: '취소했습니다.' });
    }

    // rvc: 끊기 실행
    let result = null;
    try { result = await deps.revokeAdmin(adminId); } catch (e) { console.error('[tg-actions] 끊기 실패:', e.message); }
    if (!result) {
        await tgApi('answerCallbackQuery', { callback_query_id: cb.id, text: '처리에 실패했습니다. 서버에서 revoke-admin-sessions.js로 끊어주세요.', show_alert: true });
        return;
    }
    deps.secLog('ADMIN_SESSIONS_REVOKED', { target: result.loginId, count: 1, by: 'telegram', tgUserId: user.id, tgName: who(user) });
    await tgApi('editMessageReplyMarkup', { ...ref, reply_markup: { inline_keyboard: [] } });
    await tgApi('sendMessage', {
        chat_id: chatId,
        reply_to_message_id: msg.message_id,
        parse_mode: 'HTML',
        text: `⛔ <b>로그인 끊김 처리됨</b>\n` +
            `• 대상: ${String(result.loginId || '').replace(/[<>&]/g, '')}\n` +
            `• 처리: ${who(user)} (텔레그램)\n` +
            `• 시각: ${kstTime()}\n\n` +
            `본인이 아닌 로그인이었다면 서버에서 비밀번호도 바꾸세요:\n` +
            `node change-admin-password.js ${String(result.loginId || '').replace(/[<>&]/g, '')}`
    });
    return tgApi('answerCallbackQuery', { callback_query_id: cb.id, text: '끊었습니다.' });
}

async function pollLoop(deps) {
    // ⭐ 실패 원인별 처리: 409 봇 충돌(다른 프로그램이 같은 봇 사용) / 429 텔레그램이 알려준 시간만큼 대기 / 그 외(5xx·네트워크) 점점 늘려 재시도
    //    로그: 첫 실패, 3회 연속 시 요약, 복구 시 '몇 초간 실패했는지' — 관제·장애 시각 대조용
    let failCount = 0;
    let failSince = null;
    while (true) {
        const updates = await tgApi('getUpdates', { offset, timeout: 25, allowed_updates: ['callback_query'] }, 35000);
        if (updates === null) {
            const e = getLastTgError() || {};
            failCount++;
            if (!failSince) failSince = Date.now();
            const why = e.desc || e.code || '알 수 없음';
            if (e.code === 409) {
                if (failCount === 1 || failCount % 20 === 0) console.error(`[tg-actions] 봇 충돌(409): 같은 봇을 다른 프로그램이 쓰고 있습니다 — VIP 전용 봇인지 확인 (${why})`);
            } else if (failCount === 1) {
                console.error(`[tg-actions] 텔레그램 수신 실패: ${why} — 자동 재시도`);
            } else if (failCount === 3) {
                console.error(`[tg-actions] 텔레그램 수신 ${failCount}회 연속 실패 (마지막: ${why}) — 자동 재시도 중`);
            }
            const waitMs = (e.code === 429 && e.retryAfter)
                ? e.retryAfter * 1000 + 500
                : Math.min(60000, 5000 * failCount);
            await new Promise(r => setTimeout(r, waitMs));
            continue;
        }
        if (failCount > 0) {
            console.log(`[tg-actions] 텔레그램 수신 복구 (${Math.round((Date.now() - failSince) / 1000)}초간 ${failCount}회 실패 후)`);
        }
        failCount = 0;
        failSince = null;
        for (const u of updates) {
            offset = u.update_id + 1;
            if (u.callback_query) {
                try { await handleCallback(u.callback_query, deps); }
                catch (e) { console.error('[tg-actions] 버튼 처리 오류:', e.message); }
            }
        }
    }
}

// deps: { revokeAdmin(adminId) → { loginId } | null, secLog(event, data) }
function startTelegramActions(deps) {
    if (started || !process.env.TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) return;
    started = true;
    console.log('[tg-actions] 텔레그램 버튼 처리 시작' + (ALLOWED.length ? ` (허용 사용자 ${ALLOWED.length}명)` : ' (알림방 구성원 전체 허용)'));
    pollLoop(deps);
}

module.exports = { startTelegramActions, revokeKeyboard };