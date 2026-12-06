// revoke-admin-sessions.js — 관리자 로그인 즉시 끊기 (토큰 무효화)
// 사용법:
//   node revoke-admin-sessions.js <아이디>   → 해당 관리자의 기존 로그인 전부 끊기
//   node revoke-admin-sessions.js --all      → 모든 관리자 로그인 끊기 (긴급)
// 원리: AdminAccounts.TokenValidAfter = 지금(초) → 이 시각 이전에 발급된 토큰은 auth.js에서 거부
//       서버 반영까지 최대 15초(관리자 상태 캐시). 끊긴 관리자는 다시 로그인하면 정상 사용.
const fs = require('fs');
const path = require('path');
const os = require('os');

// .env 파싱 (app.js와 동일 방식)
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
    fs.readFileSync(envPath, 'utf8').split('\n').forEach(line => {
        const t = line.trim();
        if (!t || t.startsWith('#')) return;
        const i = t.indexOf('=');
        if (i === -1) return;
        const k = t.slice(0, i).trim();
        const v = t.slice(i + 1).trim().replace(/^["']|["']$/g, '');
        if (!process.env[k]) process.env[k] = v;
    });
}

const { pool, poolConnect, sql } = require('./db');
const { sendTelegram } = require('./notify');

// 보안 로그 기록 (app.js의 security.log와 같은 형식)
function secLog(event, data) {
    try {
        const ts = new Date(Date.now() + 9 * 60 * 60 * 1000).toISOString().replace('Z', '+09:00');
        const line = JSON.stringify({ ts, event, ...data, by: 'server-cli', winUser: os.userInfo().username, host: os.hostname() }) + '\n';
        fs.appendFileSync(path.join(__dirname, 'logs', 'security.log'), line);
    } catch (e) { console.error('보안 로그 기록 실패:', e.message); }
}

(async () => {
    const target = (process.argv[2] || '').trim();
    if (!target) {
        console.log('사용법: node revoke-admin-sessions.js <아이디>   또는   node revoke-admin-sessions.js --all');
        process.exit(1);
    }
    const all = target === '--all';
    const now = Math.floor(Date.now() / 1000);

    try {
        await poolConnect;
        const req = pool.request().input('now', sql.BigInt, now);
        let result;
        if (all) {
            result = await req.query(`UPDATE AdminAccounts SET TokenValidAfter = @now`);
        } else {
            result = await req.input('loginId', sql.NVarChar, target)
                .query(`UPDATE AdminAccounts SET TokenValidAfter = @now WHERE LoginID = @loginId`);
        }
        const n = (result.rowsAffected && result.rowsAffected[0]) || 0;
        if (n === 0) {
            console.log('❌ 해당 아이디가 없습니다:', target);
            process.exit(1);
        }

        secLog('ADMIN_SESSIONS_REVOKED', { target: all ? 'ALL' : target, count: n });
        await sendTelegram(
            `⛔ <b>관리자 로그인 강제 종료</b>\n` +
            `• 대상: ${all ? '전체 관리자' : target.replace(/[<>&]/g, '')} (${n}개 계정)\n` +
            `• 실행: 서버 (${os.userInfo().username})\n` +
            `• 시각: ${new Date().toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' })}\n\n` +
            `기존 로그인은 15초 안에 끊기고, 다시 로그인하면 정상 사용됩니다.`
        ).catch(() => { });

        console.log(`✅ ${all ? '전체 관리자' : target} 로그인 끊기 완료 (${n}개 계정). 15초 안에 반영됩니다.`);
        console.log('   본인이 아닌 로그인이었다면 이어서 비밀번호를 바꾸세요: node change-admin-password.js ' + (all ? '<아이디>' : target));
        process.exit(0);
    } catch (err) {
        console.error('❌ 실패:', err.message);
        process.exit(1);
    }
})();