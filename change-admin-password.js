// change-admin-password.js — 관리자 비밀번호 변경 + 기존 로그인 끊기
// 사용법: node change-admin-password.js <아이디>
//   새 비밀번호를 두 번 입력(화면에 * 로 표시) → bcrypt 저장 → 그 관리자의 기존 로그인 전부 끊김
// 비밀번호 규칙: 10자 이상, 영문 대문자·소문자·숫자·특수문자 중 3종류 이상, 아이디 포함 금지
const fs = require('fs');
const path = require('path');
const os = require('os');
const readline = require('readline');
const bcrypt = require('bcryptjs');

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

function secLog(event, data) {
    try {
        const ts = new Date(Date.now() + 9 * 60 * 60 * 1000).toISOString().replace('Z', '+09:00');
        const line = JSON.stringify({ ts, event, ...data, by: 'server-cli', winUser: os.userInfo().username, host: os.hostname() }) + '\n';
        fs.appendFileSync(path.join(__dirname, 'logs', 'security.log'), line);
    } catch (e) { console.error('보안 로그 기록 실패:', e.message); }
}

// 입력값을 화면에 * 로만 표시
// (입력 줄을 큐에 모아 순서대로 사용 — 직접 타이핑·붙여넣기 모두 안전)
let rl = null;
let promptText = '';
const lineQueue = [];
const waiters = [];
function getRl() {
    if (rl) return rl;
    rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = function (s) {
        if (promptText && s.includes(promptText)) rl.output.write(promptText);
        else if (s === '\r\n' || s === '\n' || s === '\r') rl.output.write(s);
        else rl.output.write('*'.repeat(s.length));
    };
    rl.on('line', line => {
        const w = waiters.shift();
        if (w) w(line); else lineQueue.push(line);
    });
    return rl;
}
function askHidden(question) {
    const r = getRl();
    promptText = question;
    r.setPrompt(question);
    r.prompt();
    return new Promise(resolve => {
        const done = v => { process.stdout.write('\n'); resolve(v); };
        if (lineQueue.length) done(lineQueue.shift()); else waiters.push(done);
    });
}

function checkPolicy(pw, loginId) {
    if (pw.length < 10) return '10자 이상이어야 합니다.';
    const kinds = [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(pw)).length;
    if (kinds < 3) return '영문 대문자·소문자·숫자·특수문자 중 3종류 이상을 섞어주세요.';
    if (loginId && pw.toLowerCase().includes(loginId.toLowerCase())) return '아이디가 들어간 비밀번호는 쓸 수 없습니다.';
    if (/(.)\1\1/.test(pw)) return '같은 문자를 3번 이상 연속으로 쓸 수 없습니다.';
    return null;
}

(async () => {
    const loginId = (process.argv[2] || '').trim();
    if (!loginId) {
        console.log('사용법: node change-admin-password.js <아이디>');
        process.exit(1);
    }
    try {
        await poolConnect;
        const found = await pool.request().input('loginId', sql.NVarChar, loginId)
            .query(`SELECT AdminID, AdminName FROM AdminAccounts WHERE LoginID = @loginId AND IsActive = 1`);
        if (!found.recordset.length) {
            console.log('❌ 사용 중인 관리자 아이디가 아닙니다:', loginId);
            process.exit(1);
        }

        const pw1 = await askHidden('새 비밀번호: ');
        const err = checkPolicy(pw1, loginId);
        if (err) { console.log('❌ ' + err); process.exit(1); }
        const pw2 = await askHidden('새 비밀번호 확인: ');
        if (rl) rl.close();
        if (pw1 !== pw2) { console.log('❌ 두 번 입력한 비밀번호가 다릅니다.'); process.exit(1); }

        const hash = await bcrypt.hash(pw1, 10);
        const now = Math.floor(Date.now() / 1000);
        await pool.request()
            .input('loginId', sql.NVarChar, loginId)
            .input('hash', sql.NVarChar, hash)
            .input('now', sql.BigInt, now)
            .query(`UPDATE AdminAccounts SET PasswordHash = @hash, TokenValidAfter = @now WHERE LoginID = @loginId AND IsActive = 1`);

        secLog('ADMIN_PASSWORD_CHANGED', { target: loginId, sessionsRevoked: true });
        await sendTelegram(
            `🔑 <b>관리자 비밀번호 변경</b>\n` +
            `• 대상: ${loginId.replace(/[<>&]/g, '')}\n` +
            `• 실행: 서버 (${os.userInfo().username})\n` +
            `• 시각: ${new Date().toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' })}\n\n` +
            `기존 로그인은 15초 안에 모두 끊깁니다.`
        ).catch(() => { });

        console.log(`✅ ${loginId} 비밀번호 변경 완료. 기존 로그인은 15초 안에 끊깁니다.`);
        process.exit(0);
    } catch (e) {
        console.error('❌ 실패:', e.message);
        process.exit(1);
    }
})();