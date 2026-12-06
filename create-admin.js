const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');

// .env 파싱 (app.js와 동일 방식)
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

const { pool, poolConnect } = require('./db');

(async () => {
    // 실행 인자: node create-admin.js <아이디> <비번> "<이름>" "<부서>" <권한>
    const [, , loginId, password, name, dept, role] = process.argv;

    if (!loginId || !password) {
        console.log('사용법: node create-admin.js <아이디> <비번> "<이름>" "<부서>" <권한>');
        console.log('예시:   node create-admin.js newadmin pw1234 "홍길동" "전산팀" Staff');
        process.exit(1);
    }

    try {
        await poolConnect;

        // 아이디 중복 체크
        const dup = await pool.request()
            .input('loginId', loginId)
            .query(`SELECT 1 FROM AdminAccounts WHERE LoginID = @loginId`);

        if (dup.recordset.length > 0) {
            console.log('❌ 이미 존재하는 아이디입니다:', loginId);
            process.exit(1);
        }

        // ⭐ 비번 해시
        const hash = await bcrypt.hash(password, 10);

        await pool.request()
            .input('loginId', loginId)
            .input('hash', hash)
            .input('name', name || '')
            .input('dept', dept || '')
            .input('role', role || 'Staff')
            .query(`
        INSERT INTO AdminAccounts (LoginID, PasswordHash, AdminName, DeptName, AdminRole, IsActive)
        VALUES (@loginId, @hash, @name, @dept, @role, 1)
      `);

        console.log('✅ 관리자 생성 완료:', loginId);
        process.exit(0);

    } catch (err) {
        console.error('❌ 생성 실패:', err.message);
        process.exit(1);
    }
})();