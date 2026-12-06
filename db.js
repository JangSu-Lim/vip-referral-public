// db.js — MSSQL 연결 풀 (app.js·auth.js·reviews.js·vip-sms.js·vip-contacts.js·관리 명령 스크립트가 공통 사용)
//  - 시작 시 DB 연결을 재시도(기본 5초 간격, 최대 2분)하고, 끝까지 실패하면 프로세스를 종료해 pm2가 다시 띄우게 함
//    (서버 재부팅 직후 앱이 SQL Server보다 먼저 뜨면 첫 연결이 실패할 수 있으므로 재시도한다)
//  - poolConnect는 연결에 성공했을 때만 완료됨 (실패를 통과시키지 않음)
//  - 연결 성공 후 SQL이 잠시 끊겼다 돌아오는 경우는 mssql 풀이 끊긴 연결을 버리고 새로 맺어 자동 복구
//  - 내보내는 값 { sql, pool, poolConnect }는 기존과 동일 → 다른 파일 수정 불필요
//  - 테스트용 환경변수(평소에는 넣지 않음): DB_CONNECT_RETRY_MS(재시도 간격), DB_CONNECT_MAX_MS(최대 대기), DB_CONNECT_MAX_ATTEMPTS(최대 시도 횟수)
require('dotenv').config();

const sql = require('mssql');

const config = {
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    server: process.env.DB_SERVER,
    database: process.env.DB_DATABASE,

    options: {
        encrypt: false,
        trustServerCertificate: true
    }
};

const RETRY_MS = parseInt(process.env.DB_CONNECT_RETRY_MS || '5000', 10);       // 재시도 간격 (기본 5초)
const MAX_MS = parseInt(process.env.DB_CONNECT_MAX_MS || '120000', 10);         // 최대 대기 (기본 2분)
const MAX_ATTEMPTS = parseInt(process.env.DB_CONNECT_MAX_ATTEMPTS || '0', 10);  // 0이면 시간 기준만 사용

// ⭐ pool 생성 (모든 파일이 이 객체 하나를 공유 — 재시도해도 같은 객체로 다시 연결)
const pool = new sql.ConnectionPool(config);

// 연결 오류 기록 (리스너가 없으면 오류가 처리되지 않아 앱 전체가 멈출 수 있음). 끊긴 연결은 풀이 버리고 새로 맺음
pool.on('error', (err) => {
    console.error('[db] 연결 오류:', err && err.message);
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function connectWithRetry() {
    const started = Date.now();
    let attempt = 0;
    while (true) {
        attempt++;
        try {
            await pool.connect();
            const sec = Math.round((Date.now() - started) / 1000);
            console.log(`DB 연결 성공 (시도 ${attempt}회${attempt > 1 ? `, ${sec}초 소요` : ''})`);
            return pool;
        } catch (err) {
            const elapsed = Date.now() - started;
            const outOfTime = elapsed + RETRY_MS > MAX_MS;
            const outOfAttempts = MAX_ATTEMPTS > 0 && attempt >= MAX_ATTEMPTS;
            if (outOfTime || outOfAttempts) {
                console.error(`DB 연결 최종 실패 (시도 ${attempt}회, ${Math.round(elapsed / 1000)}초): ${err.message} — 프로세스를 종료합니다 (pm2가 다시 시작)`);
                process.exit(1);
            }
            console.error(`DB 연결 실패 (시도 ${attempt}회): ${err.message} — ${RETRY_MS / 1000}초 후 재시도`);
            await sleep(RETRY_MS);
        }
    }
}

const poolConnect = connectWithRetry();

module.exports = {
    sql,
    pool,
    poolConnect
};