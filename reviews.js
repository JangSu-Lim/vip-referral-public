// reviews.js — 수술후기 라우터
// 공개 목록 조회 / 후기 등록(즉시 공개) / 본인 후기 조회·수정(1인 1후기) + 관리자 관리
// 표시 이름은 사용자가 입력하지 않습니다. 인증된 휴대폰번호로 조회한 이름을 '성만' 노출합니다. (홍길동 → 홍OO)
const express = require('express');
const sql = require('mssql');
const jwt = require('jsonwebtoken');
const { requireAdmin } = require('./auth');
const { pool, poolConnect } = require('./db');

const router = express.Router();

const CATEGORIES = ['라식', '라섹', '스마일라식', '렌즈삽입술', '백내장'];

// auth.js의 signToken이 사용하는 시크릿과 반드시 같아야 합니다.
const JWT_SECRET = process.env.JWT_SECRET;

/* ── 공통: 후기 인증 미들웨어 (문자 인증 토큰 type:'review') ── */
function requireReviewAuth(req, res, next) {
    const h = req.headers.authorization || '';
    const token = h.startsWith('Bearer ') ? h.slice(7) : '';
    if (!token) return res.status(401).json({ success: false, message: '본인 확인이 필요합니다.' });
    try {
        const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });   // ⭐ HS256 외 거부
        if (payload.type !== 'review' || !payload.phone) {
            return res.status(401).json({ success: false, message: '유효하지 않은 인증입니다.' });
        }
        req.review = {
            phone: String(payload.phone).replace(/-/g, '').slice(0, 20),
            name: payload.name || ''
        };
        next();
    } catch (e) {
        return res.status(401).json({ success: false, message: '인증이 만료되었습니다. 다시 인증해주세요.' });
    }
}

/* ── 공통: 성만 노출 마스킹 (홍길동 → 홍OO / 김수 → 김O / 남궁민수 → 남OOO) ── */
function maskSurname(raw) {
    const n = (raw || '').trim();
    if (!n) return '익명';
    if (n.length === 1) return n;
    return n[0] + 'O'.repeat(n.length - 1);
}

/* ── 공통: 휴대폰번호로 고객 이름 조회 ──
   컬럼명 확인 필요: 예약 신청 테이블의 이름/번호 컬럼이 아래와 다르면 수정하세요. */
async function lookupNameByPhone(phone) {
    try {
        const result = await pool.request()
            .input('phone', sql.NVarChar, phone)
            .query(`
        SELECT TOP 1 PatientName
        FROM ReferralApplications
        WHERE REPLACE(PatientPhone, '-', '') = @phone
        ORDER BY RegDate DESC
      `);
        const row = result.recordset[0];
        return row ? (row.PatientName || '') : '';
    } catch (e) {
        console.error('lookupNameByPhone 실패:', e.message);
        return '';
    }
}

/* ── 공통: 표시 이름 결정 (토큰 이름 우선, 없으면 번호로 조회) ── */
async function resolveDisplayName(review) {
    let name = (review.name || '').trim();
    if (!name) name = await lookupNameByPhone(review.phone);
    return maskSurname(name);
}

/* ── 공통: 입력 검증 ── */
function validateBody({ category, stars, title, content }) {
    if (!category || !CATEGORIES.includes(category)) return '수술 분야를 선택하세요.';
    const s = parseInt(stars);
    if (!s || s < 1 || s > 5) return '평점을 선택하세요.';
    if (!title || !title.trim()) return '제목을 입력하세요.';
    if (!content || !content.trim()) return '후기 내용을 입력하세요.';
    return null;
}

/* ── 공통: 본인의 활성 후기 1건 조회 ── */
async function findMyReview(phone) {
    const result = await pool.request()
        .input('phone', sql.NVarChar, phone)
        .query(`
      SELECT TOP 1 ReviewID, Category, Stars, Title, Content, DisplayName, Period, Status, CreatedAt, UpdatedAt
      FROM VipReviews
      WHERE IsActive = 1 AND AuthorPhone = @phone
      ORDER BY CreatedAt DESC
    `);
    return result.recordset[0] || null;
}

/* ── 1) 공개 후기 목록 (일반 사용자) ── */
// GET /api/reviews?category=라식
router.get('/reviews', async (req, res) => {
    try {
        await poolConnect;
        const { category } = req.query;
        const request = pool.request();
        let query = `
      SELECT ReviewID, Category, Stars, Title, Content, DisplayName, Period, CreatedAt
      FROM VipReviews
      WHERE IsActive = 1 AND Status = '공개'
    `;
        if (category && category !== '전체') {
            query += ` AND Category = @category `;
            request.input('category', sql.NVarChar, category);
        }
        query += ` ORDER BY CreatedAt DESC`;
        const result = await request.query(query);
        res.json({ success: true, count: result.recordset.length, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 2) 본인 후기 조회 (1인 1후기 판단용) ── */
// GET /api/reviews/mine   (Authorization: Bearer <review token>)
router.get('/reviews/mine', requireReviewAuth, async (req, res) => {
    try {
        await poolConnect;
        const mine = await findMyReview(req.review.phone);
        const displayName = await resolveDisplayName(req.review);
        res.json({ success: true, data: mine, displayName });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 3) 후기 등록 (인증 필수 · 즉시 공개 · 1인 1후기) ── */
// POST /api/reviews  body: { category, stars, title, content }
router.post('/reviews', requireReviewAuth, async (req, res) => {
    const { category, stars, title, content } = req.body;
    try {
        const invalid = validateBody(req.body);
        if (invalid) return res.json({ success: false, message: invalid });

        await poolConnect;

        // 1인 1후기: 이미 활성 후기가 있으면 신규 등록 차단 (수정만 허용)
        const existing = await findMyReview(req.review.phone);
        if (existing) {
            return res.status(409).json({
                success: false,
                message: '이미 등록한 후기가 있습니다. 기존 후기를 수정해주세요.',
                data: existing
            });
        }

        // 표시 이름: 번호로 조회한 이름을 성만 노출 (사용자 입력 없음)
        const displayName = await resolveDisplayName(req.review);

        const result = await pool.request()
            .input('category', sql.NVarChar, category)
            .input('stars', sql.TinyInt, parseInt(stars))
            .input('title', sql.NVarChar, title.trim().slice(0, 100))
            .input('content', sql.NVarChar, content.trim())
            .input('name', sql.NVarChar, displayName)
            .input('phone', sql.NVarChar, req.review.phone)
            .query(`
        INSERT INTO VipReviews (Category, Stars, Title, Content, DisplayName, AuthorPhone, Status, IsActive, CreatedAt)
        OUTPUT INSERTED.ReviewID
        VALUES (@category, @stars, @title, @content, @name, @phone, '공개', 1, GETDATE())
      `);

        res.json({
            success: true,
            message: '후기가 등록되었습니다.',
            reviewId: result.recordset[0].ReviewID
        });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 4) 본인 후기 수정 (번호 기준 소유자만) ── */
// PUT /api/reviews/mine  body: { category, stars, title, content }
router.put('/reviews/mine', requireReviewAuth, async (req, res) => {
    const { category, stars, title, content } = req.body;
    try {
        const invalid = validateBody(req.body);
        if (invalid) return res.json({ success: false, message: invalid });

        await poolConnect;

        const existing = await findMyReview(req.review.phone);
        if (!existing) return res.status(404).json({ success: false, message: '수정할 후기가 없습니다.' });

        const displayName = await resolveDisplayName(req.review);

        await pool.request()
            .input('id', sql.Int, existing.ReviewID)
            .input('phone', sql.NVarChar, req.review.phone)
            .input('category', sql.NVarChar, category)
            .input('stars', sql.TinyInt, parseInt(stars))
            .input('title', sql.NVarChar, title.trim().slice(0, 100))
            .input('content', sql.NVarChar, content.trim())
            .input('name', sql.NVarChar, displayName)
            .query(`
        UPDATE VipReviews
        SET Category = @category, Stars = @stars, Title = @title,
            Content = @content, DisplayName = @name, Status = '공개', UpdatedAt = GETDATE()
        WHERE ReviewID = @id AND AuthorPhone = @phone AND IsActive = 1
      `);

        res.json({ success: true, message: '후기가 수정되었습니다.' });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 5) 관리자: 후기 전체 조회 (공개·숨김) ── */
// GET /api/admin/reviews?status=공개
router.get('/admin/reviews', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const { status } = req.query;
        const request = pool.request();
        let query = `
      SELECT ReviewID, Category, Stars, Title, Content, DisplayName, AuthorPhone, Period, Status, CreatedAt, UpdatedAt
      FROM VipReviews
      WHERE IsActive = 1
    `;
        if (status) { query += ` AND Status = @status `; request.input('status', sql.NVarChar, status); }
        query += ` ORDER BY CreatedAt DESC`;
        const result = await request.query(query);
        res.json({ success: true, count: result.recordset.length, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 6) 관리자: 후기 상태 변경 (공개/숨김) ── */
// PUT /api/admin/reviews/:id  body: { status }
router.put('/admin/reviews/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const { status } = req.body;
    const allowed = ['공개', '숨김'];   // 즉시 공개 정책이므로 '검토대기' 제거
    if (!allowed.includes(status)) return res.json({ success: false, message: '상태값이 올바르지 않습니다.' });
    try {
        await poolConnect;
        await pool.request()
            .input('id', sql.Int, id)
            .input('status', sql.NVarChar, status)
            .query(`UPDATE VipReviews SET Status = @status, UpdatedAt = GETDATE() WHERE ReviewID = @id`);
        res.json({ success: true });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 7) 관리자: 후기 삭제(비활성화) ── */
// DELETE /api/admin/reviews/:id
router.delete('/admin/reviews/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    try {
        await poolConnect;
        await pool.request()
            .input('id', sql.Int, id)
            .query(`UPDATE VipReviews SET IsActive = 0, UpdatedAt = GETDATE() WHERE ReviewID = @id`);
        res.json({ success: true });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

module.exports = router;