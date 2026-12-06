// vip-contacts.js — VIP 연락처 관리 라우터 (완성본)
// 연락처 CRUD + 소개자 검색 + Path/Depth 자동계산 + 소개 트리 + 엑셀 일괄등록
const express = require('express');
const sql = require('mssql');
const { requireAdmin } = require('./auth');
const { pool, poolConnect } = require('./db');

const router = express.Router();

/* ── 1) 연락처 목록 조회 (활성만 + 필터) ── */
router.get('/contacts', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const { name, phone, relation, relationDetail, relationGroup, depth, custOnly } = req.query;

        const request = pool.request();
        let query = `
      SELECT ContactID, Name, JobTitle, Phone, RelationGroup,
             Relation, RelationDetail, Address, ReferrerCode,
             ParentID, Path, Depth, SmsAgreed, CreatedAt
      FROM VipContacts
      WHERE IsActive = 1
    `;
        if (custOnly === '1') { query += ` AND RelationGroup = 1 `; }   // 소개 고객만(원장님 제외)
        if (name) { query += ` AND Name LIKE '%' + @name + '%' `; request.input('name', sql.NVarChar, name); }
        if (phone) { query += ` AND Phone LIKE '%' + @phone + '%' `; request.input('phone', sql.NVarChar, phone); }
        if (relation) { query += ` AND Relation = @relation `; request.input('relation', sql.NVarChar, relation); }
        if (relationDetail) { query += ` AND RelationDetail LIKE '%' + @relationDetail + '%' `; request.input('relationDetail', sql.NVarChar, relationDetail); }
        if (relationGroup !== undefined && relationGroup !== '') { query += ` AND RelationGroup = @relationGroup `; request.input('relationGroup', sql.TinyInt, relationGroup); }
        if (depth !== undefined && depth !== '') { query += ` AND Depth = @depth `; request.input('depth', sql.Int, depth); }

        query += ` ORDER BY Depth ASC, ContactID ASC`;

        const result = await request.query(query);
        res.json({ success: true, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 2) 소개자 검색용 (드롭다운) ── */
router.get('/contacts/search', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const { q } = req.query;
        const request = pool.request();
        let query = `
      SELECT ContactID, Name, JobTitle, Phone, Depth
      FROM VipContacts
      WHERE IsActive = 1
    `;
        if (q) { query += ` AND (Name LIKE '%' + @q + '%' OR Phone LIKE '%' + @q + '%') `; request.input('q', sql.NVarChar, q); }
        query += ` ORDER BY Depth ASC, Name ASC`;
        const result = await request.query(query);
        res.json({ success: true, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 3) 연락처 추가 (Path/Depth 자동계산) ── */
router.post('/contacts', requireAdmin, async (req, res) => {
    const {
        name, jobTitle, phone, relationGroup,
        relation, relationDetail, address,
        parentId, smsAgreed, referrerCode: bodyReferrerCode
    } = req.body;

    if (!name || !phone) {
        return res.json({ success: false, message: '이름과 연락처는 필수입니다.' });
    }

    try {
        await poolConnect;

        // 이름 + 연락처 동일하면 이미 등록된 것으로 안내
        const dup = await pool.request()
            .input('name', sql.NVarChar, name)
            .input('phone', sql.NVarChar, phone)
            .query(`SELECT COUNT(*) AS cnt FROM VipContacts WHERE IsActive = 1 AND Name = @name AND Phone = @phone`);
        if (dup.recordset[0].cnt > 0) {
            return res.json({ success: false, duplicated: true, message: '이미 등록된 연락처입니다. (이름·연락처 동일)' });
        }

        // 부모(소개자) 정보 → Depth·Path 계산 기준
        let parentPath = '';
        let parentDepth = -1;
        if (parentId) {
            const p = await pool.request()
                .input('parentId', sql.Int, parentId)
                .query(`SELECT Path, Depth FROM VipContacts WHERE ContactID = @parentId AND IsActive = 1`);
            if (p.recordset.length === 0) {
                return res.json({ success: false, message: '소개자를 찾을 수 없습니다.' });
            }
            parentPath = p.recordset[0].Path || '';
            parentDepth = p.recordset[0].Depth;
        }

        const depth = parentId ? parentDepth + 1 : 0;

        // 소개자코드 자동 결정: 소개자(relation) 이름이 등록된 연락처면 그 사람의 코드를 상속
        //  - 원장단이면 본인 ReferrerCode, 일반이면 그가 물려받은 ReferrerCode → 라인 코드가 아래로 전파
        let referrerCode = null;
        if (relation) {
            const rc = await pool.request()
                .input('rel', sql.NVarChar, relation)
                .query(`
          SELECT TOP 1 ReferrerCode
          FROM VipContacts
          WHERE IsActive = 1 AND Name = @rel
          ORDER BY RelationGroup ASC, ContactID ASC
        `);
            referrerCode = rc.recordset[0]?.ReferrerCode || null;
        }
        // 원장단 직접 추가 등 body로 코드가 넘어오면 그 값을 우선
        if (bodyReferrerCode) referrerCode = bodyReferrerCode;

        // 1단계: INSERT (Path는 잠시 비움) → ContactID 확보
        const insert = await pool.request()
            .input('name', sql.NVarChar, name)
            .input('jobTitle', sql.NVarChar, jobTitle || null)
            .input('phone', sql.NVarChar, phone)
            .input('relationGroup', sql.TinyInt, relationGroup ?? 1)
            .input('relation', sql.NVarChar, relation || null)
            .input('relationDetail', sql.NVarChar, relationDetail || null)
            .input('address', sql.NVarChar, address || null)
            .input('referrerCode', sql.NVarChar, referrerCode)
            .input('parentId', sql.Int, parentId || null)
            .input('depth', sql.Int, depth)
            .input('smsAgreed', sql.Bit, smsAgreed === false ? 0 : 1)
            .query(`
        INSERT INTO VipContacts
          (Name, JobTitle, Phone, RelationGroup, Relation, RelationDetail,
           Address, ReferrerCode, ParentID, Path, Depth, SmsAgreed, IsActive, CreatedAt)
        OUTPUT INSERTED.ContactID
        VALUES
          (@name, @jobTitle, @phone, @relationGroup, @relation, @relationDetail,
           @address, @referrerCode, @parentId, NULL, @depth, @smsAgreed, 1, GETDATE())
      `);

        const newId = insert.recordset[0].ContactID;

        // 2단계: Path 확정 후 UPDATE (원장단=/ID/, 하위=부모Path+ID/)
        const finalPath = parentId ? `${parentPath}${newId}/` : `/${newId}/`;

        await pool.request()
            .input('id', sql.Int, newId)
            .input('path', sql.NVarChar, finalPath)
            .query(`UPDATE VipContacts SET Path = @path WHERE ContactID = @id`);

        res.json({ success: true, contactId: newId, path: finalPath, depth });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 4) 연락처 수정 ── */
router.put('/contacts/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const {
        name, jobTitle, phone, relationGroup,
        relation, relationDetail, address, smsAgreed
    } = req.body;

    try {
        await poolConnect;

        // 소개자코드 자동 결정 (소개자 이름 기준 상속)
        let referrerCode = null;
        if (relation) {
            const rc = await pool.request()
                .input('rel', sql.NVarChar, relation)
                .query(`
          SELECT TOP 1 ReferrerCode
          FROM VipContacts
          WHERE IsActive = 1 AND Name = @rel
          ORDER BY RelationGroup ASC, ContactID ASC
        `);
            referrerCode = rc.recordset[0]?.ReferrerCode || null;
        }

        await pool.request()
            .input('id', sql.Int, id)
            .input('name', sql.NVarChar, name)
            .input('jobTitle', sql.NVarChar, jobTitle || null)
            .input('phone', sql.NVarChar, phone)
            .input('relationGroup', sql.TinyInt, relationGroup ?? 1)
            .input('relation', sql.NVarChar, relation || null)
            .input('relationDetail', sql.NVarChar, relationDetail || null)
            .input('address', sql.NVarChar, address || null)
            .input('referrerCode', sql.NVarChar, referrerCode)
            .input('smsAgreed', sql.Bit, smsAgreed === false ? 0 : 1)
            .query(`
        UPDATE VipContacts SET
          Name = @name, JobTitle = @jobTitle, Phone = @phone,
          RelationGroup = @relationGroup, Relation = @relation,
          RelationDetail = @relationDetail, Address = @address,
          ReferrerCode = @referrerCode, SmsAgreed = @smsAgreed, UpdatedAt = GETDATE()
        WHERE ContactID = @id
      `);
        res.json({ success: true });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 5) 연락처 삭제 (비활성화, 소프트 삭제) ── */
router.delete('/contacts/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const force = req.query.force === '1';
    try {
        await poolConnect;

        // 하위(자기를 소개자로 둔 활성 연락처) 존재 여부 확인 (force가 아니면 경고)
        if (!force) {
            const child = await pool.request()
                .input('id', sql.Int, id)
                .query(`SELECT COUNT(*) AS cnt FROM VipContacts WHERE ParentID = @id AND IsActive = 1`);

            if (child.recordset[0].cnt > 0) {
                return res.json({
                    success: false,
                    hasChildren: true,
                    message: '이 연락처가 소개한 하위 고객이 있습니다. 비활성화 시 소개 체인은 유지되지만 확인이 필요합니다.'
                });
            }
        }

        await pool.request()
            .input('id', sql.Int, id)
            .query(`UPDATE VipContacts SET IsActive = 0, UpdatedAt = GETDATE() WHERE ContactID = @id`);

        res.json({ success: true });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 6) 소개 트리 조회 (특정인 하위 전체) ── */
router.get('/contacts/:id/descendants', requireAdmin, async (req, res) => {
    const { id } = req.params;
    try {
        await poolConnect;
        const target = await pool.request()
            .input('id', sql.Int, id)
            .query(`SELECT Path FROM VipContacts WHERE ContactID = @id`);
        if (target.recordset.length === 0) {
            return res.json({ success: false, message: '대상을 찾을 수 없습니다.' });
        }
        const path = target.recordset[0].Path;
        const result = await pool.request()
            .input('path', sql.NVarChar, path + '%')
            .query(`
        SELECT ContactID, Name, JobTitle, Phone, ParentID, Path, Depth
        FROM VipContacts
        WHERE IsActive = 1 AND Path LIKE @path
        ORDER BY Path ASC
      `);
        res.json({ success: true, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 7) 연락처 일괄 등록 (엑셀 업로드용, 소개자 없이) ── */
router.post('/contacts/bulk', requireAdmin, async (req, res) => {
    const { rows } = req.body;   // [{name, jobTitle, phone, relationGroup, relation, relationDetail, address, smsAgreed}, ...]
    if (!Array.isArray(rows) || rows.length === 0)
        return res.json({ success: false, message: '등록할 데이터가 없습니다.' });

    try {
        await poolConnect;
        let inserted = 0, skipped = 0;
        const errors = [];

        for (let i = 0; i < rows.length; i++) {
            const r = rows[i];
            if (!r || !r.name || !r.phone) { skipped++; errors.push(`${i + 1}행: 이름/연락처 누락`); continue; }
            try {
                // 소개자코드 자동 결정 (소개자 이름 기준)
                let referrerCode = null;
                if (r.relation) {
                    const rc = await pool.request()
                        .input('rel', sql.NVarChar, r.relation)
                        .query(`SELECT TOP 1 ReferrerCode FROM VipContacts WHERE IsActive = 1 AND Name = @rel ORDER BY RelationGroup ASC, ContactID ASC`);
                    referrerCode = rc.recordset[0]?.ReferrerCode || null;
                }
                const ins = await pool.request()
                    .input('name', sql.NVarChar, r.name)
                    .input('jobTitle', sql.NVarChar, r.jobTitle || null)
                    .input('phone', sql.NVarChar, r.phone)
                    .input('relationGroup', sql.TinyInt, (r.relationGroup === 0 || r.relationGroup === '0') ? 0 : 1)
                    .input('relation', sql.NVarChar, r.relation || null)
                    .input('relationDetail', sql.NVarChar, r.relationDetail || null)
                    .input('address', sql.NVarChar, r.address || null)
                    .input('referrerCode', sql.NVarChar, r.referrerCode || referrerCode)
                    .input('smsAgreed', sql.Bit, (r.smsAgreed === false || r.smsAgreed === 'N' || r.smsAgreed === 0) ? 0 : 1)
                    .query(`
            INSERT INTO VipContacts
              (Name, JobTitle, Phone, RelationGroup, Relation, RelationDetail,
               Address, ReferrerCode, ParentID, Path, Depth, SmsAgreed, IsActive, CreatedAt)
            OUTPUT INSERTED.ContactID
            VALUES
              (@name, @jobTitle, @phone, @relationGroup, @relation, @relationDetail,
               @address, @referrerCode, NULL, NULL, 0, @smsAgreed, 1, GETDATE())
          `);
                const newId = ins.recordset[0].ContactID;
                await pool.request()
                    .input('id', sql.Int, newId)
                    .input('path', sql.NVarChar, `/${newId}/`)
                    .query(`UPDATE VipContacts SET Path = @path WHERE ContactID = @id`);
                inserted++;
            } catch (e) { skipped++; errors.push(`${i + 1}행: ${e.message}`); }
        }

        res.json({ success: true, inserted, skipped, errors });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 소개자코드 일괄 갱신 (비어있는 것 중 소개자가 등록된 사람과 일치하면 코드 채움) ── */
router.post('/contacts/refresh-codes', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        // 소개자(Relation) 이름이 등록된 연락처(원장단 우선)의 이름과 일치하고,
        // 그 사람에게 ReferrerCode가 있으면, 코드가 비어있는 대상에 채운다.
        const result = await pool.request().query(`
      UPDATE t
      SET t.ReferrerCode = src.ReferrerCode, t.UpdatedAt = GETDATE()
      FROM VipContacts t
      CROSS APPLY (
        SELECT TOP 1 c.ReferrerCode
        FROM VipContacts c
        WHERE c.IsActive = 1
          AND c.Name = t.Relation
          AND c.ReferrerCode IS NOT NULL
          AND c.ContactID <> t.ContactID
        ORDER BY c.RelationGroup ASC, c.ContactID ASC
      ) src
      WHERE t.IsActive = 1
        AND (t.ReferrerCode IS NULL OR t.ReferrerCode = '')
        AND t.Relation IS NOT NULL
    `);
        res.json({ success: true, updated: result.rowsAffected[0] || 0 });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ── 소개 관계·단계·코드 재계산 (소개자 이름 기준으로 ParentID·Depth·Path·ReferrerCode 재설정) ── */
router.post('/contacts/rebuild-tree', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const all = (await pool.request().query(`
      SELECT ContactID, Name, Relation, RelationGroup, ReferrerCode
      FROM VipContacts WHERE IsActive = 1
    `)).recordset;

        // 이름 → ID (원장단 우선, 그다음 낮은 ID)
        const nameToId = {};
        all.slice().sort((a, b) => (a.RelationGroup - b.RelationGroup) || (a.ContactID - b.ContactID))
            .forEach(c => { if (nameToId[c.Name] === undefined) nameToId[c.Name] = c.ContactID; });

        // 소개자코드 → 원장님 ID (코드로 라인 직결용 폴백)
        const codeToDirector = {};
        all.filter(c => c.RelationGroup === 0 && c.ReferrerCode)
            .forEach(c => { if (codeToDirector[c.ReferrerCode] === undefined) codeToDirector[c.ReferrerCode] = c.ContactID; });

        const map = {}; all.forEach(c => map[c.ContactID] = c);

        // 부모 지정: (1) 소개자 이름이 등록된 사람이면 그 사람, (2) 없으면 소개자코드의 원장님
        const parentOf = {};
        all.forEach(c => {
            let pid = null;
            if (c.RelationGroup !== 0) {
                if (c.Relation) {
                    const cand = nameToId[c.Relation];
                    if (cand && cand !== c.ContactID) pid = cand;
                }
                if (!pid && c.ReferrerCode) {
                    const dir = codeToDirector[c.ReferrerCode];
                    if (dir && dir !== c.ContactID) pid = dir;   // 코드로 원장님 라인 직결
                }
            }
            parentOf[c.ContactID] = pid;
        });

        // Depth·Path·Code 계산 (사이클 방지)
        const depthOf = {}, pathOf = {}, codeOf = {};
        function resolve(id, seen) {
            if (depthOf[id] !== undefined) return;
            const self = map[id];
            const pid = parentOf[id];
            if (!pid) { depthOf[id] = 0; pathOf[id] = '/' + id + '/'; codeOf[id] = self.ReferrerCode || null; return; }
            if (seen.has(id)) { parentOf[id] = null; depthOf[id] = 0; pathOf[id] = '/' + id + '/'; codeOf[id] = self.ReferrerCode || null; return; }
            seen.add(id);
            resolve(pid, seen);
            depthOf[id] = depthOf[pid] + 1;
            pathOf[id] = pathOf[pid] + id + '/';
            codeOf[id] = codeOf[pid] || self.ReferrerCode || null;   // 라인 코드 아래로 전파
        }
        all.forEach(c => resolve(c.ContactID, new Set()));

        let updated = 0;
        for (const c of all) {
            const id = c.ContactID;
            // 원장단의 소개자코드는 기존 값 유지, 고객은 라인 코드 상속
            const newCode = c.RelationGroup === 0 ? (c.ReferrerCode || null) : codeOf[id];
            await pool.request()
                .input('id', sql.Int, id)
                .input('pid', sql.Int, parentOf[id])
                .input('depth', sql.Int, depthOf[id])
                .input('path', sql.NVarChar, pathOf[id])
                .input('code', sql.NVarChar, newCode || null)
                .query(`UPDATE VipContacts SET ParentID=@pid, Depth=@depth, Path=@path, ReferrerCode=@code, UpdatedAt=GETDATE() WHERE ContactID=@id`);
            updated++;
        }
        res.json({ success: true, updated });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

module.exports = router;