// vip-sms.js — VIP 문자 템플릿·발송·이력 라우터 (완성본 v2)
const express = require('express');
const sql = require('mssql');
const { requireAdmin } = require('./auth');
const { pool, poolConnect } = require('./db');
const { SolapiMessageService } = require('solapi');

const router = express.Router();

/* ─────────────────────────── 템플릿 ─────────────────────────── */

/* 템플릿 목록 */
router.get('/templates', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const result = await pool.request().query(`
      SELECT TemplateID, TemplateName, Content, IsActive, UpdatedAt
      FROM VipSmsTemplate
      WHERE IsActive = 1
      ORDER BY UpdatedAt DESC
    `);
        res.json({ success: true, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* 템플릿 추가 */
router.post('/templates', requireAdmin, async (req, res) => {
    const { templateName, content } = req.body;
    if (!templateName || !content) return res.json({ success: false, message: '템플릿명과 내용은 필수입니다.' });
    try {
        await poolConnect;
        const r = await pool.request()
            .input('name', sql.NVarChar, templateName)
            .input('content', sql.NVarChar, content)
            .query(`
        INSERT INTO VipSmsTemplate (TemplateName, Content, IsActive, UpdatedAt)
        OUTPUT INSERTED.TemplateID
        VALUES (@name, @content, 1, GETDATE())
      `);
        res.json({ success: true, templateId: r.recordset[0].TemplateID });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* 템플릿 수정 */
router.put('/templates/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const { templateName, content } = req.body;
    try {
        await poolConnect;
        await pool.request()
            .input('id', sql.Int, id)
            .input('name', sql.NVarChar, templateName)
            .input('content', sql.NVarChar, content)
            .query(`
        UPDATE VipSmsTemplate
        SET TemplateName = @name, Content = @content, UpdatedAt = GETDATE()
        WHERE TemplateID = @id
      `);
        res.json({ success: true });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* 템플릿 삭제(비활성화) */
router.delete('/templates/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    try {
        await poolConnect;
        await pool.request()
            .input('id', sql.Int, id)
            .query(`UPDATE VipSmsTemplate SET IsActive = 0, UpdatedAt = GETDATE() WHERE TemplateID = @id`);
        res.json({ success: true });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ─────────────────────── 발송 대상 미리보기 ─────────────────────── */

/* 캠페인 목록 (발송여부 확인용) */
router.get('/sms/campaigns', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const result = await pool.request().query(`
      SELECT DISTINCT CampaignName
      FROM VipSmsHistory
      WHERE CampaignName IS NOT NULL AND CampaignName <> ''
      ORDER BY CampaignName
    `);
        res.json({ success: true, data: result.recordset.map(r => r.CampaignName) });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

router.post('/sms/preview', requireAdmin, async (req, res) => {
    const { name, phone, relation, relationDetail, relationGroup, depth, referrerCode, referrerCodeAny, campaign } = req.body;
    try {
        await poolConnect;
        const request = pool.request();
        // campaign이 있으면 그 캠페인으로 성공 발송된 이력이 있는지(Sent) 계산
        let sentExpr = '0';
        if (campaign) {
            request.input('campaign', sql.NVarChar, campaign);
            sentExpr = `CASE WHEN EXISTS(
        SELECT 1 FROM VipSmsHistory H
        WHERE H.ContactID = C.ContactID AND H.CampaignName = @campaign AND H.IsSuccess = 1
      ) THEN 1 ELSE 0 END`;
        }
        let query = `
      SELECT C.ContactID, C.Name, C.JobTitle, C.Phone, C.Address, C.Relation, C.RelationDetail,
             C.RelationGroup, C.Depth, C.ReferrerCode,
             ${sentExpr} AS Sent
      FROM VipContacts C
      WHERE C.IsActive = 1 AND C.SmsAgreed = 1
    `;
        if (name) { query += ` AND C.Name LIKE '%' + @name + '%' `; request.input('name', sql.NVarChar, name); }
        if (phone) { query += ` AND C.Phone LIKE '%' + @phone + '%' `; request.input('phone', sql.NVarChar, phone); }
        if (relation) { query += ` AND C.Relation = @relation `; request.input('relation', sql.NVarChar, relation); }
        if (relationDetail) { query += ` AND C.RelationDetail LIKE '%' + @relationDetail + '%' `; request.input('relationDetail', sql.NVarChar, relationDetail); }

        if (referrerCode) {
            query += ` AND C.ReferrerCode = @referrerCode AND C.RelationGroup = 1 `;
            request.input('referrerCode', sql.NVarChar, referrerCode);
        } else if (referrerCodeAny) {
            query += ` AND C.ReferrerCode IS NOT NULL AND C.ReferrerCode <> '' AND C.RelationGroup = 1 `;
        } else if (relationGroup !== undefined && relationGroup !== '') {
            query += ` AND C.RelationGroup = @relationGroup `; request.input('relationGroup', sql.TinyInt, relationGroup);
        } else {
            query += ` AND C.RelationGroup = 1 `;
        }
        if (depth !== undefined && depth !== '') { query += ` AND C.Depth = @depth `; request.input('depth', sql.Int, depth); }
        query += ` ORDER BY C.Name ASC`;

        const result = await request.query(query);
        res.json({ success: true, count: result.recordset.length, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ─────────────────────────── 문자 발송 ─────────────────────────── */
/* DB 대상(contactIds) + 직접입력 대상(manualTargets) 통합 발송, {이름}{직함}{주소} 치환 */

router.post('/sms/send', requireAdmin, async (req, res) => {
    const { contactIds, manualTargets, content, campaignName, senderName } = req.body;
    if (!content) return res.json({ success: false, message: '문자 내용이 없습니다.' });

    try {
        await poolConnect;
        let targets = [];

        // DB 대상 (활성·수신동의 재확인, 파라미터 바인딩)
        const idList = (contactIds || []).map(n => parseInt(n)).filter(n => !isNaN(n));
        if (idList.length) {
            const request = pool.request();
            const params = idList.map((id, i) => { request.input(`id${i}`, sql.Int, id); return `@id${i}`; });
            const r = await request.query(`
        SELECT ContactID, Name, JobTitle, Phone, Address
        FROM VipContacts
        WHERE IsActive = 1 AND SmsAgreed = 1 AND ContactID IN (${params.join(',')})
      `);
            targets = r.recordset.map(t => ({ contactId: t.ContactID, name: t.Name, jobTitle: t.JobTitle, phone: t.Phone, address: t.Address }));
        }

        // 직접입력 대상 (DB 미저장)
        if (Array.isArray(manualTargets)) {
            manualTargets.forEach(m => {
                if (m && m.phone) targets.push({ contactId: null, name: m.name || '', jobTitle: '', phone: m.phone, address: '' });
            });
        }

        if (!targets.length) return res.json({ success: false, message: '발송 대상이 없습니다.' });

        const messageService = new SolapiMessageService(process.env.SOLAPI_API_KEY, process.env.SOLAPI_API_SECRET);
        let sent = 0, failed = 0;

        for (const t of targets) {
            const body = content
                .replace(/\{이름\}/g, t.name || '')
                .replace(/\{직함\}/g, t.jobTitle || '')
                .replace(/\{주소\}/g, t.address || '');

            let ok = false, msgId = null;
            try {
                const r = await messageService.send({ to: (t.phone || '').replace(/-/g, ''), from: process.env.SOLAPI_FROM, text: body });

                ok = true;
                // groupId(그룹 발송 식별자)를 우선, 없으면 messageId 계열을 사용
                msgId = r?.groupInfo?.groupId
                    || r?.groupId
                    || r?.messageId
                    || r?.messageList?.[0]?.messageId
                    || (Array.isArray(r?.messageList) ? r.messageList[0]?.messageId : null)
                    || null;
                sent++;
            } catch (e) { console.error('VIP 문자 발송 실패:', t.phone, e.message); failed++; }

            await pool.request()
                .input('contactId', sql.Int, t.contactId)
                .input('name', sql.NVarChar, t.name || null)
                .input('phone', sql.NVarChar, t.phone || null)
                .input('body', sql.NVarChar, body)
                .input('sender', sql.NVarChar, senderName || null)
                .input('success', sql.Bit, ok ? 1 : 0)
                .input('msgId', sql.NVarChar, msgId)
                .input('campaign', sql.NVarChar, campaignName || null)
                .query(`
          INSERT INTO VipSmsHistory
            (ContactID, ManualName, ManualPhone, SentAt, MessageBody, SenderName, IsSuccess, SolapiMsgId, CampaignName)
          VALUES
            (@contactId, @name, @phone, GETDATE(), @body, @sender, @success, @msgId, @campaign)
        `);
        }

        res.json({ success: true, total: targets.length, sent, failed });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

/* ─────────────────────────── 발송 이력 ─────────────────────────── */
/* 날짜(from~to)·이름·연락처·캠페인 검색. 직접입력 발송은 Manual 컬럼으로 표시 */

router.get('/sms/history', requireAdmin, async (req, res) => {
    try {
        await poolConnect;
        const { campaign, name, phone, from, to } = req.query;
        const request = pool.request();
        let query = `
      SELECT H.HistoryID, H.ContactID,
             COALESCE(C.Name, H.ManualName) AS Name,
             COALESCE(C.Phone, H.ManualPhone) AS Phone,
             H.SentAt, H.MessageBody, H.SenderName, H.IsSuccess,
             H.SolapiMsgId, H.CampaignName
      FROM VipSmsHistory H
      LEFT JOIN VipContacts C ON H.ContactID = C.ContactID
      WHERE 1=1
    `;
        if (campaign) { query += ` AND H.CampaignName LIKE '%' + @campaign + '%' `; request.input('campaign', sql.NVarChar, campaign); }
        if (name) { query += ` AND (C.Name LIKE '%' + @name + '%' OR H.ManualName LIKE '%' + @name + '%') `; request.input('name', sql.NVarChar, name); }
        if (phone) { query += ` AND (C.Phone LIKE '%' + @phone + '%' OR H.ManualPhone LIKE '%' + @phone + '%') `; request.input('phone', sql.NVarChar, phone); }
        if (from) { query += ` AND H.SentAt >= @from `; request.input('from', sql.DateTime, new Date(from)); }
        if (to) { query += ` AND H.SentAt < DATEADD(day, 1, @to) `; request.input('to', sql.DateTime, new Date(to)); }
        query += ` ORDER BY H.SentAt DESC`;

        const result = await request.query(query);
        res.json({ success: true, data: result.recordset });
    } catch (err) { console.error(err); res.status(500).json({ success: false }); }
});

module.exports = router;