# vip-referral-public — 소개 고객 관리·예약 신청 웹

병원 VIP(지인·고객) 소개를 받아 **소개 신청 → 예약 정보 입력 → 수술 경과·만족도 관리**까지 이어 주는 웹 서비스입니다.
Node.js(Express) + MSSQL 로 동작하며, 문자(SOLAPI)와 텔레그램 알림을 씁니다.

> 공개본의 병원 이름(`샘플안과`), 의사 이름, 전화번호(`010-0000-0000`, `1500-0000`), 도메인(`example.com`)은 모두 가짜 값입니다.

![예시 화면 (가짜 데이터)](docs/example_apply.png)

## 기능

| 화면 (`public/`) | 설명 |
|---|---|
| `VIP/apply.html` | VIP 소개 신청 (소개자 확인 → 담당 원장·수술 선택 → 신청) |
| `general/general-apply.html` | 일반 고객 검사 예약 신청 (소개자 조회, 바우처 선택) |
| `influencer/influencer-apply.html` | 인플루언서 전용 링크 예약 신청 |
| `reservation.html` | 문자로 받은 개인 링크에서 예약 희망 정보 입력 (링크 7일 만료) |
| `VIP/list-login.html` · `VIP/list.html` | 소개자 본인 인증 후 내가 소개한 환자 현황 보기 |
| `general/review-login.html` · `general/general-review.html` | 휴대폰 인증 후 수술 후기 작성·목록 (이름은 성만 노출) |
| `admin/admin-login.html` · `admin/admin-list.html` | 관리자 로그인(비밀번호 + 텔레그램 일회용 코드) / 소개·수술 기록 관리 |
| `admin/influencer.html` | 인플루언서 링크 발급·방문·신청 전환 통계 |
| `VIP/vip-contacts.html` | VIP 연락처·소개 체인(트리) 관리, 문자 템플릿·캠페인 발송 |
| `statistics.html` | 소개 통계 대시보드 |

보안 관련 동작:
- 관리자 로그인은 bcrypt 비밀번호 + 텔레그램 일회용 코드, 토큰 8시간 만료, 텔레그램 버튼으로 즉시 로그인 끊기
- 요청 속도 제한, 이상 접속 텔레그램 알림, helmet 보안 헤더, 요청 본문 크기 제한
- 접속·보안 이벤트 로그(일자별 파일, 토큰·이름·번호 값은 *** 로 마스킹)
- 관리자·API·개인 링크 화면은 `robots.txt`로 검색엔진 수집 차단

## 구조

| 파일 | 역할 |
|---|---|
| `app.js` | Express 서버 본체 (신청·예약·인증·관리자 API, 로그, 보안) |
| `auth.js` | 토큰 서명·검증, 관리자/소개자 인증 미들웨어, 이름·번호 마스킹 |
| `db.js` | MSSQL 연결 풀 (시작 시 재시도) |
| `reviews.js` | 수술 후기 API (`/api/reviews…`) |
| `vip-contacts.js` | VIP 연락처·소개 체인 API (`/api/vip/contacts…`) |
| `vip-sms.js` | 문자 템플릿·캠페인 발송 API (`/api/vip/sms…`) |
| `notify.js` | 텔레그램 알림, 예약 미신청 알림 |
| `telegram-actions.js` | 텔레그램 버튼 처리(로그인 끊기) |
| `create-admin.js` / `change-admin-password.js` / `revoke-admin-sessions.js` | 관리자 계정 생성 / 비밀번호 변경 / 로그인 끊기 (명령줄) |
| `ecosystem.config.js` | pm2 실행 설정 |
| `public/` | 화면(HTML), `public/images/logo.png`(일반 예시 로고) |

## 실행 방법

1. Node.js 22 이상, MSSQL을 준비합니다. DB 테이블은 사용하는 스키마에 맞춰 미리 만들어 둡니다(코드의 SQL 참고).
2. 설치와 설정
   ```bat
   npm install
   copy .env.example .env      :: 값 채우기
   ```
3. 관리자 계정 만들기
   ```bat
   node create-admin.js <아이디> <비밀번호> "<이름>" "<부서>" <권한>
   ```
4. 실행
   ```bat
   node app.js                      :: 개발
   pm2 start ecosystem.config.js    :: 운영 (자동 재시작)
   ```
   서버는 `127.0.0.1:3000`에만 열립니다. 외부 공개는 같은 서버의 리버스 프록시(IIS, nginx 등)를 통해 합니다.

## 설정 키 (`.env`)

| 키 | 설명 |
|---|---|
| `BASE_URL` | 서비스 주소. 문자로 보내는 예약·인플루언서 링크에 사용 |
| `DB_SERVER`, `DB_DATABASE`, `DB_USER`, `DB_PASSWORD` | MSSQL 접속 |
| `DB_CONNECT_RETRY_MS`, `DB_CONNECT_MAX_MS`, `DB_CONNECT_MAX_ATTEMPTS` | (선택) 시작 시 DB 재시도 간격·최대 대기·최대 횟수 |
| `JWT_SECRET` | 토큰 서명 키 |
| `SOLAPI_API_KEY`, `SOLAPI_API_SECRET`, `SOLAPI_FROM` | 문자 발송 계정·발신번호 |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | 알림 봇·알림방 |
| `TELEGRAM_ALLOWED_USER_IDS` | (선택) 텔레그램 버튼을 쓸 수 있는 사용자 ID(쉼표 구분). 비우면 알림방 구성원 전체 |
| `REMINDER_AFTER_DAYS`, `REMINDER_INTERVAL_MIN` | (선택) 소개 후 예약 미신청 알림 기준 일수·확인 주기 |

## 바꿔 쓸 곳

- 병원 이름·문자 문구: 화면 제목·푸터와 `app.js`의 문자 템플릿(`[샘플안과]`)
- 담당 원장 목록: `public/VIP/apply.html`, `public/reservation.html` 등의 선택 목록
- 연락처: 각 화면의 `010-0000-0000`, `1500-0000`
- 로고: `public/images/logo.png` (없으면 텍스트로 대신 표시)
- 수술 안내 링크: 신청 화면의 `https://www.example.com/...`

## 설계 노트

설계 판단(결정 / 대안 / 선택과 이유 / 트레이드오프 / 검증 / 처음엔 몰랐던 것)은 [docs/DESIGN_NOTES.md](docs/DESIGN_NOTES.md) 에 정리했다. 변경 이력은 [CHANGELOG.md](CHANGELOG.md).
