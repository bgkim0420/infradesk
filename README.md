# InfraDesk 0.1.0 · 서버 상면·자산 관리

멀티 IDC/DR센터의 랙·서버·VM·네트워크(L2/L4/L7)·보안장비(WAF/방화벽/IPS/VPN)·KVM·스토리지·IP를 관리하는 웹앱입니다.
Python 표준 라이브러리 + SQLite 파일 DB만 사용합니다 (외부 패키지·CDN 없음).

## 빠른 시작 (컨테이너)
```bash
cp .env.example .env          # INFRADESK_ADMIN_PASSWORD 변경
docker compose up -d --build  # 또는 podman compose
# http://<호스트>:8080  → admin / .env의 비밀번호
```

## 직접 실행
```bash
python3 app/server.py --host 0.0.0.0 --port 8080 --db ./data/infradesk.db
# HOST / PORT / INFRADESK_DB 환경변수도 지원 (옵션이 우선)
```

## docker run
```bash
docker build -t infradesk:0.1.0 .
docker run -d --name infradesk -p 8080:8080 -v infradesk-data:/data \
  -e HOST=0.0.0.0 -e PORT=8080 -e INFRADESK_ADMIN_PASSWORD='Change-Me!2026' infradesk:0.1.0
```
포트를 바꾸려면 `-e PORT=9090 -p 9090:9090`.

## 백업
```bash
docker compose exec infradesk python3 /app/scripts/backup.py /data/backup
```

## 테스트
```bash
python3 -m unittest discover -s tests -v
```

## 문서
- app/static/user-manual.html · admin-manual.html · developer-manual.html · opensource.html (앱 좌측 하단 아이콘)

## UI 수정 시
`src/infradesk-ui.html` 수정 → `python3 scripts/build_static.py` → `app/static/index.html` 재생성
