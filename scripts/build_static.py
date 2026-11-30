"""원본 시안 HTML(src/infradesk-ui.html)에 서버 연동 계층을 적용해 app/static/index.html을 생성."""
import re, sys
from pathlib import Path
R = Path(__file__).resolve().parent.parent
s = (R / "src/infradesk-ui.html").read_text(encoding="utf-8")
bridge = (R / "scripts/client-server-bridge.js").read_text(encoding="utf-8")
# 1) 브라우저 localStorage 자료 로드 제거 (서버에서 로드)
s, n = re.subn(r"let db,loadWarning='';try\{.*?\}let T=typeMap\(db\);", "let db=migrate({componentTypes:[],sites:[],racks:[],assets:[],networks:[],ips:[]}),loadWarning='';let T=typeMap(db);", s, count=1, flags=re.S)
assert n == 1, "db load block"
# 2) 다른 탭 localStorage 동기화 리스너 제거
s, n = re.subn(r"window\.addEventListener\('storage',e=>\{.*?\}\}\}\);init\(\);", bridge.replace("\\", "\\\\") + "\ninit();", s, count=1, flags=re.S)
assert n == 1, "storage listener"
s = s.replace("</style>", ".layout{-webkit-user-select:none;user-select:none}.layout input,.layout textarea,.layout select{-webkit-user-select:text;user-select:text}</style>", 1)
s = s.replace("로컬 HTML은 실제 보안 경계가 아닙니다.", "권한은 서버에서 검증합니다.")
(R / "app/static/index.html").write_text(s, encoding="utf-8")
print("built app/static/index.html", len(s))
