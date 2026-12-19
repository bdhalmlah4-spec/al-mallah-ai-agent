# MY AUTONOMOUS AI AGENT — Backend مستقل

خادم وكيل مستقل تمامًا تشغيليًا عن أي منصة مساعد خارجية. Python 3 + SQLite، والمكتبة الخارجية الوحيدة هي `cryptography>=42` (في `requirements.txt`) لتشفير مفاتيح API بـFernet. قابل للنقل لأي VPS أو حاوية. لا مفاتيح في الكود، ولا اتصال بأي حساب أو خادم لمنصة مساعد خارجية؛ الاتصالات الصادرة الوحيدة هي: مزود الذكاء الذي يضبطه المالك، وأدوات الويب العامة عند طلبها (بحث DuckDuckGo وجلب صفحات عامة).

## المكونات
- **AUTONOMOUS AI CORE**: فهم الأمر، التخطيط، تقسيمه لمهام، اختيار الأدوات، التنفيذ، التحقق، تسجيل النتيجة ودرس، والتقرير.
- **AI PROVIDER MANAGER**: مزودات `openai_compatible` و`anthropic` و`gemini` عبر HTTPS من الخادم فقط، مع اختيار النموذج وbase_url ودعم صورة base64 وتسجيل التوكنات والتكلفة التقديرية. مفتاح API يُخزن مشفرًا في DB بـ`cryptography` Fernet (AES-128-CBC + HMAC-SHA256) بمفتاح مشتق من `AGENT_SECRET`؛ بدونه يُرفض حفظ المفتاح. القيم المشفرة بالطريقة القديمة قبل Fernet تبقى قابلة لفك التشفير للترحيل فقط.
- **عند غياب مزود**: مخطط قواعد محلي معلن في الرد (`provider_used="local_rules"`) ينفذ الأدوات الآمنة ولا يدّعي ذكاء خارجيًا.
- **AGENT TOOL ENGINE**: بحث ويب عام محدود، جلب روابط عامة بحماية SSRF، ملفات داخل sandbox فقط، تحليل نص، ذاكرة، جدولة، إشعارات مسجلة، HTTP GET عام.
- **ذاكرة وتعلم**: محادثة أخيرة، ذاكرة طويلة قابلة للإضافة والتعديل والحذف والتصدير والاستيراد، دروس بعد كل مهمة ورفض، دون تغيير قواعد الأمان أو الكود.
- **موافقات**: الدفع/الشراء/الإرسال الخارجي/النشر/الاتفاق/الحذف المهم/البيانات الحساسة تنشئ طلب موافقة ولا تُنفذ قبل موافقة صريحة. سجل التدقيق والأخطاء لا يُحذف عبر API.
- **Scheduler**: مهام مجدولة تنفذ عند الاستحقاق ما دام الخادم شغالًا.

## التشغيل محليًا
```bash
cd backend
pip install -r requirements.txt
export AGENT_API_TOKEN="توكن-طويل-عشوائي-من-عندك"
export AGENT_SECRET="سر-طويل-آخر-لتشفير-مفتاح-المزود"
python3 server.py            # يستمع على 0.0.0.0:8765 افتراضيًا
curl http://127.0.0.1:8765/health
```

## النشر على خادم سحابي
- أي VPS أو خدمة حاويات بقرص دائم لمجلدي `data/` و`sandbox/`، وHTTPS عبر وكيل عكسي (Caddy/Nginx) أو منصة توفر TLS.
- متغيرات البيئة: `AGENT_API_TOKEN`، `AGENT_SECRET`، واختياريًا `AGENT_HOST` (الافتراضي `0.0.0.0`)، `AGENT_DB_PATH`، `AGENT_SANDBOX_DIR`.
- المنفذ: يقرأ الخادم `AGENT_PORT` أولًا، ثم متغير `PORT` الذي توفره منصات الاستضافة، ثم `8765` افتراضيًا. لا تضبط `AGENT_PORT` على منصة توفر `PORT` حتى لا يتعارضا.
- القرص الدائم: اربط قرصًا دائمًا بمجلدين: `/app/data` (قاعدة SQLite والذاكرة والمهام) و`/app/sandbox` (ملفات الوكيل). في `docker-compose.yml` هما الحجمان المسميان `agent-data` و`agent-sandbox`. دون قرص دائم تضيع البيانات عند إعادة النشر.
- HTTPS: عبر `docker-compose.yml` + `Caddyfile` بدومينك (شهادة تلقائية)، أو HTTPS منصة الاستضافة.
- Docker: `docker build -t my-autonomous-agent . && docker run -p 8765:8765 -e AGENT_API_TOKEN=... -e AGENT_SECRET=... -v agent-data:/app/data -v agent-sandbox:/app/sandbox my-autonomous-agent`
- المهام تستمر والتطبيق مغلق ما دام الخادم شغالًا؛ توقف الخادم يوقف التنفيذ.

## إعداد مزود الذكاء
من التطبيق أو API:
```bash
curl -X POST https://your-server/api/provider/config \
  -H "Authorization: Bearer $AGENT_API_TOKEN" -H "Content-Type: application/json" \
  -d '{"provider":"openai_compatible","model":"MODEL","base_url":"https://api.openai.com/v1","api_key":"YOUR_KEY","cost_per_1k":0}'
```
المفتاح لا يرجع أبدًا في أي رد. `cost_per_1k` سعر تقريبي لكل 1000 توكن يضبطه المالك لحساب التكلفة التقديرية.

## API
- `GET /health` — عام.
- كل `/api/*` بمصادقة Bearer؛ بلا توكن مضبوط على الخادم: 503، وبتوكن غلط: 401.
- `POST /api/chat {message, image_base64?, image_mime?, file_name?, file_text?}`
- `GET /api/status`، `GET /api/tools`
- `GET /api/tasks`، `POST /api/tasks/{id}/stop|resume`
- `GET|POST /api/memory`، `PUT|DELETE /api/memory/{id}`، `GET /api/memory/export`، `POST /api/memory/import`
- `GET /api/logs`، `GET /api/learning`
- `GET|POST|DELETE /api/provider/config`، `GET /api/usage`
- `GET /api/approvals`، `POST /api/approvals/{id}/decision {decision}`
- `POST /api/agent/stop|start`

## إضافة أداة
اكتب دالة تستقبل `args` وترجع نصًا أو ترفع `ToolError`، وسجّلها في `TOOLS` و`TOOL_STATUS` في `server.py`. الأدوات غير المسجلة تُرفض حتى لو طلبها نموذج الذكاء.

## النسخ الاحتياطي
انسخ `data/agent.db` ومجلد `sandbox/` بانتظام، وصدّر الذاكرة من `GET /api/memory/export`. استرجاع الذاكرة من `POST /api/memory/import`.

## اشتراكات وتكاليف (عوامل لا أرقام)
استضافة خادم وقرص ونسخ احتياطي، استخدام مزود الذكاء حسب التوكنات، وأي خدمة بحث/متصفح/إشعارات دفع تختار ربطها. لا شراء تلقائي من الوكيل.

## حدود صادقة
- بلا مزود مضبوط، الفهم مخطط قواعد محدود وليس ذكاءً عامًا.
- بحث الويب العام بلا مفتاح محدود النتائج وقد يتغير أو يُحجب؛ الخطأ يظهر كما هو.
- متصفح آلي وحسابات فيسبوك/Google وغيرها غير مربوطة؛ تحتاج ربطًا رسميًا وصلاحيات مالك الحساب، ولا يُدّعى التحكم فيها.
- إشعارات الدفع للهاتف تحتاج FCM؛ الحالي تسجيل إشعارات داخل النظام.
- اختبار مزود حقيقي يحتاج مفتاح المالك واشتراكه؛ الاختبارات هنا استخدمت مزودًا وهميًا محليًا.

## Brain upgrade
- Thinking core: plan, act, verify, replan for non-trivial requests.
- `POST /api/browser/step`: the client sends a snapshot (page, headings, buttons, images, forms, popups, elements) and the result of its last action; the server verifies it and returns the next action, `needs_approval`, `needs_user`, `done` or `stopped`.
- `GET /api/notifications?since=`: finished background tasks.
- Video: asks for duration/format/voice/style first, then renders scenes with espeak-ng voice and music (needs ffmpeg and espeak-ng; both in the Dockerfile).
See docs/TESTS.md.
