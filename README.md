# LoginWatch Lab | كشف محاولات تخمين كلمات المرور في سجلات الدخول

**الحسين علي أبو طالب — Alhussin Ali Abutalib**

مشروع تعليمي أُعد بمساعدة الذكاء الاصطناعي ضمن ملف أعمال في الأمن السيبراني والدعم الفني (SOC / Incident Response / IT Support). يقرأ سجل تسجيل دخول بصيغة CSV ويكشف ثلاثة أنماط مشبوهة، ثم يصدر تقرير HTML وJSON مربوطًا بتقنيات MITRE ATT&CK. جميع البيانات افتراضية، ولا يمثل المشروع جهة عمل أو خبرة إنتاجية.

![LoginWatch report](docs/report.png)

## المشكلة

محاولات الدخول الفاشلة المتكررة قد تكون خطأ مستخدم عاديًا، وقد تكون هجوم تخمين أو رشّ كلمات مرور. مراجعة السجل سطرًا بسطر بطيئة، والأهم هو ملاحظة **دخول ناجح بعد سلسلة فشل** لأنه قد يعني أن الحساب اختُرق.

## القواعد

| القاعدة | ما تكشفه | الخطورة | MITRE ATT&CK |
|---|---|---|---|
| `brute_force` | 5 محاولات فاشلة أو أكثر لنفس الحساب من نفس الـIP خلال 10 دقائق | medium | T1110.001 Password Guessing |
| `password_spray` | IP واحد يفشل على 4 حسابات مختلفة أو أكثر خلال 10 دقائق | high | T1110.003 Password Spraying |
| `success_after_failures` | دخول ناجح بعد 3 محاولات فاشلة أو أكثر لنفس الحساب (من أي IP) خلال 10 دقائق | high | T1110 → احتمال T1078 Valid Accounts |

جميع الحدود قابلة للتعديل: `--window`, `--brute`, `--spray-users`, `--prior-fail`. هذه حدود تعليمية غير معايرة على بيئة حقيقية.

## التشغيل (Python 3.10+، المكتبة القياسية فقط)

```sh
python loginwatch.py examples/auth_log.csv --out reports/demo
python -m unittest discover -s tests -v
```

افتح `reports/demo/report.html`. لا يحتاج إلى إنترنت أو API أو حساب أو صلاحيات مدير.

نتيجة المثال الافتراضي (21 حدثًا):

```
[HIGH  ] ALERT-001 password_spray: failed logins against 5 different accounts ... (ip 198.51.100.7)
[HIGH  ] ALERT-002 success_after_failures: successful login after 3 failures ... (ip 203.0.113.80)
[MEDIUM] ALERT-003 brute_force: 6 failed logins for one account from one IP ... (ip 203.0.113.50)
```

رموز الخروج: `0` لا توجد تنبيهات، `1` توجد تنبيهات وتم إنشاء التقارير، `2` خطأ في الإدخال أو الكتابة (لا تعتمد على تقارير قديمة).

## صيغة الإدخال

ملف CSV بترميز UTF-8 (يقبل BOM من Excel) بالأعمدة التالية بالترتيب:

```csv
timestamp,username,source_ip,result
2026-12-19T08:20:00,admin.lab,203.0.113.50,failure
```

- `timestamp`: ISO 8601 بدون منطقة زمنية، وبساعة واحدة موحدة لكل الملف.
- `username`: من 1 إلى 64 حرفًا من `A-Z a-z 0-9 . _ -` (تُحوّل لأحرف صغيرة).
- `source_ip`: عنوان IPv4 أو IPv6 صالح.
- `result`: `success` أو `failure`.

الحدود: 1 MB و10,000 حدث. أي سطر غير صالح يرفض الملف كاملًا ولا تصدر نتائج جزئية. العناوين في الأمثلة من نطاقات التوثيق (RFC 5737) وليست عناوين حقيقية.

## الحدود والخصوصية

- قواعد استدلالية (heuristics) وليست نظام SIEM أو EDR. قد تظهر إنذارات كاذبة (مستخدم نسي كلمة المرور، NAT يجمع عدة مستخدمين خلف IP واحد) وقد تفوت هجمات بطيئة أو موزعة على عناوين كثيرة.
- **غياب التنبيهات ليس دليلًا على الأمان**، وكل تنبيه يحتاج مراجعة بشرية والتواصل مع صاحب الحساب وفق سياسة الجهة.
- لا يحظر عناوين ولا يقفل حسابات ولا يتصل بأي نظام. التقرير يحتوي أسماء مستخدمين وعناوين IP، فلا تنشر تقارير من بيانات حقيقية، واستخدم بيانات مصرحًا بها فقط.
- يمكن تصدير سجلات حقيقية إلى هذه الصيغة (مثل Windows Event ID 4625/4624 أو `/var/log/auth.log`) لأغراض التعلم في بيئة مختبر خاصة بك فقط.

## ما يوضحه المشروع في مقابلة عمل

- قراءة سجلات المصادقة وفهم الفرق بين Brute Force وPassword Spraying.
- نافذة زمنية منزلقة (sliding window) لعدّ الأحداث.
- ربط التنبيهات بإطار MITRE ATT&CK وتحديد الأولوية.
- التحقق من المدخلات، رموز الخروج، الهروب من HTML، و13 اختبار وحدة.

## مراجع

- [MITRE ATT&CK T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft: Event 4625 An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [RFC 5737 IPv4 Documentation Addresses](https://www.rfc-editor.org/rfc/rfc5737)
