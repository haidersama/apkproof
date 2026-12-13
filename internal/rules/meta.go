// Package rules holds the static checks and the rule catalogue.
package rules

import (
	"sort"

	"github.com/haidersama/apkproof/internal/model"
)

// Meta describes one rule in both languages.
type Meta struct {
	ID            string
	Severity      model.Severity
	Category      string // OWASP MASVS group
	CWE           string
	Verifiable    bool // a live device check exists for this rule
	Title         string
	Description   string
	Remediation   string
	TitleAR       string
	DescriptionAR string
	RemediationAR string
}

var catalogue = map[string]Meta{}

func init() {
	for _, m := range metaList {
		catalogue[m.ID] = m
	}
}

// Lookup returns the metadata for a rule ID.
func Lookup(id string) (Meta, bool) {
	m, ok := catalogue[id]
	return m, ok
}

// All returns every rule sorted by ID.
func All() []Meta {
	out := make([]Meta, 0, len(metaList))
	out = append(out, metaList...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var metaList = []Meta{
	{
		ID: "APX-M001", Severity: model.High, Category: "MASVS-RESILIENCE", CWE: "CWE-489", Verifiable: true,
		Title:         "Application is debuggable",
		Description:   "android:debuggable=\"true\" lets anyone attach a debugger and read the app's private data with run-as.",
		Remediation:   "Remove android:debuggable from release builds and let the build tooling set it.",
		TitleAR:       "التطبيق قابل للتنقيح (debuggable)",
		DescriptionAR: "الخاصية android:debuggable=\"true\" تسمح لأي شخص بربط مصحّح أخطاء وقراءة بيانات التطبيق الخاصة عبر run-as.",
		RemediationAR: "أزل android:debuggable من نسخة الإصدار (release) ودع أدوات البناء تضبطها.",
	},
	{
		ID: "APX-M002", Severity: model.Medium, Category: "MASVS-STORAGE", CWE: "CWE-530", Verifiable: true,
		Title:         "Application data can be backed up",
		Description:   "allowBackup is enabled (or defaulted), so app data can be extracted with adb backup or cloud backup.",
		Remediation:   "Set android:allowBackup=\"false\", or declare android:dataExtractionRules / fullBackupContent that exclude sensitive files.",
		TitleAR:       "بيانات التطبيق قابلة للنسخ الاحتياطي",
		DescriptionAR: "الخاصية allowBackup مفعّلة (أو افتراضية)، لذلك يمكن استخراج بيانات التطبيق عبر adb backup أو النسخ السحابي.",
		RemediationAR: "اضبط android:allowBackup=\"false\" أو عرّف dataExtractionRules / fullBackupContent لاستثناء الملفات الحساسة.",
	},
	{
		ID: "APX-M003", Severity: model.Medium, Category: "MASVS-NETWORK", CWE: "CWE-319",
		Title:         "Cleartext (HTTP) traffic is allowed",
		Description:   "The manifest permits unencrypted network traffic, which exposes data to anyone on the network path.",
		Remediation:   "Set android:usesCleartextTraffic=\"false\" and use HTTPS everywhere; raise targetSdkVersion to 28 or higher.",
		TitleAR:       "حركة المرور غير المشفّرة (HTTP) مسموحة",
		DescriptionAR: "ملف manifest يسمح بحركة شبكة غير مشفّرة، مما يعرّض البيانات لأي طرف على مسار الشبكة.",
		RemediationAR: "اضبط android:usesCleartextTraffic=\"false\" واستخدم HTTPS في كل مكان، وارفع targetSdkVersion إلى 28 أو أعلى.",
	},
	{
		ID: "APX-M004", Severity: model.Medium, Category: "MASVS-PLATFORM", CWE: "CWE-926", Verifiable: true,
		Title:         "Exported component reachable by other apps",
		Description:   "The component is exported without a signature-level permission, so any app on the device can start it.",
		Remediation:   "Set android:exported=\"false\" unless the component must be public, or protect it with a signature-level permission and validate every incoming Intent.",
		TitleAR:       "مكوّن مُصدَّر يمكن لتطبيقات أخرى الوصول إليه",
		DescriptionAR: "المكوّن مُصدَّر بدون صلاحية بمستوى signature، لذلك يستطيع أي تطبيق على الجهاز تشغيله.",
		RemediationAR: "اضبط android:exported=\"false\" ما لم يكن المكوّن عامًا بالفعل، أو احمِه بصلاحية من نوع signature وتحقق من كل Intent وارد.",
	},
	{
		ID: "APX-M005", Severity: model.High, Category: "MASVS-PLATFORM", CWE: "CWE-926", Verifiable: true,
		Title:         "Exported content provider without permission",
		Description:   "Any app can query this provider, which often exposes databases or files.",
		Remediation:   "Set android:exported=\"false\", or require readPermission/writePermission with signature protection and use path-permissions.",
		TitleAR:       "ContentProvider مُصدَّر بدون صلاحية",
		DescriptionAR: "يستطيع أي تطبيق الاستعلام من هذا الـ provider، وغالبًا ما يكشف قواعد بيانات أو ملفات.",
		RemediationAR: "اضبط android:exported=\"false\" أو اشترط readPermission/writePermission بمستوى signature واستخدم path-permissions.",
	},
	{
		ID: "APX-M006", Severity: model.Medium, Category: "MASVS-PLATFORM", CWE: "CWE-266",
		Title:         "Content provider grants URI permissions broadly",
		Description:   "grantUriPermissions=\"true\" lets the provider hand out access to any of its URIs when asked.",
		Remediation:   "Grant only specific paths with <grant-uri-permission> and keep grantUriPermissions=\"false\" otherwise.",
		TitleAR:       "الـ provider يمنح صلاحيات URI بشكل واسع",
		DescriptionAR: "الخاصية grantUriPermissions=\"true\" تسمح للـ provider بمنح الوصول إلى أي من مساراته عند الطلب.",
		RemediationAR: "امنح مسارات محددة فقط عبر <grant-uri-permission> وأبقِ grantUriPermissions=\"false\" في غير ذلك.",
	},
	{
		ID: "APX-M007", Severity: model.High, Category: "MASVS-RESILIENCE", CWE: "CWE-489",
		Title:         "Application is marked testOnly",
		Description:   "Test-only builds are not meant for distribution and are installable only with special flags.",
		Remediation:   "Build a proper release variant without android:testOnly.",
		TitleAR:       "التطبيق مُعلَّم بـ testOnly",
		DescriptionAR: "نسخ testOnly ليست مخصّصة للتوزيع ولا تُثبَّت إلا بخيارات خاصة.",
		RemediationAR: "ابنِ نسخة إصدار صحيحة بدون android:testOnly.",
	},
	{
		ID: "APX-M008", Severity: model.Low, Category: "MASVS-CODE", CWE: "CWE-1104",
		Title:         "Outdated target SDK",
		Description:   "Apps targeting old API levels opt out of newer platform security defaults (cleartext, user CAs, exported rules, scoped storage).",
		Remediation:   "Raise targetSdkVersion to the current Google Play requirement and test the behaviour changes.",
		TitleAR:       "إصدار targetSdk قديم",
		DescriptionAR: "التطبيقات التي تستهدف مستويات API قديمة تتخطى الإعدادات الأمنية الحديثة للنظام (التشفير، شهادات المستخدم، التصدير، التخزين المحصور).",
		RemediationAR: "ارفع targetSdkVersion إلى متطلب Google Play الحالي واختبر تغييرات السلوك.",
	},
	{
		ID: "APX-M009", Severity: model.Low, Category: "MASVS-CODE", CWE: "CWE-1104",
		Title:         "Very low minimum SDK",
		Description:   "Supporting very old Android versions keeps the app running on devices with unpatched, publicly known vulnerabilities.",
		Remediation:   "Raise minSdkVersion to at least 24 unless a business reason says otherwise.",
		TitleAR:       "الحد الأدنى لإصدار SDK منخفض جدًا",
		DescriptionAR: "دعم إصدارات أندرويد قديمة جدًا يُبقي التطبيق يعمل على أجهزة بثغرات معروفة وغير مُرقّعة.",
		RemediationAR: "ارفع minSdkVersion إلى 24 على الأقل ما لم يوجد مبرر تجاري.",
	},
	{
		ID: "APX-M010", Severity: model.Low, Category: "MASVS-PLATFORM", CWE: "CWE-939",
		Title:         "Deep link without verification",
		Description:   "Custom-scheme links can be claimed by any app, and http(s) links without autoVerify can be intercepted.",
		Remediation:   "Use verified Android App Links (autoVerify plus assetlinks.json) and never trust data arriving through a deep link.",
		TitleAR:       "رابط عميق (Deep Link) بدون تحقق",
		DescriptionAR: "يمكن لأي تطبيق تسجيل نفس الـ scheme المخصّص، كما يمكن اعتراض روابط http(s) بدون autoVerify.",
		RemediationAR: "استخدم Android App Links الموثّقة (autoVerify مع assetlinks.json) ولا تثق أبدًا بالبيانات الواردة عبر الرابط العميق.",
	},
	{
		ID: "APX-M011", Severity: model.Info, Category: "MASVS-PRIVACY", CWE: "CWE-250",
		Title:         "Sensitive permissions requested",
		Description:   "The app requests permissions that expose personal data or powerful capabilities.",
		Remediation:   "Remove permissions the app does not need and request the rest at the moment of use.",
		TitleAR:       "طلب صلاحيات حساسة",
		DescriptionAR: "يطلب التطبيق صلاحيات تكشف بيانات شخصية أو قدرات قوية.",
		RemediationAR: "احذف الصلاحيات غير اللازمة واطلب الباقي عند الحاجة الفعلية فقط.",
	},
	{
		ID: "APX-M012", Severity: model.Medium, Category: "MASVS-NETWORK", CWE: "CWE-295",
		Title:         "Weak network security configuration",
		Description:   "network_security_config.xml allows cleartext traffic or trusts user-installed certificate authorities, which makes interception easy.",
		Remediation:   "Disallow cleartext, trust only system CAs in release builds (keep user CAs inside <debug-overrides>) and pin certificates for critical hosts.",
		TitleAR:       "إعدادات أمان الشبكة ضعيفة",
		DescriptionAR: "ملف network_security_config.xml يسمح بحركة غير مشفّرة أو يثق بشهادات المستخدم، مما يسهّل اعتراض الاتصال.",
		RemediationAR: "امنع الحركة غير المشفّرة، وثق بشهادات النظام فقط في نسخة الإصدار (وضع شهادات المستخدم داخل <debug-overrides>)، وثبّت الشهادات للمضيفين المهمين.",
	},
	{
		ID: "APX-S001", Severity: model.High, Category: "MASVS-RESILIENCE", CWE: "CWE-321",
		Title:         "Signed with a debug or publicly known test certificate",
		Description:   "Anyone can sign a modified build with the Android debug key or the public AOSP test key, so the app's identity cannot be trusted.",
		Remediation:   "Sign release builds with a private release key stored securely (Play App Signing recommended).",
		TitleAR:       "موقّع بشهادة تنقيح أو اختبار معروفة للعامة",
		DescriptionAR: "يمكن لأي شخص توقيع نسخة معدّلة بمفتاح التنقيح الخاص بأندرويد أو بمفتاح AOSP العام، لذلك لا يمكن الوثوق بهوية التطبيق.",
		RemediationAR: "وقّع نسخ الإصدار بمفتاح إصدار خاص ومحمي (يُنصح بـ Play App Signing).",
	},
	{
		ID: "APX-S002", Severity: model.Medium, Category: "MASVS-RESILIENCE", CWE: "CWE-347",
		Title:         "Only v1 (JAR) signature: Janus risk",
		Description:   "APKs signed only with the v1 scheme can be tampered with on Android 5.0 to 8.0 (CVE-2017-13156, Janus) while keeping a valid signature.",
		Remediation:   "Sign with APK Signature Scheme v2 or later (apksigner) and raise minSdkVersion to 26 or higher where possible.",
		TitleAR:       "توقيع v1 فقط: خطر Janus",
		DescriptionAR: "يمكن العبث بملفات APK الموقّعة بـ v1 فقط على أندرويد 5.0 إلى 8.0 (CVE-2017-13156) مع بقاء التوقيع صالحًا.",
		RemediationAR: "وقّع باستخدام APK Signature Scheme v2 أو أحدث (apksigner) وارفع minSdkVersion إلى 26 أو أعلى إن أمكن.",
	},
	{
		ID: "APX-S003", Severity: model.Medium, Category: "MASVS-RESILIENCE", CWE: "CWE-326",
		Title:         "Weak or expired signing certificate",
		Description:   "The signing certificate uses a weak hash or key size, or has expired.",
		Remediation:   "Use an RSA 2048+ or EC key with a SHA-256 signature and a validity period beyond the app's lifetime.",
		TitleAR:       "شهادة التوقيع ضعيفة أو منتهية",
		DescriptionAR: "تستخدم شهادة التوقيع خوارزمية تجزئة أو حجم مفتاح ضعيفًا، أو انتهت صلاحيتها.",
		RemediationAR: "استخدم مفتاح RSA بحجم 2048+ أو EC مع توقيع SHA-256 وفترة صلاحية تتجاوز عمر التطبيق.",
	},
	{
		ID: "APX-S004", Severity: model.High, Category: "MASVS-RESILIENCE", CWE: "CWE-347",
		Title:         "Package is not signed",
		Description:   "No v1, v2 or v3 signature was found. Android will refuse to install it and nothing proves who built it.",
		Remediation:   "Sign the package with apksigner before distribution.",
		TitleAR:       "الحزمة غير موقّعة",
		DescriptionAR: "لم يُعثر على أي توقيع v1 أو v2 أو v3. سيرفض أندرويد تثبيتها ولا شيء يثبت من بناها.",
		RemediationAR: "وقّع الحزمة باستخدام apksigner قبل التوزيع.",
	},
	{
		ID: "APX-C001", Severity: model.High, Category: "MASVS-STORAGE", CWE: "CWE-798",
		Title:         "Hardcoded secrets in the package",
		Description:   "Credentials or keys are embedded in code or resources. Anyone can extract them from the APK.",
		Remediation:   "Remove the secrets and rotate them. Keep secrets on a server and issue short-lived tokens to the app.",
		TitleAR:       "أسرار مضمّنة داخل الحزمة",
		DescriptionAR: "توجد بيانات اعتماد أو مفاتيح مضمّنة في الكود أو الموارد، ويمكن لأي شخص استخراجها من APK.",
		RemediationAR: "احذف الأسرار وبدّلها فورًا. احتفظ بالأسرار على الخادم وأصدر للتطبيق رموزًا قصيرة العمر.",
	},
	{
		ID: "APX-C002", Severity: model.Low, Category: "MASVS-NETWORK", CWE: "CWE-319",
		Title:         "Cleartext http:// URLs in code",
		Description:   "The app references http:// endpoints, so requests to them travel unencrypted.",
		Remediation:   "Switch every endpoint to https:// and enforce it with the network security configuration.",
		TitleAR:       "روابط http:// غير مشفّرة في الكود",
		DescriptionAR: "يشير التطبيق إلى نقاط اتصال http://، لذلك تنتقل الطلبات إليها دون تشفير.",
		RemediationAR: "حوّل كل نقاط الاتصال إلى https:// وافرضها عبر network security configuration.",
	},
	{
		ID: "APX-C003", Severity: model.Medium, Category: "MASVS-PLATFORM", CWE: "CWE-749",
		Title:         "WebView exposes a JavaScript bridge",
		Description:   "addJavascriptInterface lets web content call into app code. Untrusted pages can abuse it.",
		Remediation:   "Load only trusted HTTPS content, annotate bridge methods with @JavascriptInterface only where needed, or use WebMessagePort instead.",
		TitleAR:       "WebView يكشف جسر JavaScript",
		DescriptionAR: "تسمح addJavascriptInterface لمحتوى الويب باستدعاء كود التطبيق، ويمكن لصفحات غير موثوقة إساءة استخدامها.",
		RemediationAR: "حمّل محتوى HTTPS موثوقًا فقط، واستخدم @JavascriptInterface حيث يلزم، أو استبدلها بـ WebMessagePort.",
	},
	{
		ID: "APX-C004", Severity: model.Medium, Category: "MASVS-PLATFORM", CWE: "CWE-200",
		Title:         "WebView file access settings referenced",
		Description:   "The code configures file-URL access in WebView. If enabled, a malicious page can read local files.",
		Remediation:   "Keep setAllowFileAccessFromFileURLs and setAllowUniversalAccessFromFileURLs disabled and avoid file:// content.",
		TitleAR:       "إعدادات الوصول للملفات في WebView",
		DescriptionAR: "يضبط الكود إعدادات الوصول إلى ملفات file:// في WebView. إن كانت مفعّلة فقد تقرأ صفحة خبيثة ملفات محلية.",
		RemediationAR: "أبقِ setAllowFileAccessFromFileURLs و setAllowUniversalAccessFromFileURLs معطّلتين وتجنب محتوى file://.",
	},
	{
		ID: "APX-C005", Severity: model.Medium, Category: "MASVS-CRYPTO", CWE: "CWE-327",
		Title:         "Weak cryptographic algorithms",
		Description:   "The code selects ECB mode, DES/3DES, RC4 or broken hashes (MD5, SHA-1).",
		Remediation:   "Use AES-GCM (or ChaCha20-Poly1305) with random nonces, SHA-256 or better, and a password KDF such as PBKDF2/Argon2 for passwords.",
		TitleAR:       "خوارزميات تشفير ضعيفة",
		DescriptionAR: "يختار الكود وضع ECB أو DES/3DES أو RC4 أو دوال تجزئة مكسورة (MD5, SHA-1).",
		RemediationAR: "استخدم AES-GCM (أو ChaCha20-Poly1305) مع nonce عشوائي، وSHA-256 أو أقوى، وPBKDF2/Argon2 لكلمات المرور.",
	},
	{
		ID: "APX-C006", Severity: model.Medium, Category: "MASVS-NETWORK", CWE: "CWE-295",
		Title:         "Possible TLS validation bypass",
		Description:   "Custom TrustManager/HostnameVerifier classes or SSL-error overrides are a common way of accepting any certificate.",
		Remediation:   "Remove custom certificate validation. If pinning is needed, use the network security configuration pin-set.",
		TitleAR:       "احتمال تجاوز التحقق من TLS",
		DescriptionAR: "فئات TrustManager/HostnameVerifier مخصّصة أو تجاوز أخطاء SSL هي طريقة شائعة لقبول أي شهادة.",
		RemediationAR: "احذف التحقق المخصّص من الشهادات. وإن لزم التثبيت فاستخدم pin-set في network security configuration.",
	},
	{
		ID: "APX-C007", Severity: model.Low, Category: "MASVS-CODE", CWE: "CWE-94",
		Title:         "Command execution or dynamic code loading",
		Description:   "The app runs shell commands or loads code at runtime. Attacker-influenced input here leads to code execution.",
		Remediation:   "Avoid Runtime.exec and runtime code loading; if unavoidable, validate inputs and load code only from the app's private, verified storage.",
		TitleAR:       "تنفيذ أوامر أو تحميل كود ديناميكي",
		DescriptionAR: "ينفّذ التطبيق أوامر نظام أو يحمّل كودًا وقت التشغيل، وأي مدخل يتحكم به المهاجم هنا قد يؤدي لتنفيذ كود.",
		RemediationAR: "تجنب Runtime.exec وتحميل الكود وقت التشغيل، وإن لزم فتحقق من المدخلات وحمّل الكود من تخزين التطبيق الخاص الموثّق فقط.",
	},
	{
		ID: "APX-C008", Severity: model.Low, Category: "MASVS-CODE", CWE: "CWE-89",
		Title:         "Raw SQL execution (injection candidates)",
		Description:   "rawQuery/execSQL are referenced. If they receive concatenated user input they allow SQL injection.",
		Remediation:   "Use parameterised queries (selectionArgs, SQLiteStatement) and never concatenate input into SQL.",
		TitleAR:       "تنفيذ SQL خام (مرشحات لحقن SQL)",
		DescriptionAR: "يتم استخدام rawQuery/execSQL. إن استقبلت مدخلات مدمجة نصيًا فهي تسمح بحقن SQL.",
		RemediationAR: "استخدم استعلامات مُعلّمة (selectionArgs, SQLiteStatement) ولا تدمج المدخلات داخل SQL أبدًا.",
	},
	{
		ID: "APX-C009", Severity: model.Low, Category: "MASVS-STORAGE", CWE: "CWE-532", Verifiable: true,
		Title:         "Application writes to the system log",
		Description:   "android.util.Log calls are present. Anything logged can be read by other tools on the device and by bug reports.",
		Remediation:   "Strip logging from release builds (R8 -assumenosideeffects) and never log credentials, tokens or personal data.",
		TitleAR:       "التطبيق يكتب في سجل النظام",
		DescriptionAR: "توجد استدعاءات android.util.Log. أي شيء يُسجَّل يمكن قراءته بأدوات أخرى وفي تقارير الأخطاء.",
		RemediationAR: "احذف التسجيل من نسخة الإصدار (R8) ولا تسجّل كلمات المرور أو الرموز أو البيانات الشخصية أبدًا.",
	},
	{
		ID: "APX-C010", Severity: model.Low, Category: "MASVS-STORAGE", CWE: "CWE-922",
		Title:         "Uses shared external storage",
		Description:   "Files on external storage can be read by other apps (depending on Android version) and by the user.",
		Remediation:   "Store sensitive files in internal storage or use scoped storage, and encrypt anything that must be shared.",
		TitleAR:       "استخدام التخزين الخارجي المشترك",
		DescriptionAR: "الملفات في التخزين الخارجي قد تقرؤها تطبيقات أخرى (حسب إصدار أندرويد) والمستخدم.",
		RemediationAR: "خزّن الملفات الحساسة في التخزين الداخلي أو استخدم Scoped Storage، وشفّر كل ما يجب مشاركته.",
	},
	{
		ID: "APX-C011", Severity: model.Info, Category: "MASVS-NETWORK", CWE: "CWE-306",
		Title:         "Firebase Realtime Database URL found",
		Description:   "A Firebase database URL is embedded. Misconfigured rules often leave such databases publicly readable.",
		Remediation:   "Verify the database rules deny unauthenticated reads and writes (manually test https://<name>.firebaseio.com/.json).",
		TitleAR:       "عُثر على رابط قاعدة بيانات Firebase",
		DescriptionAR: "رابط قاعدة بيانات Firebase مضمّن. كثيرًا ما تترك القواعد الخاطئة هذه القواعد مقروءة للعامة.",
		RemediationAR: "تأكد أن قواعد قاعدة البيانات ترفض القراءة والكتابة دون مصادقة (اختبر https://<name>.firebaseio.com/.json يدويًا).",
	},
	{
		ID: "APX-C012", Severity: model.Low, Category: "MASVS-PLATFORM", CWE: "CWE-489",
		Title:         "WebView remote debugging referenced",
		Description:   "setWebContentsDebuggingEnabled is called. If enabled in release builds, anyone with USB access can inspect web content.",
		Remediation:   "Enable WebView debugging only in debug builds.",
		TitleAR:       "تنقيح WebView عن بُعد",
		DescriptionAR: "يتم استدعاء setWebContentsDebuggingEnabled. إن كان مفعّلًا في نسخة الإصدار فيمكن لمن لديه وصول USB فحص محتوى الويب.",
		RemediationAR: "فعّل تنقيح WebView في نسخ debug فقط.",
	},
	{
		ID: "APX-N001", Severity: model.Low, Category: "MASVS-CODE", CWE: "CWE-693",
		Title:         "Native library missing exploit mitigations",
		Description:   "A shared library lacks a stack canary, has an executable stack or uses text relocations.",
		Remediation:   "Rebuild with -fstack-protector-strong, a non-executable stack and position-independent code.",
		TitleAR:       "مكتبة native بدون حمايات ضد الاستغلال",
		DescriptionAR: "تفتقر مكتبة مشتركة إلى stack canary أو لديها stack قابل للتنفيذ أو تستخدم text relocations.",
		RemediationAR: "أعد البناء مع -fstack-protector-strong وstack غير قابل للتنفيذ وكود مستقل عن الموقع (PIC).",
	},
	{
		ID: "APX-N002", Severity: model.Low, Category: "MASVS-CODE", CWE: "CWE-1104",
		Title:         "64-bit native libraries not 16 KiB aligned",
		Description:   "Android 15+ devices may use 16 KiB memory pages. Libraries aligned to 4 KiB fail to load there, and Google Play requires 16 KiB support.",
		Remediation:   "Rebuild native code with NDK r28+ (or -Wl,-z,max-page-size=16384) and re-align the APK.",
		TitleAR:       "مكتبات 64-بت غير محاذاة على 16 كيلوبايت",
		DescriptionAR: "قد تستخدم أجهزة أندرويد 15+ صفحات ذاكرة بحجم 16 كيلوبايت، والمكتبات المحاذاة على 4 كيلوبايت لا تعمل عليها، كما تشترط Google Play دعم 16 كيلوبايت.",
		RemediationAR: "أعد بناء الكود native باستخدام NDK r28+ (أو -Wl,-z,max-page-size=16384) وأعد محاذاة APK.",
	},
	{
		ID: "APX-D001", Severity: model.High, Category: "MASVS-STORAGE", CWE: "CWE-532",
		Title:         "Sensitive data written to logcat at runtime",
		Description:   "While the app ran on a device, secrets or credentials appeared in the system log.",
		Remediation:   "Remove the logging statements and strip logs from release builds.",
		TitleAR:       "بيانات حساسة تظهر في logcat وقت التشغيل",
		DescriptionAR: "أثناء تشغيل التطبيق على جهاز ظهرت أسرار أو بيانات اعتماد في سجل النظام.",
		RemediationAR: "احذف أوامر التسجيل وأزل السجلات من نسخة الإصدار.",
	},
	{
		ID: "APX-D002", Severity: model.Medium, Category: "MASVS-STORAGE", CWE: "CWE-312",
		Title:         "Sensitive data stored in plaintext app storage",
		Description:   "After running the app, preference files or databases contained credentials, tokens or keys in clear text.",
		Remediation:   "Encrypt sensitive values with the Android Keystore (EncryptedSharedPreferences, SQLCipher) or avoid storing them.",
		TitleAR:       "بيانات حساسة مخزّنة كنص صريح في تخزين التطبيق",
		DescriptionAR: "بعد تشغيل التطبيق احتوت ملفات التفضيلات أو قواعد البيانات على بيانات اعتماد أو رموز أو مفاتيح بنص صريح.",
		RemediationAR: "شفّر القيم الحساسة عبر Android Keystore (EncryptedSharedPreferences, SQLCipher) أو تجنب تخزينها.",
	},
}
