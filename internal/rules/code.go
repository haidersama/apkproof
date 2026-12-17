package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/haidersama/apkproof/internal/model"
)

// libraryPrefixes are class-name prefixes whose TrustManager/HostnameVerifier
// implementations are well known and not worth flagging.
var libraryPrefixes = []string{
	"Lokhttp3/", "Lcom/squareup/", "Lorg/conscrypt/", "Lcom/google/", "Lcom/android/", "Landroidx/",
	"Lio/grpc/", "Lio/netty/", "Lorg/bouncycastle/", "Lcom/amazonaws/", "Lcom/facebook/", "Lorg/apache/",
	"Lcom/fasterxml/", "Lcom/bumptech/", "Lkotlinx/", "Lkotlin/", "Lretrofit2/", "Lcom/unity3d/",
}

func isLibraryClass(desc string) bool {
	for _, p := range libraryPrefixes {
		if strings.HasPrefix(desc, p) {
			return true
		}
	}
	return false
}

// renamedClass reports whether a class descriptor looks renamed by R8 or
// ProGuard: a simple name (ignoring inner-class suffixes) of one to three
// lowercase letters or digits, such as Lni4; or La/b/c;.
func renamedClass(desc string) bool {
	d := strings.TrimSuffix(strings.TrimPrefix(desc, "L"), ";")
	if i := strings.LastIndexByte(d, '/'); i >= 0 {
		d = d[i+1:]
	}
	if i := strings.IndexByte(d, '$'); i >= 0 {
		d = d[:i]
	}
	if d == "" || len(d) > 3 {
		return false
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// Thresholds for calling a whole app obfuscated.
const (
	obfuscationMinClasses = 20
	obfuscationMinPercent = 25
)

// obfuscation returns the percentage of classes whose names look renamed and
// whether that is enough to call the app obfuscated. When it is, class-name
// prefixes can no longer tell app code from library code.
func (c *ctx) obfuscation() (percent int, obfuscated bool) {
	var total, renamed int
	for _, d := range c.a.Dex {
		for _, cl := range d.Classes {
			total++
			if renamedClass(cl.Name) {
				renamed++
			}
		}
	}
	if total == 0 {
		return 0, false
	}
	percent = renamed * 100 / total
	return percent, total >= obfuscationMinClasses && percent >= obfuscationMinPercent
}

func pretty(desc string) string {
	d := strings.TrimSuffix(strings.TrimPrefix(desc, "L"), ";")
	return strings.ReplaceAll(d, "/", ".")
}

func (c *ctx) codeRules() {
	if len(c.a.Dex) == 0 {
		return
	}
	tsdk := c.a.Manifest.TargetSDK

	// WebView.
	if c.hasMethod("Landroid/webkit/WebView;->addJavascriptInterface") {
		ev := []string{"WebView.addJavascriptInterface is called"}
		if c.hasMethod("Landroid/webkit/WebSettings;->setJavaScriptEnabled") {
			ev = append(ev, "WebSettings.setJavaScriptEnabled is also called")
		}
		f := c.add("APX-C003", model.ConfMedium, ev...)
		if tsdk > 0 && tsdk < 17 {
			f.Severity = model.High
			f.Evidence = append(f.Evidence, "targetSdkVersion < 17: every public method is reachable from JavaScript (CVE-2012-6636)")
		}
	}
	var fileAccess []string
	for _, m := range []string{"setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs"} {
		if c.hasMethod("Landroid/webkit/WebSettings;->" + m) {
			fileAccess = append(fileAccess, "WebSettings."+m+" is called")
		}
	}
	if len(fileAccess) > 0 {
		c.add("APX-C004", model.ConfLow, fileAccess...)
	}
	if c.hasMethod("Landroid/webkit/WebView;->setWebContentsDebuggingEnabled") {
		c.add("APX-C012", model.ConfLow, "WebView.setWebContentsDebuggingEnabled is called")
	}

	c.cryptoRules()
	c.tlsRules()

	// Command execution and dynamic code loading.
	var exec []string
	for _, m := range []string{
		"Ljava/lang/Runtime;->exec",
		"Ljava/lang/ProcessBuilder;->start",
		"Ldalvik/system/DexClassLoader;-><init>",
		"Ldalvik/system/InMemoryDexClassLoader;-><init>",
		"Ldalvik/system/PathClassLoader;-><init>",
	} {
		if c.hasMethod(m) {
			exec = append(exec, strings.ReplaceAll(strings.TrimPrefix(m, "L"), "/", ".")+" is referenced")
		}
	}
	if len(exec) > 0 {
		c.add("APX-C007", model.ConfLow, exec...)
	}

	// SQL.
	var sql []string
	for _, m := range []string{"rawQuery", "execSQL", "rawQueryWithFactory"} {
		if c.hasMethod("Landroid/database/sqlite/SQLiteDatabase;->" + m) {
			sql = append(sql, "SQLiteDatabase."+m+" is called")
		}
	}
	if len(sql) > 0 {
		c.add("APX-C008", model.ConfLow, sql...)
	}

	// Logging.
	var logs []string
	for _, lvl := range []string{"v", "d", "i", "w", "e"} {
		if c.hasMethod("Landroid/util/Log;->" + lvl) {
			logs = append(logs, "android.util.Log."+lvl)
		}
	}
	if len(logs) > 0 {
		f := c.add("APX-C009", model.ConfMedium, strings.Join(logs, ", ")+" referenced")
		f.Target = &model.Target{Kind: "app", Name: c.a.Manifest.Package}
	}

	// External storage.
	var ext []string
	for _, m := range []string{
		"Landroid/os/Environment;->getExternalStorageDirectory",
		"Landroid/os/Environment;->getExternalStoragePublicDirectory",
	} {
		if c.hasMethod(m) {
			ext = append(ext, strings.ReplaceAll(strings.TrimPrefix(m, "L"), "/", ".")+" is referenced")
		}
	}
	if len(ext) > 0 {
		c.add("APX-C010", model.ConfMedium, ext...)
	}
}

func (c *ctx) cryptoRules() {
	var strong, weakHash []string
	if c.hasMethod("Ljavax/crypto/Cipher;->getInstance") {
		for _, s := range []string{
			"AES/ECB/NoPadding", "AES/ECB/PKCS5Padding", "AES/ECB/PKCS7Padding",
			"DES", "DES/ECB/PKCS5Padding", "DES/CBC/PKCS5Padding", "DESede", "DESede/CBC/PKCS5Padding",
			"RC4", "ARC4", "RSA/ECB/NoPadding",
		} {
			if c.hasString(s) {
				strong = append(strong, fmt.Sprintf("Cipher.getInstance with %q", s))
			}
		}
	}
	if c.hasMethod("Ljava/security/MessageDigest;->getInstance") {
		for _, s := range []string{"MD5", "MD2", "SHA-1", "SHA1"} {
			if c.hasString(s) {
				weakHash = append(weakHash, fmt.Sprintf("MessageDigest.getInstance with %q", s))
			}
		}
	}
	if c.hasMethod("Ljava/security/SecureRandom;->setSeed") {
		strong = append(strong, "SecureRandom.setSeed is called (may make output predictable)")
	}
	if len(strong) == 0 && len(weakHash) == 0 {
		return
	}
	ev := append(append([]string{}, strong...), weakHash...)
	conf := model.ConfMedium
	f := c.add("APX-C005", conf, ev...)
	if len(strong) == 0 {
		f.Severity = model.Low
		f.Confidence = model.ConfLow
	}
}

func (c *ctx) tlsRules() {
	var ev []string
	conf := model.ConfLow
	sev := model.Medium

	if c.hasField("Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER") {
		ev = append(ev, "ALLOW_ALL_HOSTNAME_VERIFIER is used")
		conf, sev = model.ConfHigh, model.High
	}
	if c.hasMethod("Landroid/webkit/SslErrorHandler;->proceed") {
		ev = append(ev, "SslErrorHandler.proceed is called (check that it is not unconditional)")
		if conf == model.ConfLow {
			conf = model.ConfMedium
		}
	}
	// A validator in a renamed class of an obfuscated app may be library
	// code (R8 renames OkHttp's OkHostnameVerifier to names like ni4), so the
	// prefix allowlist cannot clear it. Such hits are reported, but they do
	// not raise confidence or severity on their own.
	percent, obfuscated := c.obfuscation()
	strongSignal := len(ev) > 0
	var custom []string
	onlyRenamed := true
	for _, d := range c.a.Dex {
		for _, cl := range d.Classes {
			if isLibraryClass(cl.Name) {
				continue
			}
			for _, i := range cl.Interfaces {
				if i == "Ljavax/net/ssl/X509TrustManager;" || i == "Ljavax/net/ssl/HostnameVerifier;" || i == "Ljavax/net/ssl/X509ExtendedTrustManager;" {
					e := fmt.Sprintf("%s implements %s", pretty(cl.Name), pretty(i))
					if obfuscated && renamedClass(cl.Name) {
						e += " (obfuscated name: may be library code, such as OkHttp's hostname verifier)"
					} else {
						onlyRenamed = false
					}
					custom = append(custom, e)
				}
			}
		}
	}
	sort.Strings(custom)
	if len(custom) > 0 {
		ev = append(ev, custom...)
		if obfuscated && onlyRenamed && !strongSignal {
			ev = append(ev, fmt.Sprintf("%d%% of class names are obfuscated, so app code cannot be told apart from library code by name; "+
				"read these classes before treating this as a bypass (a real bypass returns true or has an empty body)", percent))
			sev = model.Low
		} else if c.hasMethod("Ljavax/net/ssl/HttpsURLConnection;->setDefaultHostnameVerifier") ||
			c.hasMethod("Ljavax/net/ssl/HttpsURLConnection;->setDefaultSSLSocketFactory") ||
			c.hasMethod("Ljavax/net/ssl/SSLContext;->init") {
			ev = append(ev, "custom validators are installed through SSLContext/HttpsURLConnection")
			if conf == model.ConfLow {
				conf = model.ConfMedium
			}
		}
	}
	if len(ev) == 0 {
		return
	}
	f := c.add("APX-C006", conf, ev...)
	f.Severity = sev
}
