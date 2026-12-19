const CHECKS = [
  { key: "strict-transport-security", label: "Strict-Transport-Security (HSTS)", weight: 20,
    advice: "Add Strict-Transport-Security: max-age=63072000; includeSubDomains to force HTTPS." },
  { key: "content-security-policy", label: "Content-Security-Policy (CSP)", weight: 20,
    advice: "Add a Content-Security-Policy to restrict which scripts/styles/frames can load." },
  { key: "x-content-type-options", label: "X-Content-Type-Options", weight: 10,
    advice: "Add X-Content-Type-Options: nosniff to stop MIME-type sniffing." },
  { key: "x-frame-options", label: "X-Frame-Options", weight: 10,
    advice: "Add X-Frame-Options: DENY or a CSP frame-ancestors directive to prevent clickjacking." },
  { key: "referrer-policy", label: "Referrer-Policy", weight: 10,
    advice: "Add Referrer-Policy: strict-origin-when-cross-origin to limit referrer leakage." },
  { key: "permissions-policy", label: "Permissions-Policy", weight: 10,
    advice: "Add a Permissions-Policy to disable unused browser features such as camera and mic." },
];
const COOKIE_WEIGHT = 20;

export function analyzeHeaders(headersObj, setCookieValues) {
  var h = {};
  Object.keys(headersObj || {}).forEach(function (k) { h[k.toLowerCase()] = headersObj[k]; });
  var cookies = setCookieValues || [];

  var score = 100;
  var findings = CHECKS.map(function (check) {
    var present = !!(h[check.key] && String(h[check.key]).trim() !== "");
    if (!present) score -= check.weight;
    return {
      header: check.label,
      present: present,
      value: h[check.key] || "",
      advice: present ? null : check.advice,
    };
  });

  var cookieAdvice = checkCookies(cookies);
  if (cookieAdvice) score -= COOKIE_WEIGHT;
  findings.push({
    header: "Set-Cookie flags",
    present: cookieAdvice === null,
    value: cookies.join("; "),
    advice: cookieAdvice,
  });

  var serverHeader = h["server"] || "";
  var verboseServer = /\/\d/.test(serverHeader);

  score = Math.max(0, Math.min(100, score));
  var grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  return { score: score, grade: grade, findings: findings, server_header: serverHeader, verbose_server: verboseServer };
}

function checkCookies(cookies) {
  if (!cookies.length) return null;
  var problems = [];
  cookies.forEach(function (c) {
    var lower = c.toLowerCase();
    if (lower.indexOf("secure") === -1 && problems.indexOf("missing Secure") === -1) problems.push("missing Secure");
    if (lower.indexOf("httponly") === -1 && problems.indexOf("missing HttpOnly") === -1) problems.push("missing HttpOnly");
    if (lower.indexOf("samesite") === -1 && problems.indexOf("missing SameSite") === -1) problems.push("missing SameSite");
  });
  if (!problems.length) return null;
  problems.sort();
  return "Cookies found " + problems.join(", ") + ". Add these flags to protect session cookies.";
}

export function isPrivateHost(hostname) {
  var h = (hostname || "").toLowerCase();
  if (h === "localhost" || h === "0.0.0.0" || h === "::1" || h === "") return true;
  if (/^127\./.test(h)) return true;
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return true;
  if (/^169\.254\./.test(h)) return true;
  return false;
}

function jsonResponse(obj, status, extraHeaders) {
  return new Response(JSON.stringify(obj, null, 2), {
    status: status,
    headers: Object.assign({ "Content-Type": "application/json" }, extraHeaders),
  });
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: CORS_HEADERS });
    }

    var searchParams = new URL(request.url).searchParams;
    var rawTarget = searchParams.get("url");
    if (!rawTarget) {
      return jsonResponse({ error: "Missing url parameter" }, 400, CORS_HEADERS);
    }

    var target;
    try {
      target = new URL(/^https?:\/\//i.test(rawTarget) ? rawTarget : "https://" + rawTarget);
    } catch (e) {
      return jsonResponse({ error: "Invalid URL" }, 400, CORS_HEADERS);
    }
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      return jsonResponse({ error: "Only http and https URLs are allowed" }, 400, CORS_HEADERS);
    }
    if (isPrivateHost(target.hostname)) {
      return jsonResponse({ error: "Private and internal addresses are not allowed" }, 400, CORS_HEADERS);
    }

    var resp;
    try {
      resp = await fetch(target.toString(), { method: "GET", redirect: "follow" });
    } catch (e) {
      return jsonResponse({ error: "Could not reach target: " + e.message }, 502, CORS_HEADERS);
    }
    if (resp.body) resp.body.cancel().catch(function () {});

    var headers = {};
    for (var pair of resp.headers.entries()) headers[pair[0]] = pair[1];
    var cookies = typeof resp.headers.getSetCookie === "function"
      ? resp.headers.getSetCookie()
      : (resp.headers.get("set-cookie") ? [resp.headers.get("set-cookie")] : []);

    var report = analyzeHeaders(headers, cookies);
    return jsonResponse(Object.assign({ url: resp.url }, report), 200, CORS_HEADERS);
  },
};
