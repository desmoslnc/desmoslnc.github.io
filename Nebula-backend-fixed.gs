
const DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const CLOUDFLARE_WORKER = "https://math-divison-multiplication-addition-subtraction.roger-collins.workers.dev";
const MAX_RESPONSE_SIZE = 400000;
const MAX_REDIRECTS = 5;

function doGet(e) {
  const params = e && e.parameter ? e.parameter : {};

  if (params.resource === "1") {
    return handleResource(params);
  }

  const callback = String(params.callback || "");
  const input = String(params.url || "");

  if (callback && !/^[a-zA-Z_$][\w$]*$/.test(callback)) {
    return respond({ success: false, error: "Invalid callback." });
  }

  try {
    if (!input) throw new Error("Missing URL.");

    let current = validateURL(input);
    let response;

    for (let i = 0; i <= MAX_REDIRECTS; i++) {
      checkDNS(current.hostname);

      response = UrlFetchApp.fetch(
        CLOUDFLARE_WORKER + "/fetch?url=" +
        encodeURIComponent(current.href),
        {
          method: "get",
          followRedirects: false,
          muteHttpExceptions: true
        }
      );

      const status = response.getResponseCode();
      const headers = response.getAllHeaders();
      const location = headers.Location || headers.location;

      if ([301, 302, 303, 307, 308].includes(status)) {
        if (!location) throw new Error("Invalid redirect.");

        current = validateURL(
          resolveRedirect(String(location), current.href)
        );

        continue;
      }

      if (status < 200 || status >= 400) {
        throw new Error("Website returned HTTP " + status);
      }

      const contentType = String(
        headers["Content-Type"] ||
        headers["content-type"] || ""
      );

      if (!/text\/html|application\/xhtml\+xml/i.test(contentType)) {
        throw new Error("Expected an HTML document.");
      }

      const html = response.getContentText();

      if (html.length > MAX_RESPONSE_SIZE) {
        throw new Error("Website response is too large.");
      }

      return respond({
        success: true,
        url: current.href,
        title: getTitle(html),
        html: prepareHTML(html, current.href),
        status: status
      }, callback);
    }

    throw new Error("Too many redirects.");

  } catch (err) {
    return respond({
      success: false,
      error: err.message || "Request failed."
    }, callback);
  }
}


// Resource requests are served directly by the Cloudflare Worker.
function handleResource(params) {
  return respond({
    success: false,
    error: "Resources are served through the Cloudflare Worker."
  });
}


// Validate HTTPS addresses.
function validateURL(value) {
  value = String(value || "").trim();

  if (!/^https:\/\//i.test(value)) {
    throw new Error("Please enter a full HTTPS URL.");
  }

  const match = value.match(
    /^https:\/\/([^\/?#]+)([^?#]*)?(\?[^#]*)?(#.*)?$/i
  );

  if (!match) throw new Error("Invalid URL format.");

  const authority = match[1];

  if (authority.indexOf("@") !== -1) {
    throw new Error("URL credentials are not allowed.");
  }

  const hostMatch = authority.match(/^([a-z0-9.-]+)(?::443)?$/i);

  if (!hostMatch) throw new Error("Invalid hostname or port.");

  const hostname = hostMatch[1].toLowerCase();

  if (
    hostname.indexOf("..") !== -1 ||
    hostname.startsWith(".") ||
    hostname.endsWith(".")
  ) {
    throw new Error("Invalid hostname.");
  }

  return {
    href: value,
    hostname: hostname
  };
}


function resolveRedirect(location, baseURL) {
  location = String(location || "").trim();

  if (/^https:\/\//i.test(location)) return location;
  if (/^\/\//.test(location)) return "https:" + location;

  const base = baseURL.match(/^(https:\/\/[^\/?#]+)([^?#]*)/);

  if (!base) throw new Error("Invalid redirect address.");

  const origin = base[1];
  const basePath = base[2] || "/";

  if (location.startsWith("/")) return origin + location;
  if (location.startsWith("?")) return origin + basePath + location;
  if (location.startsWith("#")) return baseURL.split("#")[0] + location;

  const directory = basePath.substring(
    0,
    basePath.lastIndexOf("/") + 1
  );

  return origin + directory + location;
}


// Check DNS addresses for private or reserved IP ranges.
function checkDNS(domain) {
  ["A", "AAAA"].forEach(function(type) {
    const endpoint =
      DNS_ENDPOINT +
      "?name=" + encodeURIComponent(domain) +
      "&type=" + type;

    const response = UrlFetchApp.fetch(endpoint, {
      headers: { "Accept": "application/dns-json" },
      muteHttpExceptions: true
    });

    if (response.getResponseCode() !== 200) {
      throw new Error("DNS lookup failed.");
    }

    const data = JSON.parse(response.getContentText());

    if (data.Status !== 0) {
      throw new Error("DNS lookup returned an error.");
    }

    const expected = type === "A" ? 1 : 28;

    (data.Answer || []).forEach(function(record) {
      if (record.type !== expected) return;

      const ip = String(record.data).toLowerCase();

      if (
        ip === "::" ||
        ip === "::1" ||
        ip.startsWith("127.") ||
        ip.startsWith("10.") ||
        ip.startsWith("192.168.") ||
        ip.startsWith("169.254.") ||
        ip.startsWith("172.2") ||
        ip.startsWith("172.30.") ||
        ip.startsWith("172.31.") ||
        ip.startsWith("fc") ||
        ip.startsWith("fd") ||
        ip.startsWith("fe80:") ||
        ip.startsWith("::ffff:")
      ) {
        throw new Error("Private or reserved DNS address detected.");
      }
    });
  });
}


function getTitle(html) {
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);

  return match
    ? match[1].replace(/<[^>]*>/g, "").slice(0, 200)
    : "Nebula";
}


function escapeHTMLAttribute(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}


// Resolve relative URLs without relying on browser-only APIs.
function resolveResourceURL(value, pageURL) {
  value = String(value || "").trim();

  if (
    !value ||
    /^(data:|blob:|javascript:|mailto:|tel:|#)/i.test(value)
  ) {
    return "";
  }

  if (/^https:\/\//i.test(value)) {
    return value;
  }

  if (/^http:\/\//i.test(value)) {
    return "";
  }

  if (/^\/\//.test(value)) {
    return "https:" + value;
  }

  const base = pageURL.match(
    /^(https:\/\/[^\/?#]+)(\/[^?#]*)?/
  );

  if (!base) return "";

  const origin = base[1];
  const basePath = base[2] || "/";

  if (value.startsWith("?")) {
    return origin + basePath + value;
  }

  if (value.startsWith("/")) {
    return origin + normalizePath(value);
  }

  const directory = basePath.substring(
    0,
    basePath.lastIndexOf("/") + 1
  );

  const path = value.split(/[?#]/)[0];
  const suffix = value.substring(path.length);

  return origin + normalizePath(directory + path) + suffix;
}


function normalizePath(path) {
  const parts = path.split("/");
  const output = [];

  parts.forEach(function(part) {
    if (part === "" || part === ".") return;

    if (part === "..") {
      if (output.length) output.pop();
      return;
    }

    output.push(part);
  });

  return "/" + output.join("/");
}


// Build a resource URL pointing to Cloudflare.
function proxyResourceURL(value, pageURL) {
  const absolute = resolveResourceURL(value, pageURL);

  if (!absolute) return value;

  if (
    absolute.indexOf(CLOUDFLARE_WORKER + "/resource?") === 0
  ) {
    return absolute;
  }

  return CLOUDFLARE_WORKER +
    "/resource?url=" +
    encodeURIComponent(absolute);
}


// Rewrite CSS URLs without HTML escaping.
function rewriteCSSURLs(css, pageURL) {
  css = String(css || "");

  css = css.replace(
    /url\(\s*(?:(["'])(.*?)\1|([^)]*?))\s*\)/gi,
    function(match, quote, quotedURL, plainURL) {
      const original = quote ? quotedURL : String(plainURL || "").trim();
      const replacement = proxyResourceURL(original, pageURL);

      if (replacement === original) return match;

      return 'url("' + replacement + '")';
    }
  );

  css = css.replace(
    /@import\s+(["'])(.*?)\1/gi,
    function(match, quote, url) {
      const replacement = proxyResourceURL(url, pageURL);

      if (replacement === url) return match;

      return '@import "' + replacement + '"';
    }
  );

  return css;
}


// Rewrite quoted OR unquoted URL attributes inside an HTML tag.
function rewriteTagAttribute(tag, attribute, pageURL) {
  const expression = new RegExp(
    "(\\s" + attribute + "\\s*=\\s*)(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))",
    "i"
  );

  return tag.replace(
    expression,
    function(match, prefix, doubleQuoted, singleQuoted, unquoted) {
      const value =
        doubleQuoted !== undefined ? doubleQuoted :
        singleQuoted !== undefined ? singleQuoted :
        unquoted;

      const replacement = proxyResourceURL(value, pageURL);

      if (replacement === value) return match;

      return prefix + '"' +
        escapeHTMLAttribute(replacement) +
        '"';
    }
  );
}


// Rewrite srcset entries.
function rewriteSrcset(value, pageURL) {
  if (/^\s*data:/i.test(value)) return value;

  return value.split(",").map(function(candidate) {
    const trimmed = candidate.trim();
    if (!trimmed) return trimmed;

    const parts = trimmed.split(/\s+/);
    parts[0] = proxyResourceURL(parts[0], pageURL);

    return parts.join(" ");
  }).join(", ");
}


// Rewrite HTML resource references.
function rewriteHTMLAssets(html, pageURL) {

  // Common resource-bearing elements.
  html = html.replace(
    /<(img|script|source|video|audio|track|embed|input)\b[^>]*>/gi,
    function(tag) {
      tag = rewriteTagAttribute(tag, "src", pageURL);
      tag = rewriteTagAttribute(tag, "poster", pageURL);
      return tag;
    }
  );

  // Object data resources.
  html = html.replace(
    /<object\b[^>]*>/gi,
    function(tag) {
      return rewriteTagAttribute(tag, "data", pageURL);
    }
  );

  // Stylesheets, icons, preloads and manifests.
  html = html.replace(
    /<link\b[^>]*>/gi,
    function(tag) {
      const relMatch = tag.match(/\brel\s*=\s*["']([^"']*)["']/i);
      const rel = relMatch ? relMatch[1].toLowerCase() : "";

      if (
        /stylesheet|icon|preload|modulepreload|manifest|apple-touch-icon/i.test(rel)
      ) {
        tag = rewriteTagAttribute(tag, "href", pageURL);
      }

      return tag;
    }
  );

  // srcset.
  html = html.replace(
    /(\ssrcset\s*=\s*)(["'])(.*?)\2/gi,
    function(match, prefix, quote, value) {
      return prefix + quote +
        escapeHTMLAttribute(rewriteSrcset(value, pageURL)) +
        quote;
    }
  );

  // SVG image and use references.
  html = html.replace(
    /<(image|use)\b[^>]*>/gi,
    function(tag) {
      tag = rewriteTagAttribute(tag, "href", pageURL);
      tag = rewriteTagAttribute(tag, "xlink:href", pageURL);
      return tag;
    }
  );

  // Inline style attributes.
  html = html.replace(
    /(\sstyle\s*=\s*)(["'])([\s\S]*?)\2/gi,
    function(match, prefix, quote, css) {
      const rewritten = rewriteCSSURLs(css, pageURL);

      return prefix + quote +
        escapeHTMLAttribute(rewritten) +
        quote;
    }
  );

  // Style blocks.
  html = html.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style\s*>)/gi,
    function(match, opening, css, closing) {
      return opening +
        rewriteCSSURLs(css, pageURL) +
        closing;
    }
  );

  return html;
}


// Prepare the fetched HTML for display.
function prepareHTML(html, pageURL) {
  html = html.replace(/<base\b[^>]*>/gi, "");

  html = rewriteHTMLAssets(html, pageURL);

  const baseTag =
    '<base href="' + escapeHTMLAttribute(pageURL) + '">';

  const safePageURL = JSON.stringify(pageURL)
    .replace(/</g, "\\u003c");

  const navigationScript = `
<script>
(function() {
  "use strict";

  const PAGE_URL = ${safePageURL};

  function sendNavigation(rawURL) {
    try {
      const destination = new URL(rawURL, PAGE_URL);
      if (destination.protocol !== "https:") return false;

      parent.postMessage({
        type: "nebula-proxy-navigate",
        url: destination.href
      }, "*");
      return true;
    } catch (error) {
      return false;
    }
  }

  // Intercept links, including links that request a new tab.
  window.addEventListener("click", function(event) {
    let element = event.target;
    while (element && element !== document && element.tagName !== "A") {
      element = element.parentNode;
    }
    if (!element || element === document) return;
    if (element.hasAttribute("download")) return;

    const href = element.getAttribute("href");
    if (!href || /^\\s*(?:javascript:|mailto:|tel:|data:|blob:|#)/i.test(href)) {
      return;
    }

    if (sendNavigation(href)) {
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
    }
  }, true);

  // Route GET forms through the proxy.
  window.addEventListener("submit", function(event) {
    const form = event.target;
    if (!form || form.tagName !== "FORM") return;

    const method = String(form.method || "get").toLowerCase();
    if (method !== "get") return;

    try {
      const destination = new URL(
        form.getAttribute("action") || PAGE_URL,
        PAGE_URL
      );
      const formData = new FormData(form);
      for (const [key, value] of formData.entries()) {
        if (typeof value === "string") {
          destination.searchParams.append(key, value);
        }
      }

      if (sendNavigation(destination.href)) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
      }
    } catch (error) {}
  }, true);

  // Route popup requests through the same proxy tab.
  const originalOpen = window.open;
  window.open = function(url) {
    if (url && sendNavigation(url)) return null;
    return originalOpen.apply(window, arguments);
  };

  // Intercept supported full-page JavaScript/browser navigations.
  if (window.navigation && window.navigation.addEventListener) {
    window.navigation.addEventListener("navigate", function(event) {
      if (!event.canIntercept || event.downloadRequest || event.formData) return;
      const destination = event.destination && event.destination.url;
      if (!destination || destination === window.location.href) return;

      try {
        const url = new URL(destination);
        if (url.protocol !== "https:") return;
        event.preventDefault();
        sendNavigation(url.href);
      } catch (error) {}
    });
  }

  // Handle meta-refresh redirects, including ones inserted after page load.
  function inspectMetaRefresh(root) {
    const metas = [];
    if (root && root.tagName === "META") metas.push(root);
    if (root && root.querySelectorAll) {
      root.querySelectorAll("meta[http-equiv]").forEach(function(meta) {
        if (String(meta.getAttribute("http-equiv") || "").toLowerCase() === "refresh") {
          metas.push(meta);
        }
      });
    }

    metas.forEach(function(meta) {
      if (meta.dataset.nebulaHandled) return;
      const content = meta.getAttribute("content") || "";
      const match = content.match(/^\\s*(\\d+(?:\\.\\d+)?)\\s*;\\s*url\\s*=\\s*["']?(.*?)["']?\\s*$/i);
      if (!match) return;

      meta.dataset.nebulaHandled = "true";
      meta.remove();
      const delay = Math.max(0, Number(match[1]) * 1000);
      const destination = match[2];
      setTimeout(function() { sendNavigation(destination); }, delay);
    });
  }

  inspectMetaRefresh(document);
  const observer = new MutationObserver(function(records) {
    records.forEach(function(record) {
      record.addedNodes.forEach(inspectMetaRefresh);
    });
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
})();
</script>`;

  if (/<head\b[^>]*>/i.test(html)) {
    html = html.replace(/<head\b[^>]*>/i, function(match) {
      return match + baseTag + navigationScript;
    });
  } else if (/<html\b[^>]*>/i.test(html)) {
    html = html.replace(/<html\b[^>]*>/i, function(match) {
      return match + "<head>" + baseTag + navigationScript + "</head>";
    });
  } else {
    html = "<head>" + baseTag + navigationScript + "</head>" + html;
  }

  return html;
}


// Return JSON or JSONP.
function respond(data, callback) {
  const json = JSON.stringify(data);

  if (callback) {
    return ContentService
      .createTextOutput(callback + "(" + json + ");")
      .setMimeType(ContentService.MimeType.JAVASCRIPT);
  }

  return ContentService
    .createTextOutput(json)
    .setMimeType(ContentService.MimeType.JSON);
}

/* ==================================
   NEBULA GAME DATABASE
================================== */

const NEBULA_SPREADSHEET_ID =
  "1yl7l0ehKKKRj48thNbYZWiStqFHgkHdBg0NN9u25ryM";

const NEBULA_GAMES_SHEET = "Games";


function getGamesSheet() {
  const spreadsheet =
    SpreadsheetApp.openById(NEBULA_SPREADSHEET_ID);

  const sheet =
    spreadsheet.getSheetByName(NEBULA_GAMES_SHEET);

  if (!sheet) {
    throw new Error("Games sheet not found.");
  }

  return sheet;
}


function getNebulaGames() {
  const sheet = getGamesSheet();

  const rows = sheet.getDataRange().getValues();

  if (rows.length <= 1) {
    return [];
  }

  return rows.slice(1)
    .filter(row => row[0] && row[1] && row[2])
    .map(row => ({
      id: String(row[0]),
      name: String(row[1]),
      url: String(row[2]),
      image: String(row[3] || "")
    }));
}


/* PUBLIC GAME LIST */

function handleGamesRequest() {
  return {
    success: true,
    games: getNebulaGames()
  };
}

/* ==================================
   NEBULA ADMIN SYSTEM
================================== */

function createAdminSession(password) {
  const savedPassword = PropertiesService
    .getScriptProperties()
    .getProperty("NEBULA_ADMIN_PASSWORD");

  if (!savedPassword || password !== savedPassword) {
    return {
      success: false,
      error: "Incorrect password."
    };
  }

  const token = Utilities.getUuid() +
    Utilities.getUuid();

  CacheService.getScriptCache().put(
    "NEBULA_ADMIN_" + token,
    "authorized",
    21600
  );

  return {
    success: true,
    token: token
  };
}


function verifyAdminSession(token) {
  if (!token || typeof token !== "string") {
    return false;
  }

  return CacheService.getScriptCache().get(
    "NEBULA_ADMIN_" + token
  ) === "authorized";
}


function addNebulaGame(token, name, url, image) {
  if (!verifyAdminSession(token)) {
    throw new Error("Unauthorized.");
  }

  name = String(name || "").trim();
  url = String(url || "").trim();
  image = String(image || "").trim();

  if (!name || !url || !image) {
    throw new Error("All game fields are required.");
  }

  if (!/^https:\/\//i.test(url) ||
      !/^https:\/\//i.test(image)) {
    throw new Error("Game URLs must use HTTPS.");
  }

  const sheet = getGamesSheet();
  const id = Utilities.getUuid();

  sheet.appendRow([id, name, url, image]);

  return {
    success: true,
    id: id
  };
}


function deleteNebulaGame(token, id) {
  if (!verifyAdminSession(token)) {
    throw new Error("Unauthorized.");
  }

  const sheet = getGamesSheet();
  const rows = sheet.getDataRange().getValues();

  for (let i = 1; i < rows.length; i++) {
    if (String(rows[i][0]) === String(id)) {
      sheet.deleteRow(i + 1);

      return { success: true };
    }
  }

  throw new Error("Game not found.");
}


function editNebulaGame(token, id, name, url, image) {
  if (!verifyAdminSession(token)) {
    throw new Error("Unauthorized.");
  }

  name = String(name || "").trim();
  url = String(url || "").trim();
  image = String(image || "").trim();

  if (!name || !url || !image) {
    throw new Error("All game fields are required.");
  }

  if (!/^https:\/\//i.test(url) ||
      !/^https:\/\//i.test(image)) {
    throw new Error("Game URLs must use HTTPS.");
  }

  const sheet = getGamesSheet();
  const rows = sheet.getDataRange().getValues();

  for (let i = 1; i < rows.length; i++) {
    if (String(rows[i][0]) === String(id)) {
      sheet.getRange(i + 1, 2, 1, 3)
        .setValues([[name, url, image]]);

      return { success: true };
    }
  }

  throw new Error("Game not found.");
}
