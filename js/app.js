(function () {
  "use strict";

  var core = window.EmailAuthChecker;
  if (!core) {
    document.body.insertAdjacentHTML(
      "afterbegin",
      '<p class="banner-error">Email Auth Checker failed to load. Refresh the page and try again.</p>'
    );
    return;
  }

  var EXAMPLE_DOMAINS = ["microsoft.com", "cloudflare.com", "github.com"];
  var CLOUDFLARE_DOH = "https://cloudflare-dns.com/dns-query";
  var GOOGLE_DOH = "https://dns.google/resolve";

  var state = {
    running: false,
    lastAudit: null,
    lastTicket: "",
    resolver: "",
  };

  var els = {
    form: document.getElementById("check-form"),
    domain: document.getElementById("domain-input"),
    selector: document.getElementById("selector-input"),
    checkBtn: document.getElementById("check-btn"),
    chips: document.getElementById("example-chips"),
    formError: document.getElementById("form-error"),
    results: document.getElementById("results"),
    summary: document.getElementById("summary-banner"),
    summaryStatus: document.getElementById("summary-status"),
    summaryDetail: document.getElementById("summary-detail"),
    copyBtn: document.getElementById("copy-btn"),
    spfCard: document.getElementById("card-spf"),
    dmarcCard: document.getElementById("card-dmarc"),
    mxCard: document.getElementById("card-mx"),
    dkimCard: document.getElementById("card-dkim"),
    live: document.getElementById("live-status"),
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function setLive(message) {
    els.live.textContent = message || "";
  }

  function showFormError(message) {
    if (!message) {
      els.formError.hidden = true;
      els.formError.textContent = "";
      return;
    }
    els.formError.hidden = false;
    els.formError.textContent = message;
  }

  function pill(severity, label) {
    var cls = "pill-ok";
    if (severity === "warn") cls = "pill-warn";
    if (severity === "issue" || severity === "over") cls = "pill-err";
    return '<span class="pill ' + cls + '">' + escapeHtml(label) + "</span>";
  }

  function lookupBadge(lookups) {
    if (!lookups) return "";
    var level = lookups.badge;
    var cls = "lookup-ok";
    if (level === "warn") cls = "lookup-warn";
    if (level === "over") cls = "lookup-over";
    return (
      '<span class="lookup-badge ' +
      cls +
      '">' +
      escapeHtml(String(lookups.count)) +
      " / " +
      escapeHtml(String(lookups.limit)) +
      " DNS lookups</span>"
    );
  }

  async function fetchDnsJson(url) {
    var response = await fetch(url, {
      headers: { Accept: "application/dns-json" },
    });
    if (!response.ok) {
      throw new Error("DNS HTTP " + response.status);
    }
    return response.json();
  }

  async function dnsQuery(name, type) {
    var encodedName = encodeURIComponent(name);
    var encodedType = encodeURIComponent(type);
    var cloudflareUrl =
      CLOUDFLARE_DOH + "?name=" + encodedName + "&type=" + encodedType;
    try {
      var cf = await fetchDnsJson(cloudflareUrl);
      state.resolver = "cloudflare-dns.com";
      return cf;
    } catch (cfErr) {
      var googleUrl = GOOGLE_DOH + "?name=" + encodedName + "&type=" + encodedType;
      var google = await fetchDnsJson(googleUrl);
      state.resolver = "dns.google";
      return google;
    }
  }

  function makeCache() {
    return {};
  }

  async function cachedQuery(cache, name, type) {
    var key = type + ":" + name.toLowerCase();
    if (!cache[key]) {
      cache[key] = dnsQuery(name, type);
    }
    return cache[key];
  }

  async function lookupTxt(cache, name) {
    var json = await cachedQuery(cache, name, "TXT");
    return core.extractTxtRecords(json);
  }

  async function resolveCnameChain(cache, name) {
    var current = name;
    var hops = [];
    for (var i = 0; i < 8; i++) {
      var json = await cachedQuery(cache, current, "CNAME");
      var targets = core.extractCnameTargets(json);
      if (!targets.length) break;
      var next = targets[0];
      if (!next || hops.indexOf(next) !== -1 || next === current) break;
      hops.push(next);
      current = next;
    }
    return { target: current, hops: hops, cname: hops.length ? hops[hops.length - 1] : "" };
  }

  async function lookupDkimSelector(cache, domain, selector) {
    var queryName = selector + "._domainkey." + domain;
    var chain = await resolveCnameChain(cache, queryName);
    var txtJson = await cachedQuery(cache, queryName, "TXT");
    var txtRecords = core.extractTxtRecords(txtJson);
    var cname =
      chain.cname ||
      (core.extractCnameTargets(txtJson)[0] || "");

    if (!txtRecords.length && chain.target && chain.target !== queryName) {
      txtRecords = await lookupTxt(cache, chain.target);
    }

    return {
      selector: selector,
      queryName: queryName,
      cname: cname,
      txtRecords: txtRecords,
    };
  }

  function updateShareUrl(domain, selector) {
    var url = new URL(window.location.href);
    url.searchParams.set("domain", domain);
    if (selector) url.searchParams.set("selector", selector);
    else url.searchParams.delete("selector");
    window.history.replaceState({}, "", url.pathname + url.search);
  }

  function renderSpfTree(node) {
    if (!node) return "";
    var html = '<li><span class="mono">' + escapeHtml(node.domain) + "</span>";
    if (node.error) {
      html += ' <span class="pill pill-warn">' + escapeHtml(node.error) + "</span>";
    }
    if (node.record) {
      html += '<div class="record">' + escapeHtml(node.record) + "</div>";
    }
    if (node.mechanisms && node.mechanisms.length) {
      html += "<ul>";
      node.mechanisms.forEach(function (mech) {
        html +=
          "<li><span class=\"mono\">#" +
          escapeHtml(String(mech.lookupNumber)) +
          " " +
          escapeHtml(mech.raw) +
          "</span></li>";
      });
      html += "</ul>";
    }
    if (node.children && node.children.length) {
      html += "<ul>";
      node.children.forEach(function (child) {
        html += renderSpfTree(child);
      });
      html += "</ul>";
    }
    html += "</li>";
    return html;
  }

  function renderSummary(audit) {
    els.summary.hidden = false;
    els.summary.className = "summary summary-" + audit.overallKey;
    els.summaryStatus.textContent = audit.overall;
    var bits = [];
    if (audit.issues.length) bits.push(audit.issues.length + " issue(s)");
    if (audit.warnings.length) bits.push(audit.warnings.length + " warning(s)");
    if (!bits.length) bits.push("SPF, DMARC, MX, and DKIM look healthy.");
    els.summaryDetail.textContent =
      audit.domain + " · " + bits.join(" · ") + " · resolver " + (audit.resolver || "public DNS");
    els.copyBtn.disabled = false;
  }

  function renderSpf(audit) {
    var spf = audit.spf;
    var html = '<div class="card-head"><h3>SPF</h3>' + pill(spf.severity, spf.presence.status === "found" ? "Found" : spf.presence.status === "multiple" ? "PermError" : "Missing") + "</div>";
    html += '<p class="explain">' + escapeHtml(spf.presence.explanation) + "</p>";

    if (spf.presence.records.length) {
      spf.presence.records.forEach(function (rec) {
        html += '<pre class="record">' + escapeHtml(rec) + "</pre>";
      });
    }

    if (spf.lookups) {
      html += '<div class="lookup-row">' + lookupBadge(spf.lookups) + "</div>";
    }

    if (spf.parsed && spf.parsed.terminal) {
      html +=
        "<p class=\"explain\"><strong>" +
        escapeHtml(spf.parsed.terminal.mechanism) +
        " · " +
        escapeHtml(spf.parsed.terminal.label) +
        ".</strong> " +
        escapeHtml(spf.parsed.terminal.explanation) +
        "</p>";
    }

    if (spf.lookups && spf.lookups.tree) {
      html +=
        '<details class="breakdown"><summary>Include / redirect breakdown</summary><ul class="tree">' +
        renderSpfTree(spf.lookups.tree) +
        "</ul></details>";
    }

    els.spfCard.innerHTML = html;
  }

  function renderDmarc(audit) {
    var dmarc = audit.dmarc;
    var html =
      '<div class="card-head"><h3>DMARC</h3>' +
      pill(dmarc.severity, dmarc.label) +
      "</div>";
    html += '<p class="explain">' + escapeHtml(dmarc.explanation) + "</p>";
    if (dmarc.parsed) {
      html += '<pre class="record">' + escapeHtml(dmarc.parsed.raw) + "</pre>";
      html += '<dl class="kv">';
      [
        ["p", dmarc.parsed.p],
        ["sp", dmarc.parsed.sp],
        ["pct", dmarc.parsed.pct],
        ["rua", dmarc.parsed.rua],
        ["ruf", dmarc.parsed.ruf],
        ["adkim", dmarc.parsed.adkim],
        ["aspf", dmarc.parsed.aspf],
      ].forEach(function (pair) {
        html +=
          "<div><dt>" +
          escapeHtml(pair[0]) +
          "</dt><dd class=\"mono\">" +
          escapeHtml(pair[1] || "—") +
          "</dd></div>";
      });
      html += "</dl>";
    } else {
      html += '<p class="record muted">No TXT record at _dmarc.' + escapeHtml(audit.domain) + "</p>";
    }
    els.dmarcCard.innerHTML = html;
  }

  function renderMx(audit) {
    var html =
      '<div class="card-head"><h3>MX</h3>' +
      pill(audit.mx.severity, audit.mx.records.length ? "Found" : "Missing") +
      "</div>";
    html +=
      '<p class="explain">Detected provider: <strong>' +
      escapeHtml(audit.mx.provider.label) +
      "</strong></p>";
    if (!audit.mx.records.length) {
      html += '<p class="record muted">No MX records returned.</p>';
    } else {
      html += '<ol class="mx-list">';
      audit.mx.records.forEach(function (mx) {
        html +=
          "<li><span class=\"prio\">" +
          escapeHtml(String(mx.priority)) +
          '</span> <span class="mono">' +
          escapeHtml(mx.host) +
          "</span></li>";
      });
      html += "</ol>";
    }
    els.mxCard.innerHTML = html;
  }

  function renderDkim(audit) {
    var html =
      '<div class="card-head"><h3>DKIM</h3>' +
      pill(audit.dkim.severity, audit.dkim.foundCount ? "Found" : "Not found") +
      "</div>";
    html += '<p class="explain">' + escapeHtml(audit.dkim.explanation) + "</p>";
    html += '<ul class="dkim-list">';
    (audit.dkim.selectors || []).forEach(function (row) {
      html += "<li>";
      html +=
        '<div class="dkim-sel"><span class="mono">' +
        escapeHtml(row.selector) +
        "</span> " +
        pill(row.severity, row.status) +
        "</div>";
      html += '<p class="explain">' + escapeHtml(row.explanation) + "</p>";
      html +=
        '<p class="mono faint">' + escapeHtml(row.queryName) + "</p>";
      if (row.cname) {
        html +=
          '<p class="mono">CNAME → ' + escapeHtml(row.cname) + "</p>";
      }
      (row.txtRecords || []).forEach(function (txt) {
        html += '<pre class="record">' + escapeHtml(txt) + "</pre>";
      });
      html += "</li>";
    });
    html += "</ul>";
    els.dkimCard.innerHTML = html;
  }

  function renderAudit(audit) {
    els.results.hidden = false;
    renderSummary(audit);
    renderSpf(audit);
    renderDmarc(audit);
    renderMx(audit);
    renderDkim(audit);
  }

  async function runCheck(rawDomain, rawSelector) {
    var normalized = core.normalizeDomain(rawDomain);
    if (!normalized.ok) {
      showFormError(normalized.error);
      return;
    }

    var selector = core.normalizeSelector(rawSelector);
    if (rawSelector && String(rawSelector).trim() && !selector) {
      showFormError("That DKIM selector does not look valid.");
      return;
    }

    showFormError("");
    els.domain.value = normalized.domain;
    state.running = true;
    state.resolver = "";
    els.checkBtn.disabled = true;
    els.copyBtn.disabled = true;
    setLive("Looking up public DNS records for " + normalized.domain + "…");
    els.results.hidden = false;
    els.summary.hidden = false;
    els.summary.className = "summary summary-loading";
    els.summaryStatus.textContent = "Checking";
    els.summaryDetail.textContent = "Querying SPF, DMARC, MX, and DKIM…";

    var cache = makeCache();
    var domain = normalized.domain;

    try {
      var txtRecords = await lookupTxt(cache, domain);
      var spfPresence = core.analyzeSpfPresence(txtRecords);
      var spfLookups = null;
      if (spfPresence.status === "found") {
        spfLookups = await core.evaluateSpfLookups(
          domain,
          spfPresence.record,
          function (name) {
            return lookupTxt(cache, name);
          }
        );
      }

      var dmarcTxt = await lookupTxt(cache, "_dmarc." + domain);
      var dmarc = core.analyzeDmarc(dmarcTxt);

      var mxJson = await cachedQuery(cache, domain, "MX");
      var mxRecords = core.extractMxRecords(mxJson);

      var selectors = core.selectorsToCheck(selector);
      var dkimRows = [];
      for (var i = 0; i < selectors.length; i++) {
        dkimRows.push(await lookupDkimSelector(cache, domain, selectors[i]));
      }
      var dkim = core.analyzeDkim(dkimRows);

      var audit = core.buildAudit({
        domain: domain,
        checkedAt: new Date().toISOString(),
        resolver: state.resolver || "cloudflare-dns.com",
        spfPresence: spfPresence,
        spfLookups: spfLookups,
        dmarc: dmarc,
        mxRecords: mxRecords,
        dkim: dkim,
      });

      state.lastAudit = audit;
      state.lastTicket = core.formatTicketSummary(audit);
      renderAudit(audit);
      updateShareUrl(domain, selector);
      setLive("Finished checking " + domain + ". Overall status: " + audit.overall + ".");
    } catch (err) {
      showFormError(
        "DNS lookup failed. Check the domain and your network, then try again."
      );
      setLive("DNS lookup failed.");
      els.summary.hidden = true;
    } finally {
      state.running = false;
      els.checkBtn.disabled = false;
    }
  }

  function copyTicket() {
    var text = state.lastTicket;
    if (!text) return;

    function done() {
      var original = els.copyBtn.textContent;
      els.copyBtn.textContent = "Copied!";
      els.copyBtn.classList.add("is-copied");
      setTimeout(function () {
        els.copyBtn.textContent = original;
        els.copyBtn.classList.remove("is-copied");
      }, 1600);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {
        fallbackCopy(text, done);
      });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    var area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      done();
    } catch (err) {
      setLive("Copy failed. Select the ticket text and copy it manually.");
    }
    area.remove();
  }

  function renderChips() {
    els.chips.innerHTML = EXAMPLE_DOMAINS.map(function (domain) {
      return (
        '<button type="button" class="chip" data-domain="' +
        escapeHtml(domain) +
        '">' +
        escapeHtml(domain) +
        "</button>"
      );
    }).join("");
  }

  els.form.addEventListener("submit", function (event) {
    event.preventDefault();
    runCheck(els.domain.value, els.selector.value);
  });

  els.chips.addEventListener("click", function (event) {
    var btn = event.target.closest("[data-domain]");
    if (!btn) return;
    els.domain.value = btn.getAttribute("data-domain");
    runCheck(els.domain.value, els.selector.value);
  });

  els.copyBtn.addEventListener("click", copyTicket);

  renderChips();

  var params = core.readQueryParams(window.location.search);
  if (params.selector) els.selector.value = params.selector;
  if (params.domain) {
    els.domain.value = params.domain;
    runCheck(params.domain, params.selector || "");
  }
})();
