/**
 * Email Auth Checker — pure parsing, SPF lookup counting, and ticket formatting.
 * Works in the browser (window.EmailAuthChecker) and in Node (module.exports).
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.EmailAuthChecker = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var SPF_LOOKUP_LIMIT = 10;
  var SPF_LOOKUP_MECHANISMS = {
    include: true,
    a: true,
    mx: true,
    ptr: true,
    exists: true,
    redirect: true,
  };

  var DEFAULT_DKIM_SELECTORS = ["selector1", "selector2"];

  function normalizeDomain(input) {
    var raw = String(input == null ? "" : input).trim();
    if (!raw) {
      return { ok: false, domain: "", error: "Enter a domain, URL, or email address." };
    }

    var value = raw.replace(/\s+/g, "");
    value = value.replace(/^mailto:/i, "");

    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(value)) {
      value = value.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
    } else if (value.indexOf("//") === 0) {
      value = value.slice(2);
    }

    var at = value.lastIndexOf("@");
    if (at !== -1) {
      value = value.slice(at + 1);
    }

    value = value.split("/")[0];
    value = value.split("?")[0];
    value = value.split("#")[0];
    value = value.replace(/:\d+$/, "");
    value = value.replace(/\.+$/, "");
    value = value.toLowerCase();

    if (!value) {
      return { ok: false, domain: "", error: "Could not find a domain in that input." };
    }

    if (!isValidDomain(value)) {
      return {
        ok: false,
        domain: value,
        error: "That does not look like a valid domain name.",
      };
    }

    return { ok: true, domain: value, error: "" };
  }

  function isValidDomain(domain) {
    var value = String(domain || "");
    if (!value || value.length > 253) return false;
    if (value.indexOf("..") !== -1) return false;
    var labels = value.split(".");
    if (labels.length < 2) return false;
    for (var i = 0; i < labels.length; i++) {
      var label = labels[i];
      if (!label || label.length > 63) return false;
      if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) return false;
    }
    return true;
  }

  function normalizeSelector(input) {
    var value = String(input == null ? "" : input).trim().toLowerCase();
    value = value.replace(/\._domainkey.*$/, "");
    value = value.replace(/^\.+|\.+$/g, "");
    if (!value) return "";
    if (!/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/.test(value)) return "";
    return value;
  }

  function selectorsToCheck(customSelector) {
    var custom = normalizeSelector(customSelector);
    if (custom) return [custom];
    return DEFAULT_DKIM_SELECTORS.slice();
  }

  function unescapeTxtRecord(data) {
    if (Array.isArray(data)) {
      return data.map(unescapeTxtRecord).join("");
    }

    var input = String(data == null ? "" : data).trim();
    if (!input) return "";

    if (input.charAt(0) !== '"') {
      return input.replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    }

    var out = "";
    var i = 0;
    while (i < input.length) {
      while (i < input.length && /\s/.test(input.charAt(i))) i += 1;
      if (i >= input.length) break;

      if (input.charAt(i) !== '"') {
        out += input.slice(i);
        break;
      }

      i += 1;
      while (i < input.length) {
        var ch = input.charAt(i);
        if (ch === "\\" && i + 1 < input.length) {
          out += input.charAt(i + 1);
          i += 2;
          continue;
        }
        if (ch === '"') {
          i += 1;
          break;
        }
        out += ch;
        i += 1;
      }
    }
    return out;
  }

  function dnsJsonAnswers(json) {
    if (!json || typeof json !== "object") return [];
    return Array.isArray(json.Answer) ? json.Answer : [];
  }

  function extractTxtRecords(json) {
    return dnsJsonAnswers(json)
      .filter(function (row) {
        return Number(row.type) === 16;
      })
      .map(function (row) {
        return unescapeTxtRecord(row.data);
      })
      .filter(function (txt) {
        return txt !== "";
      });
  }

  function extractCnameTargets(json) {
    return dnsJsonAnswers(json)
      .filter(function (row) {
        return Number(row.type) === 5;
      })
      .map(function (row) {
        return String(row.data || "")
          .replace(/\.$/, "")
          .toLowerCase();
      })
      .filter(Boolean);
  }

  function extractMxRecords(json) {
    return dnsJsonAnswers(json)
      .filter(function (row) {
        return Number(row.type) === 15;
      })
      .map(function (row) {
        return parseMxRecord(row.data);
      })
      .filter(function (mx) {
        return mx && mx.host;
      })
      .sort(function (a, b) {
        if (a.priority !== b.priority) return a.priority - b.priority;
        return a.host.localeCompare(b.host);
      });
  }

  function isSpfRecord(txt) {
    return /^v=spf1(?:\s|$)/i.test(String(txt || "").trim());
  }

  function findSpfRecords(txtRecords) {
    return (txtRecords || []).filter(isSpfRecord);
  }

  function parseSpfTerm(term) {
    var raw = String(term || "").trim();
    if (!raw) return null;

    var qualifier = "+";
    var body = raw;
    var first = raw.charAt(0);
    if (first === "+" || first === "-" || first === "~" || first === "?") {
      qualifier = first;
      body = raw.slice(1);
    }

    var lower = body.toLowerCase();

    if (lower.indexOf("redirect=") === 0) {
      return {
        raw: raw,
        kind: "modifier",
        name: "redirect",
        qualifier: qualifier,
        domain: body.slice(9).replace(/\.$/, "").toLowerCase(),
        lookup: true,
      };
    }

    if (lower.indexOf("exp=") === 0) {
      return {
        raw: raw,
        kind: "modifier",
        name: "exp",
        qualifier: qualifier,
        domain: body.slice(4).replace(/\.$/, "").toLowerCase(),
        lookup: false,
      };
    }

    var eq = body.indexOf("=");
    if (eq !== -1 && body.indexOf(":") === -1) {
      return {
        raw: raw,
        kind: "modifier",
        name: body.slice(0, eq).toLowerCase(),
        qualifier: qualifier,
        value: body.slice(eq + 1),
        lookup: false,
      };
    }

    var match = body.match(
      /^(all|include|a|mx|ptr|ip4|ip6|exists)(?::([^\/]+))?(?:\/\d+)?(?:\/\/\d+)?$/i
    );
    if (!match) {
      return {
        raw: raw,
        kind: "unknown",
        name: body.toLowerCase(),
        qualifier: qualifier,
        lookup: false,
      };
    }

    var name = match[1].toLowerCase();
    var domain = match[2] ? match[2].replace(/\.$/, "").toLowerCase() : "";
    return {
      raw: raw,
      kind: "mechanism",
      name: name,
      qualifier: qualifier,
      domain: domain,
      lookup: !!SPF_LOOKUP_MECHANISMS[name],
    };
  }

  function parseSpfRecord(record) {
    var text = String(record || "").trim();
    var parts = text.split(/\s+/).filter(Boolean);
    var version = parts.length ? parts[0] : "";
    var terms = [];
    for (var i = 1; i < parts.length; i++) {
      var parsed = parseSpfTerm(parts[i]);
      if (parsed) terms.push(parsed);
    }

    var allTerm = null;
    var redirect = null;
    for (var t = 0; t < terms.length; t++) {
      if (terms[t].kind === "mechanism" && terms[t].name === "all") {
        allTerm = terms[t];
      }
      if (terms[t].kind === "modifier" && terms[t].name === "redirect") {
        redirect = terms[t];
      }
    }

    return {
      raw: text,
      version: version,
      validVersion: /^v=spf1$/i.test(version),
      terms: terms,
      all: allTerm,
      redirect: redirect,
      terminal: describeSpfTerminal(allTerm, redirect),
    };
  }

  function describeSpfTerminal(allTerm, redirect) {
    if (allTerm) {
      var q = allTerm.qualifier || "+";
      if (q === "-") {
        return {
          mechanism: "-all",
          result: "fail",
          label: "HardFail",
          severity: "ok",
          explanation:
            "Mail from servers not listed in SPF should be rejected (HardFail).",
        };
      }
      if (q === "~") {
        return {
          mechanism: "~all",
          result: "softfail",
          label: "SoftFail",
          severity: "warn",
          explanation:
            "Mail from servers not listed in SPF is accepted but marked (SoftFail). Common during rollout; tighten to -all when ready.",
        };
      }
      if (q === "?") {
        return {
          mechanism: "?all",
          result: "neutral",
          label: "Neutral",
          severity: "warn",
          explanation:
            "SPF ends in Neutral (?all), so unlisted servers are neither passed nor failed.",
        };
      }
      return {
        mechanism: "+all",
        result: "pass",
        label: "Pass / Dangerous",
        severity: "issue",
        explanation:
          "SPF ends in +all, which authorizes every server on the internet to send as this domain.",
      };
    }

    if (redirect && redirect.domain) {
      return {
        mechanism: "redirect=" + redirect.domain,
        result: "redirect",
        label: "Redirect",
        severity: "ok",
        explanation:
          "No all mechanism is present, so SPF evaluation follows redirect=" +
          redirect.domain +
          ".",
      };
    }

    return {
      mechanism: "?all",
      result: "neutral",
      label: "Neutral (implicit)",
      severity: "warn",
      explanation:
        "No all mechanism is present, so SPF defaults to Neutral (?all).",
    };
  }

  function lookupBadgeLevel(count) {
    var n = Number(count) || 0;
    if (n > SPF_LOOKUP_LIMIT) return "over";
    if (n >= 9) return "warn";
    return "ok";
  }

  function analyzeSpfPresence(txtRecords) {
    var records = findSpfRecords(txtRecords);
    if (records.length === 0) {
      return {
        status: "missing",
        severity: "issue",
        records: [],
        record: "",
        permError: false,
        explanation: "No SPF (v=spf1) TXT record was found at the domain apex.",
      };
    }
    if (records.length > 1) {
      return {
        status: "multiple",
        severity: "issue",
        records: records,
        record: records[0],
        permError: true,
        explanation:
          "Multiple v=spf1 records were found. RFC 7208 treats this as PermError; publish a single SPF record.",
      };
    }
    return {
      status: "found",
      severity: "ok",
      records: records,
      record: records[0],
      permError: false,
      explanation: "A single SPF record was found.",
    };
  }

  async function evaluateSpfLookups(domain, record, lookupTxt, options) {
    var opts = options || {};
    var maxDepth = opts.maxDepth == null ? 20 : opts.maxDepth;
    var lookup =
      typeof lookupTxt === "function"
        ? lookupTxt
        : async function () {
            return [];
          };

    var count = 0;
    var issues = [];
    var seenLookups = [];

    async function walk(currentDomain, currentRecord, path, depth) {
      var node = {
        domain: currentDomain,
        record: currentRecord,
        mechanisms: [],
        children: [],
        error: "",
      };

      if (depth > maxDepth) {
        node.error = "depth";
        issues.push({
          type: "depth",
          domain: currentDomain,
          message: "SPF include/redirect depth limit reached at " + currentDomain + ".",
        });
        return node;
      }

      var key = String(currentDomain || "").toLowerCase();
      if (path.indexOf(key) !== -1) {
        node.error = "cycle";
        issues.push({
          type: "cycle",
          domain: currentDomain,
          message: "SPF cycle detected at " + currentDomain + ".",
        });
        return node;
      }

      var nextPath = path.concat([key]);
      var parsed = parseSpfRecord(currentRecord);
      var hasAll = !!parsed.all;

      for (var i = 0; i < parsed.terms.length; i++) {
        var term = parsed.terms[i];
        var isRedirect = term.kind === "modifier" && term.name === "redirect";
        if (isRedirect && hasAll) {
          continue;
        }
        if (!term.lookup) continue;

        count += 1;
        var target = term.domain || currentDomain;
        var entry = {
          raw: term.raw,
          name: isRedirect ? "redirect" : term.name,
          domain: target,
          lookupNumber: count,
        };
        node.mechanisms.push(entry);
        seenLookups.push(entry);

        if (term.name === "include" || isRedirect) {
          if (!target || target.indexOf("%{") !== -1) {
            node.children.push({
              domain: target || "",
              record: "",
              mechanisms: [],
              children: [],
              error: "macro",
            });
            issues.push({
              type: "macro",
              domain: target,
              message:
                "Skipped recursive expansion of macro target " + (target || "(empty)") + ".",
            });
            continue;
          }

          var childTxt = [];
          try {
            childTxt = (await lookup(target)) || [];
          } catch (err) {
            childTxt = [];
            issues.push({
              type: "lookup-failed",
              domain: target,
              message: "DNS lookup failed for " + target + ".",
            });
          }

          var childSpf = findSpfRecords(childTxt);
          if (childSpf.length === 0) {
            node.children.push({
              domain: target,
              record: "",
              mechanisms: [],
              children: [],
              error: "missing",
            });
            issues.push({
              type: "missing-include",
              domain: target,
              message: "No SPF record found for " + term.raw + " (" + target + ").",
            });
          } else if (childSpf.length > 1) {
            node.children.push({
              domain: target,
              record: childSpf[0],
              mechanisms: [],
              children: [],
              error: "multiple",
            });
            issues.push({
              type: "multiple-spf",
              domain: target,
              message: "Multiple SPF records found at " + target + " (PermError).",
            });
          } else {
            var childNode = await walk(target, childSpf[0], nextPath, depth + 1);
            node.children.push(childNode);
          }
        }
      }

      return node;
    }

    var tree = await walk(domain, record, [], 0);
    return {
      count: count,
      limit: SPF_LOOKUP_LIMIT,
      badge: lookupBadgeLevel(count),
      overLimit: count > SPF_LOOKUP_LIMIT,
      tree: tree,
      lookups: seenLookups,
      issues: issues,
    };
  }

  function isDmarcRecord(txt) {
    return /^v=DMARC1(?:\s*;|\s*$)/i.test(String(txt || "").trim());
  }

  function findDmarcRecords(txtRecords) {
    return (txtRecords || []).filter(isDmarcRecord);
  }

  function parseDmarcRecord(record) {
    var text = String(record || "").trim();
    var tags = {};
    var parts = text.split(";");
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i].trim();
      if (!part) continue;
      var eq = part.indexOf("=");
      if (eq === -1) continue;
      var name = part.slice(0, eq).trim().toLowerCase();
      var value = part.slice(eq + 1).trim();
      if (name) tags[name] = value;
    }

    var policy = String(tags.p || "").toLowerCase();
    var status = describeDmarcPolicy(policy, !!tags.v);

    return {
      raw: text,
      valid: /^dmarc1$/i.test(tags.v || ""),
      tags: tags,
      p: policy,
      sp: tags.sp ? String(tags.sp).toLowerCase() : "",
      pct: tags.pct || "",
      rua: tags.rua || "",
      ruf: tags.ruf || "",
      adkim: tags.adkim ? String(tags.adkim).toLowerCase() : "",
      aspf: tags.aspf ? String(tags.aspf).toLowerCase() : "",
      fo: tags.fo || "",
      status: status,
    };
  }

  function describeDmarcPolicy(policy, hasVersion) {
    if (!hasVersion && !policy) {
      return {
        policy: "",
        label: "Missing",
        severity: "warn",
        explanation: "No DMARC record was found at _dmarc.",
      };
    }
    if (policy === "reject") {
      return {
        policy: "reject",
        label: "Strong",
        severity: "ok",
        explanation:
          "p=reject tells receivers to reject mail that fails DMARC alignment. This is the strongest published policy.",
      };
    }
    if (policy === "quarantine") {
      return {
        policy: "quarantine",
        label: "Good",
        severity: "ok",
        explanation:
          "p=quarantine tells receivers to treat failing mail as suspicious, typically by sending it to junk.",
      };
    }
    if (policy === "none") {
      return {
        policy: "none",
        label: "Monitoring only",
        severity: "warn",
        explanation:
          "p=none collects DMARC reports without asking receivers to quarantine or reject failing mail.",
      };
    }
    return {
      policy: policy,
      label: "Unknown policy",
      severity: "warn",
      explanation: "DMARC is present but p= is missing or not a recognized policy.",
    };
  }

  function analyzeDmarc(txtRecords) {
    var records = findDmarcRecords(txtRecords);
    if (!records.length) {
      var missing = describeDmarcPolicy("", false);
      return {
        status: "missing",
        severity: missing.severity,
        records: [],
        parsed: null,
        label: missing.label,
        explanation: "No DMARC TXT record was found at _dmarc.",
      };
    }

    var parsed = parseDmarcRecord(records[0]);
    var extra =
      records.length > 1
        ? " Multiple DMARC records were found; receivers may treat this as invalid."
        : "";
    return {
      status: parsed.p || "invalid",
      severity: records.length > 1 ? "warn" : parsed.status.severity,
      records: records,
      parsed: parsed,
      label: parsed.status.label,
      explanation: parsed.status.explanation + extra,
    };
  }

  function parseMxRecord(data) {
    var text = String(data == null ? "" : data).trim();
    var match = text.match(/^(\d+)\s+(\S+)$/);
    if (!match) {
      return { priority: 0, host: text.replace(/\.$/, "").toLowerCase(), raw: text };
    }
    return {
      priority: Number(match[1]),
      host: match[2].replace(/\.$/, "").toLowerCase(),
      raw: text,
    };
  }

  function hostMatches(host, suffixes) {
    var value = String(host || "")
      .replace(/\.$/, "")
      .toLowerCase();
    for (var i = 0; i < suffixes.length; i++) {
      var suffix = suffixes[i];
      if (value === suffix || value.slice(-(suffix.length + 1)) === "." + suffix) {
        return true;
      }
    }
    return false;
  }

  function detectProviderForHost(host) {
    if (hostMatches(host, ["mail.protection.outlook.com"])) {
      return "Microsoft 365 / Exchange Online";
    }
    if (hostMatches(host, ["mail.protection.office365.us"])) {
      return "Microsoft 365 GCC High";
    }
    if (
      hostMatches(host, [
        "google.com",
        "googlemail.com",
        "aspmx.l.google.com",
      ])
    ) {
      return "Google Workspace";
    }
    if (hostMatches(host, ["pphosted.com", "ppe-hosted.com"])) {
      return "Proofpoint";
    }
    if (hostMatches(host, ["mimecast.com"])) {
      return "Mimecast";
    }
    if (hostMatches(host, ["barracudanetworks.com"])) {
      return "Barracuda";
    }
    if (hostMatches(host, ["mx.cloudflare.net", "cf-emailsecurity.net"])) {
      return "Cloudflare Email Routing";
    }
    return "";
  }

  function detectMailProvider(mxRecords) {
    var records = mxRecords || [];
    if (!records.length) {
      return {
        provider: "",
        label: "No MX records",
        providers: [],
      };
    }

    var found = [];
    var unknown = 0;
    for (var i = 0; i < records.length; i++) {
      var name = detectProviderForHost(records[i].host || records[i]);
      if (!name) {
        unknown += 1;
      } else if (found.indexOf(name) === -1) {
        found.push(name);
      }
    }

    if (found.length === 1 && unknown === 0) {
      return { provider: found[0], label: found[0], providers: found };
    }
    if (found.length === 1 && unknown > 0) {
      return {
        provider: found[0],
        label: found[0] + " (plus other hosts)",
        providers: found,
      };
    }
    if (found.length > 1) {
      return {
        provider: found.join(" + "),
        label: "Mixed: " + found.join(", "),
        providers: found,
      };
    }
    return { provider: "", label: "Unknown / custom MX", providers: [] };
  }

  function parseDkimRecord(txt) {
    var text = String(txt || "").trim();
    var tags = {};
    text.split(";").forEach(function (part) {
      var item = part.trim();
      if (!item) return;
      var eq = item.indexOf("=");
      if (eq === -1) return;
      tags[item.slice(0, eq).trim().toLowerCase()] = item.slice(eq + 1).trim();
    });
    var key = tags.p == null ? "" : tags.p.replace(/\s+/g, "");
    return {
      raw: text,
      tags: tags,
      version: tags.v || "",
      keyType: tags.k || "",
      publicKey: key,
      revoked: tags.p === "" || (Object.prototype.hasOwnProperty.call(tags, "p") && key === ""),
      looksLikeDkim: /^DKIM1$/i.test(tags.v || "") || !!key,
    };
  }

  function analyzeDkimSelector(result) {
    var selector = result && result.selector ? result.selector : "";
    var queryName = result && result.queryName ? result.queryName : "";
    var cname = result && result.cname ? result.cname : "";
    var txtRecords = (result && result.txtRecords) || [];
    var parsedKeys = txtRecords.map(parseDkimRecord).filter(function (row) {
      return row.looksLikeDkim || row.raw;
    });
    var active = parsedKeys.filter(function (row) {
      return row.looksLikeDkim && !row.revoked && row.publicKey;
    });
    var revoked = parsedKeys.filter(function (row) {
      return row.revoked;
    });

    var status = "missing";
    var severity = "warn";
    var explanation = "No DKIM TXT key was found for selector " + selector + ".";

    if (active.length) {
      status = cname ? "delegated" : "found";
      severity = "ok";
      explanation = cname
        ? "Selector " +
          selector +
          " is delegated by CNAME to " +
          cname +
          " and a DKIM public key is published."
        : "A DKIM public key is published for selector " + selector + ".";
    } else if (revoked.length) {
      status = "revoked";
      severity = "warn";
      explanation =
        "Selector " + selector + " publishes an empty p= key, which revokes DKIM for that selector.";
    } else if (cname) {
      status = "cname-without-key";
      severity = "warn";
      explanation =
        "Selector " +
        selector +
        " has a CNAME to " +
        cname +
        ", but no DKIM TXT key was found at the target.";
    }

    return {
      selector: selector,
      queryName: queryName,
      cname: cname,
      txtRecords: txtRecords,
      keys: parsedKeys,
      status: status,
      severity: severity,
      explanation: explanation,
    };
  }

  function analyzeDkim(selectorResults) {
    var rows = (selectorResults || []).map(analyzeDkimSelector);
    var found = rows.filter(function (row) {
      return row.status === "found" || row.status === "delegated";
    });
    var severity = found.length ? "ok" : "warn";
    var explanation = found.length
      ? "DKIM keys were found for " +
        found
          .map(function (row) {
            return row.selector;
          })
          .join(", ") +
        "."
      : "No DKIM keys were found for the checked selector(s).";
    return {
      selectors: rows,
      foundCount: found.length,
      severity: severity,
      explanation: explanation,
    };
  }

  function cardSeverityRank(severity) {
    if (severity === "issue") return 2;
    if (severity === "warn") return 1;
    return 0;
  }

  function buildAudit(input) {
    var domain = input.domain;
    var spfPresence = input.spfPresence || analyzeSpfPresence([]);
    var spfParsed = spfPresence.record ? parseSpfRecord(spfPresence.record) : null;
    var spfLookups = input.spfLookups || null;
    var dmarc = input.dmarc || analyzeDmarc([]);
    var mxRecords = input.mxRecords || [];
    var mxProvider = detectMailProvider(mxRecords);
    var dkim = input.dkim || analyzeDkim([]);

    var issues = [];
    var warnings = [];

    if (spfPresence.status === "missing") {
      issues.push("SPF record is missing.");
    } else if (spfPresence.status === "multiple") {
      issues.push("Multiple SPF records (PermError).");
    }

    if (spfLookups) {
      if (spfLookups.overLimit) {
        issues.push(
          "SPF DNS lookup count is " + spfLookups.count + " / " + SPF_LOOKUP_LIMIT + "."
        );
      } else if (spfLookups.badge === "warn") {
        warnings.push(
          "SPF DNS lookup count is " + spfLookups.count + " / " + SPF_LOOKUP_LIMIT + "."
        );
      }
      (spfLookups.issues || []).forEach(function (item) {
        if (item.type === "cycle" || item.type === "multiple-spf") {
          issues.push(item.message);
        } else {
          warnings.push(item.message);
        }
      });
    }

    if (spfParsed && spfParsed.terminal) {
      if (spfParsed.terminal.severity === "issue") {
        issues.push("SPF ends in +all (Pass / Dangerous).");
      } else if (spfParsed.terminal.severity === "warn") {
        warnings.push("SPF terminal policy is " + spfParsed.terminal.label + ".");
      }
    }

    if (dmarc.status === "missing" || dmarc.severity === "warn") {
      warnings.push("DMARC: " + dmarc.explanation);
    }

    if (!mxRecords.length) {
      issues.push("No MX records were found.");
    }

    if (!dkim.foundCount) {
      warnings.push("DKIM: " + dkim.explanation);
    }

    var overall = "Pass";
    var overallKey = "pass";
    if (issues.length) {
      overall = "Issues";
      overallKey = "issues";
    } else if (warnings.length) {
      overall = "Warnings";
      overallKey = "warnings";
    }

    var spfSeverity = spfPresence.severity;
    if (spfLookups && spfLookups.overLimit) spfSeverity = "issue";
    else if (spfSeverity !== "issue" && spfLookups && spfLookups.badge === "warn") {
      spfSeverity = "warn";
    }
    if (
      spfSeverity !== "issue" &&
      spfParsed &&
      spfParsed.terminal &&
      cardSeverityRank(spfParsed.terminal.severity) > cardSeverityRank(spfSeverity)
    ) {
      spfSeverity = spfParsed.terminal.severity;
    }

    return {
      domain: domain,
      checkedAt: input.checkedAt || new Date().toISOString(),
      resolver: input.resolver || "",
      spf: {
        presence: spfPresence,
        parsed: spfParsed,
        lookups: spfLookups,
        severity: spfSeverity,
      },
      dmarc: dmarc,
      mx: {
        records: mxRecords,
        provider: mxProvider,
        severity: mxRecords.length ? "ok" : "issue",
      },
      dkim: dkim,
      issues: issues,
      warnings: warnings,
      overall: overall,
      overallKey: overallKey,
    };
  }

  function flattenSpfTree(node, indent, lines) {
    if (!node) return;
    var pad = indent || "";
    var out = lines || [];
    var label = pad + (node.domain || "(unknown)");
    if (node.error) label += " [" + node.error + "]";
    out.push(label);
    (node.mechanisms || []).forEach(function (mech) {
      out.push(pad + "  #" + mech.lookupNumber + " " + mech.raw);
    });
    (node.children || []).forEach(function (child) {
      flattenSpfTree(child, pad + "  ", out);
    });
    return out;
  }

  function formatTicketSummary(audit) {
    var lines = [];
    lines.push("# Email Auth Check — " + audit.domain);
    lines.push("");
    lines.push("- Checked: " + audit.checkedAt);
    if (audit.resolver) lines.push("- Resolver: " + audit.resolver);
    lines.push("- Overall: " + audit.overall);
    lines.push("");

    lines.push("## SPF");
    if (audit.spf.presence.status === "missing") {
      lines.push("- Status: Missing");
    } else if (audit.spf.presence.status === "multiple") {
      lines.push("- Status: PermError (multiple v=spf1 records)");
      audit.spf.presence.records.forEach(function (rec) {
        lines.push("- Record: `" + rec + "`");
      });
    } else {
      lines.push("- Record: `" + audit.spf.presence.record + "`");
      if (audit.spf.lookups) {
        lines.push(
          "- DNS lookups: " +
            audit.spf.lookups.count +
            " / " +
            audit.spf.lookups.limit
        );
      }
      if (audit.spf.parsed && audit.spf.parsed.terminal) {
        lines.push(
          "- Terminal: " +
            audit.spf.parsed.terminal.mechanism +
            " (" +
            audit.spf.parsed.terminal.label +
            ")"
        );
      }
    }
    lines.push("");

    lines.push("## DMARC");
    if (!audit.dmarc.parsed) {
      lines.push("- Status: Missing");
    } else {
      lines.push("- Record: `" + audit.dmarc.parsed.raw + "`");
      lines.push(
        "- Policy: p=" +
          (audit.dmarc.parsed.p || "(missing)") +
          " (" +
          audit.dmarc.label +
          ")"
      );
      if (audit.dmarc.parsed.sp) lines.push("- sp=" + audit.dmarc.parsed.sp);
      if (audit.dmarc.parsed.pct) lines.push("- pct=" + audit.dmarc.parsed.pct);
      if (audit.dmarc.parsed.rua) lines.push("- rua=" + audit.dmarc.parsed.rua);
      if (audit.dmarc.parsed.ruf) lines.push("- ruf=" + audit.dmarc.parsed.ruf);
      if (audit.dmarc.parsed.adkim) lines.push("- adkim=" + audit.dmarc.parsed.adkim);
      if (audit.dmarc.parsed.aspf) lines.push("- aspf=" + audit.dmarc.parsed.aspf);
    }
    lines.push("");

    lines.push("## MX");
    if (!audit.mx.records.length) {
      lines.push("- Status: No MX records");
    } else {
      lines.push("- Provider: " + audit.mx.provider.label);
      audit.mx.records.forEach(function (mx) {
        lines.push("- " + mx.priority + " " + mx.host);
      });
    }
    lines.push("");

    lines.push("## DKIM");
    (audit.dkim.selectors || []).forEach(function (row) {
      var line = "- " + row.selector + ": " + row.status;
      if (row.cname) line += " (CNAME " + row.cname + ")";
      lines.push(line);
    });
    if (!(audit.dkim.selectors || []).length) {
      lines.push("- No selectors checked");
    }
    lines.push("");

    if (audit.issues.length) {
      lines.push("## Issues");
      audit.issues.forEach(function (item) {
        lines.push("- " + item);
      });
      lines.push("");
    }
    if (audit.warnings.length) {
      lines.push("## Warnings");
      audit.warnings.forEach(function (item) {
        lines.push("- " + item);
      });
      lines.push("");
    }

    lines.push(
      "Queries used public DNS-over-HTTPS from the browser (Cloudflare, with Google fallback). No backend server."
    );
    return lines.join("\n") + "\n";
  }

  function readQueryParams(search) {
    var params = {};
    var query = String(search || "");
    if (query.charAt(0) === "?") query = query.slice(1);
    if (!query) return params;
    query.split("&").forEach(function (pair) {
      if (!pair) return;
      var eq = pair.indexOf("=");
      var key = decodeURIComponent((eq === -1 ? pair : pair.slice(0, eq)).replace(/\+/g, " "));
      var value = eq === -1 ? "" : decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, " "));
      params[key] = value;
    });
    return params;
  }

  return {
    SPF_LOOKUP_LIMIT: SPF_LOOKUP_LIMIT,
    DEFAULT_DKIM_SELECTORS: DEFAULT_DKIM_SELECTORS,
    normalizeDomain: normalizeDomain,
    isValidDomain: isValidDomain,
    normalizeSelector: normalizeSelector,
    selectorsToCheck: selectorsToCheck,
    unescapeTxtRecord: unescapeTxtRecord,
    extractTxtRecords: extractTxtRecords,
    extractCnameTargets: extractCnameTargets,
    extractMxRecords: extractMxRecords,
    isSpfRecord: isSpfRecord,
    findSpfRecords: findSpfRecords,
    parseSpfTerm: parseSpfTerm,
    parseSpfRecord: parseSpfRecord,
    describeSpfTerminal: describeSpfTerminal,
    lookupBadgeLevel: lookupBadgeLevel,
    analyzeSpfPresence: analyzeSpfPresence,
    evaluateSpfLookups: evaluateSpfLookups,
    isDmarcRecord: isDmarcRecord,
    findDmarcRecords: findDmarcRecords,
    parseDmarcRecord: parseDmarcRecord,
    analyzeDmarc: analyzeDmarc,
    parseMxRecord: parseMxRecord,
    detectProviderForHost: detectProviderForHost,
    detectMailProvider: detectMailProvider,
    parseDkimRecord: parseDkimRecord,
    analyzeDkimSelector: analyzeDkimSelector,
    analyzeDkim: analyzeDkim,
    buildAudit: buildAudit,
    flattenSpfTree: flattenSpfTree,
    formatTicketSummary: formatTicketSummary,
    readQueryParams: readQueryParams,
  };
});
