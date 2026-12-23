"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const core = require("../js/core.js");

describe("domain normalization", () => {
  it("strips https, paths, and trailing slashes", () => {
    assert.equal(core.normalizeDomain("https://contoso.com/").domain, "contoso.com");
    assert.equal(core.normalizeDomain("https://contoso.com/mail/inbox").domain, "contoso.com");
    assert.equal(core.normalizeDomain("HTTP://Contoso.COM").domain, "contoso.com");
  });

  it("strips email prefixes and mailto", () => {
    assert.equal(core.normalizeDomain("user@contoso.com").domain, "contoso.com");
    assert.equal(core.normalizeDomain("mailto:alerts@Contoso.com").domain, "contoso.com");
  });

  it("strips ports, query strings, and trailing dots", () => {
    assert.equal(core.normalizeDomain("contoso.com:443").domain, "contoso.com");
    assert.equal(core.normalizeDomain("https://contoso.com/?x=1#top").domain, "contoso.com");
    assert.equal(core.normalizeDomain("contoso.com.").domain, "contoso.com");
  });

  it("rejects empty or invalid input", () => {
    assert.equal(core.normalizeDomain("").ok, false);
    assert.equal(core.normalizeDomain("not a domain").ok, false);
    assert.equal(core.normalizeDomain("localhost").ok, false);
  });
});

describe("TXT quote unescaping", () => {
  it("unescapes a single quoted TXT string", () => {
    assert.equal(
      core.unescapeTxtRecord('"v=spf1 include:spf.protection.outlook.com -all"'),
      "v=spf1 include:spf.protection.outlook.com -all"
    );
  });

  it("concatenates chunked quoted TXT records", () => {
    const chunked =
      '"v=spf1 ip4:192.30.252.0/22 include:servers." "mcsv.net include:sendgrid.net ~all"';
    assert.equal(
      core.unescapeTxtRecord(chunked),
      "v=spf1 ip4:192.30.252.0/22 include:servers.mcsv.net include:sendgrid.net ~all"
    );
  });

  it("unescapes embedded quotes and joins array chunks", () => {
    assert.equal(core.unescapeTxtRecord('"foo\\"bar"'), 'foo"bar');
    assert.equal(core.unescapeTxtRecord(['"v=DKIM1; p="', '"abc"']), "v=DKIM1; p=abc");
  });

  it("extracts unescaped TXT answers from DNS JSON", () => {
    const json = {
      Answer: [
        { type: 16, data: '"v=spf1 -all"' },
        { type: 5, data: "ignored.example." },
        { type: 16, data: '"hello" " world"' },
      ],
    };
    assert.deepEqual(core.extractTxtRecords(json), ["v=spf1 -all", "hello world"]);
  });
});

describe("SPF parsing and lookup counting", () => {
  it("detects missing SPF and multiple SPF PermError", () => {
    const missing = core.analyzeSpfPresence(["google-site-verification=abc"]);
    assert.equal(missing.status, "missing");
    assert.equal(missing.severity, "issue");

    const multiple = core.analyzeSpfPresence(["v=spf1 -all", "v=spf1 ~all"]);
    assert.equal(multiple.status, "multiple");
    assert.equal(multiple.permError, true);
  });

  it("explains terminal all mechanisms", () => {
    assert.equal(core.parseSpfRecord("v=spf1 -all").terminal.label, "HardFail");
    assert.equal(core.parseSpfRecord("v=spf1 ~all").terminal.label, "SoftFail");
    assert.equal(core.parseSpfRecord("v=spf1 ?all").terminal.label, "Neutral");
    assert.equal(core.parseSpfRecord("v=spf1 +all").terminal.label, "Pass / Dangerous");
    assert.equal(core.parseSpfRecord("v=spf1 all").terminal.mechanism, "+all");
  });

  it("counts lookup-consuming mechanisms and ignores ip4/ip6/all", async () => {
    const zone = {
      "a.example": ["v=spf1 ip4:192.0.2.1 -all"],
    };
    const lookup = async (name) => zone[name] || [];
    const result = await core.evaluateSpfLookups(
      "example.com",
      "v=spf1 ip4:198.51.100.0/24 a mx ptr exists:x.example include:a.example -all",
      lookup
    );
    // a, mx, ptr, exists, include = 5. Nested ip4/all do not add lookups.
    assert.equal(result.count, 5);
    assert.equal(result.badge, "ok");
    assert.equal(result.overLimit, false);
  });

  it("follows include and redirect chains recursively", async () => {
    const zone = {
      "spf.example.net": ["v=spf1 include:nested.example.net ~all"],
      "nested.example.net": ["v=spf1 mx -all"],
      "redirect.example.net": ["v=spf1 a -all"],
    };
    const lookup = async (name) => zone[name] || [];

    const included = await core.evaluateSpfLookups(
      "example.com",
      "v=spf1 include:spf.example.net -all",
      lookup
    );
    // include spf.example.net (1) + include nested (2) + mx (3)
    assert.equal(included.count, 3);
    assert.equal(included.tree.children[0].domain, "spf.example.net");
    assert.equal(included.tree.children[0].children[0].domain, "nested.example.net");

    const redirected = await core.evaluateSpfLookups(
      "example.com",
      "v=spf1 redirect=redirect.example.net",
      lookup
    );
    // redirect (1) + a (2)
    assert.equal(redirected.count, 2);
  });

  it("protects against include cycles and still reports a count", async () => {
    const zone = {
      "cycle-a.example": ["v=spf1 include:cycle-b.example -all"],
      "cycle-b.example": ["v=spf1 include:cycle-a.example -all"],
    };
    const lookup = async (name) => zone[name] || [];
    const result = await core.evaluateSpfLookups(
      "cycle-a.example",
      zone["cycle-a.example"][0],
      lookup
    );
    assert.ok(result.issues.some((item) => item.type === "cycle"));
    assert.ok(result.count >= 2);
    assert.equal(result.tree.children[0].children[0].error, "cycle");
  });

  it("marks lookup badges against the RFC 7208 10-lookup limit", () => {
    assert.equal(core.lookupBadgeLevel(8), "ok");
    assert.equal(core.lookupBadgeLevel(9), "warn");
    assert.equal(core.lookupBadgeLevel(10), "warn");
    assert.equal(core.lookupBadgeLevel(11), "over");
  });

  it("flags more than 10 lookups as over the limit", async () => {
    const includes = [];
    const zone = {};
    for (let i = 1; i <= 11; i++) {
      const name = "spf" + i + ".example";
      includes.push("include:" + name);
      zone[name] = ["v=spf1 -all"];
    }
    const lookup = async (n) => zone[n] || [];
    const result = await core.evaluateSpfLookups(
      "example.com",
      "v=spf1 " + includes.join(" ") + " -all",
      lookup
    );
    assert.equal(result.count, 11);
    assert.equal(result.badge, "over");
    assert.equal(result.overLimit, true);
  });
});

describe("DMARC tag parsing", () => {
  it("parses p, sp, pct, rua, ruf, adkim, and aspf", () => {
    const parsed = core.parseDmarcRecord(
      "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:rua@contoso.com; ruf=mailto:ruf@contoso.com; adkim=s; aspf=r"
    );
    assert.equal(parsed.valid, true);
    assert.equal(parsed.p, "reject");
    assert.equal(parsed.sp, "quarantine");
    assert.equal(parsed.pct, "100");
    assert.equal(parsed.rua, "mailto:rua@contoso.com");
    assert.equal(parsed.ruf, "mailto:ruf@contoso.com");
    assert.equal(parsed.adkim, "s");
    assert.equal(parsed.aspf, "r");
    assert.equal(parsed.status.label, "Strong");
  });

  it("labels quarantine, none, and missing records", () => {
    assert.equal(core.analyzeDmarc(["v=DMARC1; p=quarantine"]).label, "Good");
    assert.equal(core.analyzeDmarc(["v=DMARC1; p=none"]).label, "Monitoring only");
    assert.equal(core.analyzeDmarc([]).status, "missing");
    assert.equal(core.analyzeDmarc([]).severity, "warn");
  });
});

describe("MX provider detection", () => {
  it("sorts MX records and detects Microsoft 365", () => {
    const records = core.extractMxRecords({
      Answer: [
        { type: 15, data: "10 alt.example.net." },
        { type: 15, data: "0 contoso-com.mail.protection.outlook.com." },
      ],
    });
    assert.equal(records[0].host, "contoso-com.mail.protection.outlook.com");
    assert.equal(
      core.detectMailProvider([
        { host: "contoso-com.mail.protection.outlook.com" },
      ]).provider,
      "Microsoft 365 / Exchange Online"
    );
  });

  it("detects GCC High, Google, Proofpoint, Mimecast, Barracuda, and Cloudflare", () => {
    assert.equal(
      core.detectProviderForHost("contoso.mail.protection.office365.us"),
      "Microsoft 365 GCC High"
    );
    assert.equal(core.detectProviderForHost("aspmx.l.google.com"), "Google Workspace");
    assert.equal(core.detectProviderForHost("mx1.pphosted.com"), "Proofpoint");
    assert.equal(core.detectProviderForHost("us-smtp-inbound-1.mimecast.com"), "Mimecast");
    assert.equal(
      core.detectProviderForHost("d123.a.ess.barracudanetworks.com"),
      "Barracuda"
    );
    assert.equal(
      core.detectProviderForHost("route1.mx.cloudflare.net"),
      "Cloudflare Email Routing"
    );
    assert.equal(
      core.detectProviderForHost("mxa.global.inbound.cf-emailsecurity.net"),
      "Cloudflare Email Routing"
    );
  });
});

describe("DKIM analysis", () => {
  it("accepts a direct TXT key and a CNAME delegation", () => {
    const direct = core.analyzeDkimSelector({
      selector: "google",
      queryName: "google._domainkey.github.com",
      cname: "",
      txtRecords: ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
    });
    assert.equal(direct.status, "found");

    const delegated = core.analyzeDkimSelector({
      selector: "selector1",
      queryName: "selector1._domainkey.github.com",
      cname: "selector1-github-com._domainkey.microsoft.onmicrosoft.com",
      txtRecords: ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"],
    });
    assert.equal(delegated.status, "delegated");
  });

  it("defaults to Microsoft 365 selectors unless a custom selector is given", () => {
    assert.deepEqual(core.selectorsToCheck(""), ["selector1", "selector2"]);
    assert.deepEqual(core.selectorsToCheck("google"), ["google"]);
    assert.equal(core.normalizeSelector("selector1._domainkey.contoso.com"), "selector1");
  });
});

describe("ticket summary formatting", () => {
  it("formats a markdown audit block for a helpdesk ticket", async () => {
    const lookup = async () => [];
    const spfLookups = await core.evaluateSpfLookups(
      "contoso.com",
      "v=spf1 include:spf.protection.outlook.com -all",
      lookup
    );
    const audit = core.buildAudit({
      domain: "contoso.com",
      checkedAt: "2026-12-23T00:00:00.000Z",
      resolver: "cloudflare-dns.com",
      spfPresence: core.analyzeSpfPresence([
        "v=spf1 include:spf.protection.outlook.com -all",
      ]),
      spfLookups: spfLookups,
      dmarc: core.analyzeDmarc([
        "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@contoso.com",
      ]),
      mxRecords: [
        { priority: 0, host: "contoso-com.mail.protection.outlook.com" },
      ],
      dkim: core.analyzeDkim([
        {
          selector: "selector1",
          queryName: "selector1._domainkey.contoso.com",
          cname: "selector1-contoso-com._domainkey.contoso.onmicrosoft.com",
          txtRecords: ["v=DKIM1; k=rsa; p=abc"],
        },
      ]),
    });

    const ticket = core.formatTicketSummary(audit);
    assert.match(ticket, /Email Auth Check — contoso.com/);
    assert.match(ticket, /Overall: /);
    assert.match(ticket, /## SPF/);
    assert.match(ticket, /DNS lookups:/);
    assert.match(ticket, /## DMARC/);
    assert.match(ticket, /p=reject/);
    assert.match(ticket, /## MX/);
    assert.match(ticket, /mail.protection.outlook.com/);
    assert.match(ticket, /## DKIM/);
    assert.match(ticket, /selector1/);
    assert.match(ticket, /Cloudflare/);
  });
});

describe("query parameter support", () => {
  it("reads domain and selector from a query string", () => {
    const params = core.readQueryParams("?domain=example.com&selector=google");
    assert.equal(params.domain, "example.com");
    assert.equal(params.selector, "google");
  });
});
