"""Transport-security settings of cloud resources (Terraform, CloudFormation), including insecure defaults.

A resource that does not state its minimum TLS version gets the default of the provider, so the weakness is not
visible as text.  Each rule below names the attribute, the values that admit TLS < 1.2 and what the provider
documentation says about an absent attribute.  `absent=None` means that the default is acceptable or depends on
something the file does not show; nothing is reported then.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanner.algorithms import Asset, classify, curve_bits, with_key_bits

import yaml

OLD = re.compile(r"SSL[-_ ]?V?[23]|TLS[-_ ]?V?1(?:[._]?[01])?(?:[-_]?2016)?(?![._\d])|(?<![\d.])1[._][01](?![\d.])|TLS1[01](?!\d)", re.I)
ELB_OK = re.compile(r"TLS13-1-[23]|TLS-1-2-|FS-1-2-|TLS-1-2$", re.I)


@dataclass
class Block:
    kind: str
    labels: list
    line: int
    end: int = 0
    attrs: dict = field(default_factory=dict)          # name -> (value text, line)
    blocks: list = field(default_factory=list)

    def find(self, *path):
        """All blocks reached through nested block names; `dynamic "x" { content { } }` counts as `x`."""
        level = [self]
        for name in path:
            level = [b for x in level for b in x.blocks if b.kind == name] + [c for x in level for b in x.blocks if b.kind == "dynamic" and b.labels[:1] == [name] for c in b.blocks if c.kind == "content"]
        return level

    def walk(self):
        yield self
        for b in self.blocks: yield from b.walk()


_HEAD = re.compile(r"""^\s*(?P<kind>[\w-]+)(?P<labels>(?:\s+"?[\w.\-]+"?)*)\s*\{""")
_ATTR = re.compile(r"""^\s*"?(?P<key>[\w-]+)"?\s*[=:]\s*(?P<val>.*?)\s*$""")


def parse_hcl(text):
    root = Block("root", [], 1); stack, pending = [root], None
    for i, line in enumerate(text.splitlines(), 1):
        rest = line
        if pending:                                                         # a list or object value continues
            name, value, start, depth = pending; bare = re.sub(r'"[^"]*"', "", rest); depth += sum(bare.count(c) for c in "[({") - sum(bare.count(c) for c in "])}"); value += " " + rest.strip()
            if depth <= 0: stack[-1].attrs[name] = (value, start); pending = None
            else: pending = (name, value, start, depth)
            continue
        while rest.strip():
            m = _HEAD.match(rest)
            if m and "=" not in m.group("labels"):
                b = Block(m.group("kind"), re.findall(r"[\w.\-]+", m.group("labels")), i); stack[-1].blocks.append(b); stack.append(b); rest = rest[m.end():]; continue
            if rest.lstrip().startswith("}"):
                if len(stack) > 1: stack.pop().end = i
                rest = rest.lstrip()[1:]; continue
            close = rest.rfind("}") if len(stack) > 1 and rest.rstrip().endswith("}") and re.sub(r'"[^"]*"', "", rest).count("}") > re.sub(r'"[^"]*"', "", rest).count("{") else -1
            part, rest = (rest[:close], rest[close:]) if close >= 0 else (rest, "")
            m = _ATTR.match(part)
            if m:
                bare = re.sub(r'"[^"]*"', "", m.group("val")); depth = sum(bare.count(c) for c in "[({") - sum(bare.count(c) for c in "])}")
                if depth > 0: pending = (m.group("key"), m.group("val"), i, depth)
                else: stack[-1].attrs[m.group("key")] = (m.group("val"), i)
    return root


def relevant(text):
    """True if the file declares a resource with a rule; its weakness may be visible only as an absent attribute."""
    return any(k in text for k in (*RULES, *_BY_PROVIDER, *CFN, "AWS::ElasticLoadBalancing::", "azurerm_application_gateway"))


def _tls(reason, value):
    return Asset("TLS", value, weak=True, severity="HIGH", reason=reason)


# type -> list of (path of nested blocks, attribute, kind of value, text for an absent attribute or None)
_V = "version"; _E = "elb"
_AZ = lambda *names: {n: [((), a, _V, None) for a in ("minimum_tls_version", "min_tls_version", "minimal_tls_version")] + [(("site_config",), a, _V, None) for a in ("minimum_tls_version", "min_tls_version", "scm_minimum_tls_version", "scm_min_tls_version")] for n in names}
RULES = {
    "aws_cloudfront_distribution": [(("viewer_certificate",), "minimum_protocol_version", _V, "CloudFront uses TLSv1 when no minimum protocol version is set")],
    "aws_api_gateway_domain_name": [((), "security_policy", _V, "without a security policy, the API Gateway domain may accept TLS 1.0")],
    "aws_apigatewayv2_domain_name": [(("domain_name_configuration",), "security_policy", _V, None)],
    "aws_elasticsearch_domain": [(("domain_endpoint_options",), "tls_security_policy", _V, "the default policy of the domain endpoint accepts TLS 1.0")],
    "aws_opensearch_domain": [(("domain_endpoint_options",), "tls_security_policy", _V, "the default policy of the domain endpoint accepts TLS 1.0")],
    "aws_cloudsearch_domain": [(("endpoint_options",), "tls_security_policy", _V, "the default policy of the domain endpoint accepts TLS 1.0")],
    "google_compute_ssl_policy": [((), "min_tls_version", _V, "the default minimum version of the SSL policy is TLS 1.0")],
    "google_compute_region_ssl_policy": [((), "min_tls_version", _V, "the default minimum version of the SSL policy is TLS 1.0")],
    "azurerm_redis_cache": [((), "minimum_tls_version", _V, "the default minimum version of the cache is TLS 1.0")],
    "ncloud_lb_listener": [((), "tls_min_version_type", _V, "the default minimum version of the listener is TLS 1.0")],
    "mongodbatlas_advanced_cluster": [(("advanced_configuration",), "minimum_enabled_tls_protocol", _V, None)],
    "alicloud_slb_tls_cipher_policy": [((), "tls_versions", _V, None)],
    "alicloud_slb_listener": [((), "tls_cipher_policy", "ali", None)],
    **_AZ("azurerm_app_service", "azurerm_app_service_slot", "azurerm_linux_web_app", "azurerm_windows_web_app", "azurerm_linux_web_app_slot", "azurerm_windows_web_app_slot", "azurerm_function_app", "azurerm_function_app_slot",
          "azurerm_linux_function_app", "azurerm_windows_function_app", "azurerm_mssql_server", "azurerm_sql_server", "azurerm_mssql_managed_instance", "azurerm_eventhub_namespace", "azurerm_servicebus_namespace",
          "azurerm_storage_account", "azurerm_cosmosdb_account", "azurerm_iothub", "azurerm_logic_app_standard"),
}
# Defaults that changed with a major version of the provider: (first version with a safe default, reason)
_BY_PROVIDER = {"azurerm_storage_account": ("min_tls_version", 3, "before version 3 of the provider, storage accounts accept TLS 1.0 by default"),
                "azurerm_mysql_server": ("ssl_minimal_tls_version_enforced", 3, "before version 3 of the provider, no minimum TLS version is enforced by default"),
                "azurerm_postgresql_server": ("ssl_minimal_tls_version_enforced", 3, "before version 3 of the provider, no minimum TLS version is enforced by default")}
_ELB = {"aws_lb_listener", "aws_alb_listener"}
_REFERENCE = re.compile(r"^(?:var|local|data|module|each|count|aws_\w+|azurerm_\w+|google_\w+)\.|\$\{")


def _bad(kind, value):
    text = value.strip().strip('"')
    if not text or _REFERENCE.search(text) and "?" not in text: return None
    if text.lower() in ("tlsenforcementdisabled", "disabled", "none"): return f"no minimum TLS version is enforced ({text})"
    if kind == _E: return None if ELB_OK.search(text) or not re.match(r"ELBSecurityPolicy", text) else f"policy {text} accepts TLS versions before 1.2"
    if kind == "ali": return f"policy {text} accepts TLS versions before 1.2" if re.search(r"1_[01]$", text) else None
    m = OLD.search(re.sub(r"TLS-1-([0-3])", r"TLS1.\1", text))
    return f"legacy protocol {m.group(0)} enabled" if m else None


def provider_major(root):
    """Major version of the azurerm provider that the file pins, if any."""
    for b in root.walk():
        text = " ".join(v for k, (v, _) in b.attrs.items() if k == "version" and b.labels[:1] == ["azurerm"] or k == "azurerm")
        m = re.search(r"(?:version\s*[=:]\s*)?[\"'][^\"'\d]*(\d+)\.", text) or re.search(r"version\D*(\d+)\.", text)
        if m: return int(m.group(1))
    return None


def _terraform(root):
    major = provider_major(root)
    for r in root.walk():
        if r.kind != "resource" or not r.labels: continue
        kind = r.labels[0]
        def report(line, why, value=""): return line, r.line, _tls(f"{kind}: {why}", value or "default")
        groups = {}
        for path, attr, how, absent in RULES.get(kind, ()):
            places = r.find(*path) if path else [r]
            for b in places:
                if attr in b.attrs:
                    why = _bad(how, b.attrs[attr][0])
                    if why: yield report(b.attrs[attr][1], why, b.attrs[attr][0].strip('" '))
            groups.setdefault(attr, []).append((any(attr in b.attrs for b in places), absent, places[0].line if places else r.line, places))
        for attr, seen in groups.items():
            stated, absent, line, places = seen[0]
            if absent and not any(s[0] for s in seen):
                if kind == "aws_cloudfront_distribution" and (not places or any(b.attrs.get("cloudfront_default_certificate", ("",))[0] == "true" for b in places)): continue   # the default certificate is handled by its own rule
                if kind == "ncloud_lb_listener" and not re.search(r"HTTPS|TLS", r.attrs.get("protocol", ("",))[0]): continue
                yield report(line, absent)
        if kind in _BY_PROVIDER:
            attr, safe, why = _BY_PROVIDER[kind]
            if attr in r.attrs:
                bad = _bad(_V, r.attrs[attr][0])
                if bad and kind != "azurerm_storage_account": yield report(r.attrs[attr][1], bad, r.attrs[attr][0].strip('" '))
            elif major is not None and major < safe: yield report(r.line, why)
        if kind in _ELB:
            protocol = r.attrs.get("protocol", ("",))[0].strip('"').upper()
            if "ssl_policy" in r.attrs:
                why = _bad(_E, r.attrs["ssl_policy"][0])
                if why: yield report(r.attrs["ssl_policy"][1], why, r.attrs["ssl_policy"][0].strip('" '))
            elif protocol in ("HTTPS", "TLS"): yield report(r.line, "the default policy ELBSecurityPolicy-2016-08 accepts TLS 1.0")
        if kind == "aws_load_balancer_policy":
            for b in r.find("policy_attribute"):
                name, value = (b.attrs.get(k, ("", b.line))[0].strip('"') for k in ("name", "value"))
                if name == "Reference-Security-Policy" and _bad(_E, value): yield report(b.line, _bad(_E, value), value)
        if kind == "azurerm_api_management":
            for b in r.find("security"):
                for k, (v, line) in b.attrs.items():
                    if v.strip('" ').lower() == "true" and re.search(r"ssl3|tls_?1?[01]|tls1[01]|triple_des|_3des", k): yield report(line, f"{k} is enabled", k)
        if kind == "azurerm_application_gateway":
            for b in r.find("ssl_policy") + r.find("ssl_profile", "ssl_policy"):
                name = b.attrs.get("policy_name", ("", 0))
                if re.search(r"AppGwSslPolicy(?:20150501|20170401)(?!S)", name[0]): yield report(name[1], f"policy {name[0].strip(chr(34))} accepts TLS versions before 1.2", name[0].strip('"'))
                low = b.attrs.get("min_protocol_version", ("", 0))
                if _bad(_V, low[0]): yield report(low[1], _bad(_V, low[0]), low[0].strip('"'))
            if not r.find("ssl_policy") and not r.find("ssl_profile", "ssl_policy") and any(b.attrs.get("protocol", ("",))[0].strip('"').lower() == "https" for b in r.find("http_listener")):
                yield report(r.line, "without an ssl_policy, the gateway may use a predefined policy that accepts TLS 1.0")
        if kind.startswith("azurerm_cdn_") or kind.startswith("azurerm_frontdoor") or kind.startswith("azurerm_cdn_frontdoor"):
            for b in r.walk():
                for k in ("tls_version", "minimum_tls_version"):
                    if k in b.attrs and _bad(_V, b.attrs[k][0]): yield report(b.attrs[k][1], _bad(_V, b.attrs[k][0]), b.attrs[k][0].strip('"'))
        if kind == "nifcloud_load_balancer" or kind == "nifcloud_elb":
            name = r.attrs.get("ssl_policy_name")
            if name and "443" in " ".join(v for v, _ in r.attrs.values()) and (name[0].strip() == '""' or re.search(r"Ciphers [ABC] ver", name[0])): yield report(name[1], "the cipher policy accepts TLS versions before 1.2", name[0].strip('"'))
        if kind == "google_dns_managed_zone":
            for b in r.find("dnssec_config", "default_key_specs"):
                v = b.attrs.get("algorithm")
                if v and "sha1" in v[0].lower(): yield v[1], r.line, classify("SHA1")[0]
        if kind == "tls_private_key":
            bits, curve = r.attrs.get("rsa_bits"), r.attrs.get("ecdsa_curve")
            algo = r.attrs.get("algorithm", ("", r.line)); family = classify(algo[0].strip('"'))
            if family:
                n = int(re.sub(r"\D", "", bits[0]) or 0) if bits and family[0].family == "RSA" else curve_bits(curve[0].strip('"')) if curve else None
                yield (bits or curve or algo)[1], r.line, with_key_bits(family[0], n)


# ---- CloudFormation: (resource type) -> (path, property, kind, absent text)
CFN = {"AWS::CloudFront::Distribution": (("DistributionConfig", "ViewerCertificate"), "MinimumProtocolVersion", _V, "CloudFront uses TLSv1 when no minimum protocol version is set"),
       "AWS::ApiGateway::DomainName": ((), "SecurityPolicy", _V, "without a security policy, the API Gateway domain may accept TLS 1.0"),
       "AWS::ApiGatewayV2::DomainName": (("DomainNameConfigurations", "*"), "SecurityPolicy", _V, None),
       "AWS::Serverless::Api": (("Domain",), "SecurityPolicy", _V, "without a security policy, the API Gateway domain may accept TLS 1.0"),
       "AWS::Serverless::HttpApi": (("Domain",), "SecurityPolicy", _V, "without a security policy, the API Gateway domain may accept TLS 1.0"),
       "AWS::Elasticsearch::Domain": (("DomainEndpointOptions",), "TLSSecurityPolicy", _V, "the default policy of the domain endpoint accepts TLS 1.0"),
       "AWS::OpenSearchService::Domain": (("DomainEndpointOptions",), "TLSSecurityPolicy", _V, "the default policy of the domain endpoint accepts TLS 1.0"),
       "AWS::ElasticLoadBalancingV2::Listener": ((), "SslPolicy", _E, "the default policy ELBSecurityPolicy-2016-08 accepts TLS 1.0")}
_OPTIONAL = {"AWS::Serverless::Api", "AWS::Serverless::HttpApi"}


def _pair(node, key):
    for k, v in node.value if node is not None and node.id == "mapping" else ():
        if getattr(k, "value", None) == key: return k, v
    return None, None


def _get(node, key):
    return _pair(node, key)[1]


def _entries(node):
    return node.value if node is not None and node.id == "sequence" else []


def _classic_elb(props, head):
    """Classic load balancer: the TLS policy is a named policy that the listener has to reference."""
    kind = "AWS::ElasticLoadBalancing::LoadBalancer"
    policies = {}
    for p in _entries(_get(props, "Policies")):
        attributes = {getattr(_get(a, "Name"), "value", None): _get(a, "Value") for a in _entries(_get(p, "Attributes"))}
        policies[getattr(_get(p, "PolicyName"), "value", None)] = (p, getattr(_get(p, "PolicyType"), "value", ""), attributes)
        reference = attributes.get("Reference-Security-Policy")
        if reference is not None and reference.id == "scalar" and _bad(_E, reference.value): yield reference.start_mark.line + 1, head, _tls(f"{kind}: {_bad(_E, reference.value)}", reference.value)
        for name, v in attributes.items():
            if re.fullmatch(r"Protocol-(?:SSLv[23]|TLSv1(?:\.1)?)", str(name)) and str(getattr(v, "value", "")).lower() == "true": yield v.start_mark.line + 1, head, _tls(f"{kind}: {name} is enabled", name)
    key, listeners = _pair(props, "Listeners")
    for x in _entries(listeners):
        if str(getattr(_get(x, "Protocol"), "value", "")).upper() not in ("HTTPS", "SSL"): continue
        names = _get(x, "PolicyNames")
        if names is not None and names.id != "sequence": continue                               # an intrinsic function
        used = [policies.get(getattr(n, "value", None)) for n in _entries(names)]
        if any(u is None for u in used) and any((n.tag or "").startswith("!") for n in _entries(names)): continue
        if not any(u and u[1] == "SSLNegotiationPolicyType" and (u[2].get("Reference-Security-Policy") is not None or any(str(a).startswith("Protocol-") for a in u[2])) for u in used):
            yield x.start_mark.line + 1, key.start_mark.line + 1, _tls(f"{kind}: without a negotiation policy, the listener uses ELBSecurityPolicy-2016-08, which accepts TLS 1.0", "default")


def _cloudformation(text):
    try: docs = list(yaml.compose_all(text))
    except (yaml.YAMLError, RecursionError, ValueError): return
    for doc in docs:
        resources = _get(doc, "Resources")
        if resources is None or resources.id != "mapping": continue
        for name, body in resources.value:
            kind, props, head = getattr(_get(body, "Type"), "value", None), _get(body, "Properties"), name.start_mark.line + 1
            if kind == "AWS::ElasticLoadBalancing::LoadBalancer": yield from _classic_elb(props, head)
            rule = CFN.get(kind) if isinstance(kind, str) else None
            if rule is None: continue
            path, prop, how, absent = rule; level = [props]
            at, node = _pair(body, "Type")[0].start_mark.line + 1, props                        # an absent attribute is reported at the innermost block that exists
            for step in path:
                key, node = _pair(node, step)
                if key is None: break
                at = key.start_mark.line + 1
            for step in path: level = [x for n in level for x in ((n.value if n is not None and n.id == "sequence" else []) if step == "*" else [_get(n, step)]) if x is not None]
            values = [v for n in level for v in [_get(n, prop)] if v is not None]
            for v in values:
                why = _bad(how, v.value) if v.id == "scalar" and not (v.tag or "").startswith("!") else None
                if why: yield v.start_mark.line + 1, head, _tls(f"{kind}: {why}", v.value)
            if values or absent is None or kind in _OPTIONAL and not level: continue
            if kind.endswith("Listener") and str(getattr(_get(props, "Protocol"), "value", "")).upper() not in ("HTTPS", "TLS"): continue
            if kind.endswith("Distribution") and not any(_get(n, k) for n in level for k in ("AcmCertificateArn", "IamCertificateId")): continue
            yield at, head, _tls(f"{kind}: {absent}", "default")


def analyze(comment_free, extension):
    """Yield (line, first line of the resource, Asset)."""
    if extension == ".tf": yield from _terraform(parse_hcl(comment_free))
    elif extension in (".yaml", ".yml", ".json") and "AWS::" in comment_free: yield from _cloudformation(comment_free)
