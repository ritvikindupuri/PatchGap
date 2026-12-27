"""Curated detection templates and compensating controls.

Templates hold only short detection indicators. Test events are synthetic log records
built from those indicators with inert placeholder values.
"""

from __future__ import annotations

from typing import Any

WEB = {"category": "webserver"}
PROC = {"category": "process_creation", "product": "linux"}
NET = {"category": "network_connection", "product": "linux"}

WEB_FIELDS = ["cs-uri-stem", "cs-uri-query", "cs-user-agent", "cs-referer", "cs-cookie", "cs-content-type", "cs-headers"]


def web_any(values: list[str], fields: list[str] | None = None) -> dict[str, Any]:
    det: dict[str, Any] = {f"selection_{f.replace('cs-', '').replace('-', '_')}": {f"{f}|contains": list(values)}
                           for f in (fields or ["cs-uri-stem", "cs-uri-query", "cs-user-agent", "cs-referer", "cs-cookie", "cs-headers"])}
    det["condition"] = "1 of selection_*"
    return det


def web(path: str = "/", query: str = "", method: str = "GET", ua: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        status: int = 200, **extra: Any) -> dict[str, Any]:
    e = {"category": "webserver", "cs-method": method, "cs-uri-stem": path, "cs-uri-query": query,
         "cs-user-agent": ua, "cs-referer": "", "cs-cookie": "", "cs-content-type": "", "cs-headers": "",
         "sc-status": status, "c-ip": "198.51.100.23"}
    for k, v in extra.items():
        e["cs-" + k.replace("_", "-")] = v
    return e


def proc(parent: str, image: str, cmd: str = "", user: str = "app") -> dict[str, Any]:
    return {"category": "process_creation", "ParentImage": parent, "Image": image, "CommandLine": cmd or image, "User": user}


def net(image: str, port: int, ip: str = "203.0.113.50") -> dict[str, Any]:
    return {"category": "network_connection", "Image": image, "DestinationPort": port, "DestinationIp": ip}


def shell_child(parents: list[str]) -> dict[str, Any]:
    return {
        "selection_parent": {"ParentImage|endswith": [f"/{p}" for p in parents]},
        "selection_child": {"Image|endswith": ["/sh", "/bash", "/dash", "/curl", "/wget", "/nc"]},
        "condition": "selection_parent and selection_child",
    }


def T(key, title, cves, logsource, detection, attacks, benign, controls, attack_tags=(), level="high",
      confidence="high", note=""):
    return {"key": key, "title": title, "cves": list(cves), "logsource": logsource, "detection": detection,
            "attacks": attacks, "benign": benign, "controls": list(controls), "attack_tags": list(attack_tags),
            "level": level, "confidence": confidence, "note": note}


def C(kind: str, title: str, detail: str, spec: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"kind": kind, "title": title, "detail": detail, "spec": spec or {}}


def waf(values: list[str], where: str = "ARGS|REQUEST_HEADERS|REQUEST_URI") -> dict[str, Any]:
    return C("waf", "WAF virtual patch", "Block requests carrying the same indicators at the edge.",
             {"values": values, "where": where})


def egress(ports: list[int], why: str) -> dict[str, Any]:
    return C("network", "Restrict outbound traffic", why, {"deny_egress_ports": ports})


def ingress(ports: list[int], why: str) -> dict[str, Any]:
    return C("network", "Restrict inbound access", why, {"restrict_ingress_ports": ports})


def admit() -> dict[str, Any]:
    return C("admission", "Kubernetes admission guard",
             "Stop new workloads from being scheduled with the affected image while the fix is pending.")


def config(title: str, detail: str) -> dict[str, Any]:
    return C("config", title, detail)


LOG4J = ["${jndi:", "%24%7bjndi", "${${lower:", "${${upper:", "${${::-"]
SPRING = ["class.module.classLoader", "class%2emodule%2eclassloader", "class.module.classloader.resources"]
TEXT4 = ["${script:", "${url:", "${dns:", "%24%7bscript", "%24%7burl"]
SHELLSHOCK = ["() {", "()%20%7b", "%28%29%20%7b", "()%7b"]
TRAVERSAL = ["/../", "..%2f", "%2e%2e/", "%2e%2e%2f", ".%2e/", "%2e./", "..%252f", "%%32%65%%32%65"]

CURATED: list[dict[str, Any]] = [
    T("log4shell", "Log4j JNDI lookup in web request", ["CVE-2021-44228", "CVE-2021-45046"], WEB,
      web_any(LOG4J),
      [web("/api/login", ua="${jndi:ldap://example.invalid/x}"),
       web("/search", query="q=%24%7Bjndi:ldap://example.invalid%7D"),
       web("/", referer="${${lower:j}ndi:ldap://example.invalid}"),
       web("/cart", cookie="sid=${JNDI:rmi://example.invalid/a}"),
       web("/health", headers="X-Api-Version: ${jndi:dns://example.invalid}")],
      [web("/docs/jndi", query="topic=jndi-overview"), web("/template", query="name=${username}"),
       web("/api/items", ua="jndi-monitor/1.2")],
      [waf(LOG4J), egress([389, 636, 1099, 1389], "Block outbound LDAP and RMI from the service."),
       config("Disable message lookups", "Remove the JndiLookup class or set the vendor-recommended mitigation until upgraded."), admit()],
      ["attack.t1190"], "critical"),
    T("log4shell-egress", "Java process connecting to LDAP or RMI", ["CVE-2021-44228", "CVE-2021-45046"], NET,
      {"selection": {"Image|endswith": "/java", "DestinationPort": [389, 636, 1099, 1389]}, "condition": "selection"},
      [net("/usr/bin/java", 1389), net("/opt/jdk/bin/java", 389), net("/usr/lib/jvm/bin/java", 1099)],
      [net("/usr/bin/java", 5432), net("/usr/sbin/sssd_be", 389), net("/usr/bin/java", 443)],
      [], ["attack.t1105"], "medium", "medium", "Allowlist legitimate LDAP integrations before deploying."),
    T("spring4shell", "Spring classLoader binding attempt", ["CVE-2022-22965"], WEB,
      web_any(SPRING, ["cs-uri-query", "cs-uri-stem", "cs-headers"]),
      [web("/greeting", query="class.module.classLoader.resources.context=x", method="POST"),
       web("/form", query="class%2Emodule%2EclassLoader.x=1"),
       web("/app", headers="class.module.classLoader.x: 1")],
      [web("/courses", query="class=module1&loader=2"), web("/docs/classloader", query="page=2")],
      [waf(SPRING), config("Disallow class fields", "Set disallowedFields for class.* on the application's data binder."), admit()],
      ["attack.t1190"], "critical"),
    T("text4shell", "Commons Text interpolation lookup", ["CVE-2022-42889"], WEB,
      web_any(TEXT4, ["cs-uri-query", "cs-uri-stem", "cs-user-agent", "cs-headers"]),
      [web("/search", query="q=${script:javascript:1}"), web("/x", ua="${url:UTF-8:http://example.invalid}"),
       web("/render", query="t=%24%7Bscript%3Aplaceholder%7D")],
      [web("/search", query="q=script+url"), web("/tpl", query="t=${name}")],
      [waf(TEXT4), admit()], ["attack.t1190"]),
    T("struts-ognl", "Struts OGNL expression in Content-Type", ["CVE-2017-5638"], WEB,
      {"selection": {"cs-content-type|contains": ["%{", "#cmd", "#context", "_memberAccess", "@ognl."]}, "condition": "selection"},
      [web("/upload.action", method="POST", content_type="%{#context['placeholder']}"),
       web("/index.action", method="POST", content_type="multipart/form-data; #cmd=placeholder"),
       web("/a.action", method="POST", content_type="%{(#_memberAccess)}")],
      [web("/upload.action", method="POST", content_type="multipart/form-data; boundary=----abc"),
       web("/api", method="POST", content_type="application/json")],
      [waf(["%{", "_memberAccess", "#context"], "REQUEST_HEADERS:Content-Type"), admit()], ["attack.t1190"], "critical"),
    T("apache-traversal", "Apache encoded path traversal", ["CVE-2021-41773", "CVE-2021-42013"], WEB,
      {"selection_dir": {"cs-uri-stem|startswith": ["/cgi-bin/", "/icons/"]},
       "selection_trav": {"cs-uri-stem|contains": [".%2e", "%2e%2e", "%2e.", "%%32%65", ".%%32e"]},
       "condition": "selection_dir and selection_trav"},
      [web("/cgi-bin/.%2e/.%2e/etc/placeholder"), web("/icons/%2e%2e/%2e%2e/placeholder"),
       web("/cgi-bin/.%%32e/.%%32e/placeholder", method="POST")],
      [web("/cgi-bin/status"), web("/icons/logo.png"), web("/static/app..min.js")],
      [waf([".%2e", "%2e%2e", "%%32%65"], "REQUEST_URI_RAW"),
       config("Deny filesystem root", "Set 'Require all denied' on the root directory and disable mod_cgi if unused.")],
      ["attack.t1190"], "critical"),
    T("shellshock", "Shellshock function definition in HTTP header", ["CVE-2014-6271", "CVE-2014-7169"], WEB,
      web_any(SHELLSHOCK, ["cs-user-agent", "cs-referer", "cs-cookie", "cs-headers"]),
      [web("/cgi-bin/test.cgi", ua="() { :; }; placeholder"), web("/cgi-bin/x", referer="() { :;}; placeholder"),
       web("/", cookie="a=()%20%7bplaceholder")],
      [web("/docs", ua="curl/8.5.0"), web("/fn", referer="https://example.com/docs?fn=main()")],
      [waf(["() {", "()%20%7b"], "REQUEST_HEADERS"), admit()], ["attack.t1190"], "critical"),
    T("confluence-setup", "Confluence setup endpoint abuse", ["CVE-2023-22515"], WEB,
      {"selection": {"cs-uri-stem|contains": ["/server-info.action", "/setup/setupadministrator.action"]}, "condition": "selection"},
      [web("/server-info.action", query="bootstrapStatusProvider.applicationConfig.setupComplete=false"),
       web("/setup/setupadministrator.action", method="POST")],
      [web("/dashboard.action"), web("/display/ENG/setup-guide"), web("/rest/api/server-info")],
      [waf(["/server-info.action", "/setup/setupadministrator.action"], "REQUEST_FILENAME"),
       ingress([8090], "Allow Confluence only from the corporate network or VPN.")], ["attack.t1190"], "critical"),
    T("confluence-ognl", "Confluence OGNL injection in URL path", ["CVE-2022-26134"], WEB,
      {"selection": {"cs-uri-stem|contains": ["/${", "/%24%7b", "/%24%7B"]}, "condition": "selection"},
      [web("/${placeholder}/"), web("/%24%7Bplaceholder%7D/")],
      [web("/display/TEAM/Home"), web("/pages/viewpage.action", query="pageId=1234")],
      [waf(["/${", "/%24%7b"], "REQUEST_URI_RAW"), ingress([8090], "Limit Confluence to trusted networks.")],
      ["attack.t1190"], "critical"),
    T("php-cgi", "PHP-CGI argument injection", ["CVE-2024-4577"], WEB,
      {"selection": {"cs-uri-query|contains": ["%add", "%ADd+", "allow_url_include", "auto_prepend_file"]}, "condition": "selection"},
      [web("/index.php", query="%ADd+allow_url_include%3d1", method="POST"),
       web("/php-cgi/php-cgi.exe", query="-d+auto_prepend_file%3dplaceholder")],
      [web("/index.php", query="page=add"), web("/download.php", query="file=report.pdf")],
      [waf(["%ADd", "allow_url_include", "auto_prepend_file"], "QUERY_STRING"),
       config("Disable PHP-CGI", "Move to PHP-FPM or mod_php where possible.")], ["attack.t1190"], "critical"),
    T("proxylogon", "Exchange ProxyLogon SSRF cookie", ["CVE-2021-26855"], WEB,
      {"selection": {"cs-cookie|contains": ["X-AnonResource-Backend", "X-BEResource"]}, "condition": "selection"},
      [web("/ecp/x.js", cookie="X-AnonResource=true; X-AnonResource-Backend=placeholder"),
       web("/ecp/y.js", method="POST", cookie="X-BEResource=placeholder")],
      [web("/owa/", cookie="cadata=abc"), web("/ecp/default.aspx")],
      [waf(["X-AnonResource-Backend", "X-BEResource"], "REQUEST_COOKIES_NAMES"),
       ingress([443], "Expose Exchange only through a VPN or pre-authenticated proxy.")], ["attack.t1190"], "critical"),
    T("moveit", "MOVEit Transfer web shell access", ["CVE-2023-34362"], WEB,
      {"selection_a": {"cs-uri-stem|contains": ["human2.aspx"]},
       "selection_b": {"cs-headers|contains": ["X-siLock-Comment"]}, "condition": "1 of selection_*"},
      [web("/human2.aspx", method="POST"), web("/moveitisapi/moveitisapi.dll", headers="X-siLock-Comment: placeholder")],
      [web("/human.aspx"), web("/guestaccess.aspx", method="POST")],
      [ingress([80, 443], "Disable HTTP and HTTPS access to MOVEit Transfer as the vendor advised."),
       waf(["human2.aspx"], "REQUEST_FILENAME")], ["attack.t1505.003"], "critical"),
    T("nextjs-middleware", "Next.js middleware bypass header", ["CVE-2025-29927"], WEB,
      {"selection": {"cs-headers|contains": ["x-middleware-subrequest"]}, "condition": "selection"},
      [web("/admin", headers="x-middleware-subrequest: middleware:middleware"),
       web("/dashboard", headers="X-Middleware-Subrequest: src/middleware")],
      [web("/admin", headers="x-request-id: 1234"), web("/middleware-docs")],
      [waf(["x-middleware-subrequest"], "REQUEST_HEADERS_NAMES"),
       config("Strip the header", "Remove x-middleware-subrequest from external requests at the reverse proxy."), admit()],
      ["attack.t1190"]),
    T("spring-cloud-function", "Spring Cloud Function routing expression", ["CVE-2022-22963"], WEB,
      {"selection": {"cs-headers|contains": ["spring.cloud.function.routing-expression"]}, "condition": "selection"},
      [web("/functionRouter", method="POST", headers="spring.cloud.function.routing-expression: placeholder")],
      [web("/functionRouter", method="POST", headers="spring.cloud.function.definition: uppercase")],
      [waf(["spring.cloud.function.routing-expression"], "REQUEST_HEADERS_NAMES"), admit()], ["attack.t1190"], "critical"),
    T("jenkins-cli", "Jenkins CLI endpoint from outside", ["CVE-2024-23897"], WEB,
      {"selection": {"cs-uri-stem|startswith": ["/cli"], "cs-method": "POST"},
       "filter_local": {"c-ip|startswith": ["10.", "127."]}, "condition": "selection and not filter_local"},
      [web("/cli", query="remoting=false", method="POST"), web("/cli", method="POST")],
      [web("/cli", method="GET"), dict(web("/cli", method="POST"), **{"c-ip": "10.0.0.5"}), web("/job/build/1/")],
      [config("Disable the Jenkins CLI", "Turn off the Jenkins CLI until the controller is upgraded."),
       ingress([8080], "Keep Jenkins off the internet.")], ["attack.t1190"]),
    T("tomcat-put", "Tomcat partial PUT upload", ["CVE-2025-24813"], WEB,
      {"selection": {"cs-method": "PUT", "cs-headers|contains": ["content-range"]}, "condition": "selection"},
      [web("/uploads/placeholder.session", method="PUT", headers="Content-Range: bytes 0-10/100")],
      [web("/api/items/4", method="PUT"), web("/video.mp4", headers="Range: bytes=0-100")],
      [config("Keep the default servlet read-only", "Ensure the Tomcat default servlet readonly setting stays true."), admit()],
      ["attack.t1190"]),
    T("activemq-shell", "ActiveMQ spawning a shell", ["CVE-2023-46604"], PROC, shell_child(["java"]),
      [proc("/usr/bin/java", "/bin/sh", "sh -c placeholder"), proc("/opt/java/bin/java", "/usr/bin/curl", "curl http://example.invalid")],
      [proc("/usr/bin/java", "/usr/bin/java"), proc("/bin/bash", "/usr/bin/curl")],
      [ingress([61616], "Allow the OpenWire port only from known broker clients."),
       egress([80, 443], "Deny general outbound web traffic from the broker.")], ["attack.t1059.004"], "high", "medium"),
    T("pwnkit", "pkexec spawned without arguments", ["CVE-2021-4034"], PROC,
      {"selection": {"Image|endswith": "/pkexec", "CommandLine": ["(null)", "pkexec"]}, "condition": "selection"},
      [dict(proc("/bin/bash", "/usr/bin/pkexec"), CommandLine="pkexec"), dict(proc("/tmp/x", "/usr/bin/pkexec"), CommandLine="(null)")],
      [proc("/bin/bash", "/usr/bin/pkexec", "pkexec /usr/bin/id")],
      [config("Remove the SUID bit", "Run chmod 0755 /usr/bin/pkexec until polkit is patched.")], ["attack.t1068"]),
    T("xz-backdoor", "sshd spawning an unexpected child", ["CVE-2024-3094"], PROC,
      {"selection": {"ParentImage|endswith": "/sshd", "Image|endswith": ["/sh", "/bash", "/curl", "/wget"], "User": "root"},
       "condition": "selection"},
      [proc("/usr/sbin/sshd", "/bin/sh", "sh -c placeholder", user="root")],
      [proc("/usr/sbin/sshd", "/bin/bash", "-bash", user="alice"), proc("/usr/sbin/sshd", "/usr/lib/openssh/sftp-server", user="root")],
      [ingress([22], "Allow SSH only from bastion hosts."), admit()], ["attack.t1195.001"], "high", "medium"),
]

CLASS_TEMPLATES: dict[str, dict[str, Any]] = {
    "traversal": T("class-traversal", "Path traversal pattern in request", [], WEB,
                   web_any(TRAVERSAL, ["cs-uri-stem", "cs-uri-query"]),
                   [web("/download", query="file=../../placeholder"), web("/static/..%2f..%2fplaceholder"),
                    web("/view", query="p=%2e%2e%2fplaceholder")],
                   [web("/download", query="file=report.v2.pdf"), web("/blog/wait...what")],
                   [waf(TRAVERSAL, "ARGS|REQUEST_URI_RAW")], ["attack.t1190"], "medium", "low"),
    "sqli": T("class-sqli", "SQL injection pattern in request", [], WEB,
              web_any(["union select", "union%20select", "union+select", "' or '1'='1", "%27%20or%20", "sleep(", "information_schema"],
                      ["cs-uri-query", "cs-cookie", "cs-uri-stem"]),
              [web("/items", query="id=1+union+select+null"), web("/login", query="u=%27%20or%20placeholder"),
               web("/", cookie="id=1' or '1'='1")],
              [web("/search", query="q=union+station"), web("/items", query="id=42&select=name")],
              [waf(["union select", "information_schema", "sleep("], "ARGS|REQUEST_COOKIES")], ["attack.t1190"], "medium", "low"),
    "cmdi": T("class-cmdi", "Command injection pattern in request", [], WEB,
              web_any([";id", "|whoami", ";whoami", "$(", "%3bid", ";curl", "|nc ", "&&cat"], ["cs-uri-query", "cs-uri-stem"]),
              [web("/ping", query="host=example.invalid;id"), web("/tool", query="x=a|whoami"), web("/t", query="x=$(placeholder)")],
              [web("/ping", query="host=example.com"), web("/cart", query="price=$10")],
              [waf(["|whoami", ";whoami", "$(", "&&cat"], "ARGS")], ["attack.t1059"], "medium", "low"),
    "ssrf": T("class-ssrf", "SSRF toward metadata or loopback", [], WEB,
              web_any(["169.254.169.254", "metadata.google.internal", "file://", "gopher://", "http://127.0.0.1", "http://localhost"],
                      ["cs-uri-query"]),
              [web("/fetch", query="url=http://169.254.169.254/"), web("/proxy", query="u=file:///placeholder"),
               web("/img", query="src=http://127.0.0.1:8080/")],
              [web("/fetch", query="url=https://cdn.example.com/a.png"), web("/docs", query="q=metadata")],
              [waf(["169.254.169.254", "metadata.google.internal", "file://", "gopher://"], "ARGS"),
               C("network", "Block metadata access", "Deny the workload access to the cloud metadata endpoint.", {"deny_egress_cidr": "169.254.169.254/32"})],
              ["attack.t1190"], "medium", "low"),
    "rce-child": T("class-rce-child", "Application server spawning a shell", [], PROC,
                   shell_child(["java", "python3", "python", "node", "php-fpm", "httpd", "apache2", "nginx"]),
                   [proc("/usr/bin/java", "/bin/bash", "bash -c placeholder"), proc("/usr/bin/python3", "/bin/sh"),
                    proc("/usr/bin/node", "/usr/bin/wget", "wget http://example.invalid")],
                   [proc("/usr/bin/java", "/usr/bin/jcmd"), proc("/bin/bash", "/bin/sh"), proc("/usr/bin/node", "/usr/bin/node")],
                   [egress([80, 443], "Allow outbound traffic only to required destinations."), admit()],
                   ["attack.t1059.004"], "medium", "low"),
}

CWE_CLASS = {
    "CWE-22": "traversal", "CWE-23": "traversal", "CWE-27": "traversal", "CWE-36": "traversal",
    "CWE-89": "sqli",
    "CWE-77": "cmdi", "CWE-78": "cmdi",
    "CWE-918": "ssrf",
    "CWE-94": "rce-child", "CWE-502": "rce-child", "CWE-917": "rce-child", "CWE-434": "rce-child", "CWE-74": "rce-child",
}

# Known CVEs where a log-based signature would be misleading.
NO_COVERAGE = {
    "CVE-2022-37434": "Memory corruption in zlib decompression has no reliable request or process signature.",
    "CVE-2024-6387": "regreSSHion is a race condition in sshd with no dependable log signature.",
    "CVE-2023-4911": "Looney Tunables is a local glibc overflow; environment-variable indicators are rarely logged.",
    "CVE-2023-44487": "HTTP/2 Rapid Reset is a protocol-level flood best handled by rate limiting, not a single-event rule.",
    "CVE-2024-21626": "runc container escape needs runtime-specific telemetry beyond the supported log sources.",
}

NO_COVERAGE_CONTROLS = {
    "CVE-2024-6387": [ingress([22], "Allow SSH only from bastion hosts."), config("Set LoginGraceTime 0", "Vendor mitigation that removes the race at the cost of denial-of-service exposure.")],
    "CVE-2023-44487": [C("waf", "HTTP/2 stream limits", "Enable the load balancer's HTTP/2 rapid-reset protection and per-client rate limits.")],
    "CVE-2024-21626": [admit(), config("Run only trusted images", "Restrict workloads to images from the internal registry.")],
}

BY_CVE: dict[str, list[dict[str, Any]]] = {}
for _t in CURATED:
    for _c in _t["cves"]:
        BY_CVE.setdefault(_c, []).append(_t)
