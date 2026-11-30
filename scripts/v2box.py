"""Conservative Clash to V2BOX converter. Never executes upstream content."""
import base64, ipaddress, json, os, pathlib, re, sys, uuid
from urllib.request import urlopen
from urllib.parse import quote, urlencode
import yaml
BASE = "https://api.github.com/repos/free-nodes/clashfree"
def get(url):
    with urlopen(url, timeout=40) as r:
        data = r.read(8_000_001)
    if len(data) > 8_000_000: raise ValueError("source too large")
    return data
def b64(s):
    return base64.b64encode(s.encode()).decode()
def convert(p):
    if not isinstance(p, dict): raise ValueError("not mapping")
    host = str(p["server"]).strip()
    # Literal public addresses only: no DNS rebinding or ambiguous numeric hosts.
    ip = ipaddress.ip_address(host)
    if not ip.is_global or ip.is_multicast: raise ValueError("non-public IP")
    port = p["port"]
    if isinstance(port, bool) or not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("bad port")
    t = p["type"]
    net = p.get("network", "tcp")
    if net not in ("tcp", "ws"): raise ValueError("unsupported transport")
    if any(p.get(k) for k in ("plugin", "reality-opts", "grpc-opts", "http-opts", "h2-opts")):
        raise ValueError("unsupported options")
    if p.get("skip-cert-verify"): raise ValueError("insecure TLS")
    name = quote(str(p.get("name", t)), safe="")
    addr = ("[" + host + "]") if ip.version == 6 else host
    def secret(k):
        s = p[k]
        if not isinstance(s, str) or not s or any(ord(c)<32 for c in s): raise ValueError("bad credential")
        return s
    ws = p.get("ws-opts", {})
    path = ws.get("path", "/")
    headers = ws.get("headers", {})
    if set(headers) - {"Host"}: raise ValueError("unsupported WS headers")
    if t == "ss":
        if net != "tcp": raise ValueError("SS transport")
        cipher = secret("cipher")
        if cipher not in ("aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305"): raise ValueError("cipher")
        return "ss://" + b64(cipher + ":" + secret("password")) + "@" + addr + ":" + str(port) + "#" + name
    if t in ("vmess", "vless"):
        uid = str(uuid.UUID(secret("uuid")))
    if t == "vmess":
        if int(p.get("alterId", 0)) != 0: raise ValueError("legacy VMess")
        obj = dict(v="2",ps=str(p.get("name","vmess")),add=host,port=str(port),id=uid,aid="0",
                   scy=p.get("cipher","auto"),net=net,type="none",host=headers.get("Host",""),
                   path=path if net=="ws" else "",tls="tls" if p.get("tls") else "",
                   sni=p.get("servername",""))
        return "vmess://" + b64(json.dumps(obj,ensure_ascii=False))
    if t not in ("vless","trojan"): raise ValueError("unsupported protocol")
    q = {"type":net,"security":"tls" if t=="trojan" or p.get("tls") else "none"}
    if p.get("servername"): q["sni"]=p["servername"]
    if p.get("alpn"): q["alpn"]=",".join(p["alpn"])
    if net=="ws": q.update(path=path,host=headers.get("Host",""))
    if t=="vless":
        q["encryption"]="none"
        if p.get("flow"): q["flow"]=p["flow"]
    credential = uid if t=="vless" else secret("password")
    return t + "://" + quote(credential,safe="") + "@" + addr + ":" + str(port) + "?" + urlencode(q) + "#" + name
def main():
    # Resolve one upstream commit; all files are read from that immutable snapshot.
    commit = json.loads(get(BASE + "/commits/main"))["sha"]
    tree = json.loads(get(BASE + "/git/trees/" + commit + "?recursive=1"))
    if tree.get("truncated"): raise ValueError("truncated source tree")
    files = sorted(x["path"] for x in tree["tree"] if x["type"]=="blob" and re.fullmatch(r"clash\d{8}\.ya?ml",x["path"]))
    if not files: raise ValueError("no source files")
    links, rejected = set(), 0
    for file in files:
        doc = yaml.safe_load(get("https://raw.githubusercontent.com/free-nodes/clashfree/" + commit + "/" + file))
        for p in doc.get("proxies",[]):
            try: links.add(convert(p))
            except (ValueError,KeyError,TypeError,AttributeError): rejected += 1
    print(json.dumps(dict(source_commit=commit,files=len(files),valid=len(links),rejected=rejected)))
    if not links:
        raise SystemExit("Zero valid nodes; existing subscription untouched")
    out=pathlib.Path("docs"); out.mkdir(exist_ok=True)
    temp=out/"subscription.txt.tmp"
    temp.write_text(b64("\n".join(sorted(links))),encoding="utf-8")
    os.replace(temp,out/"subscription.txt")
    (out/".nojekyll").touch()
if __name__=="__main__": main()
