# Created and owned by Shoukhin.
import json,re,math
from pathlib import Path
def ident(x):
    if not isinstance(x,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",x):raise ValueError("invalid identifier")
    return x
def num(x,lo=0,hi=2**64-1):
    if isinstance(x,str) and re.fullmatch(r"[0-9]{1,20}",x):x=int(x)
    if type(x) is not int or not lo<=x<=hi:raise ValueError("invalid integer")
    return x
def text(x,limit=2000):
    if not isinstance(x,str) or not x.strip() or len(x)>limit or "\x00" in x:raise ValueError("invalid text")
    return x
def rows(x,limit=1000):
    if not isinstance(x,list) or len(x)>limit:raise ValueError("invalid list")
    return x
import http.client,ssl,os,base64
from urllib.parse import urlsplit,urlencode
def get(url,path,authorization=None):
    p=urlsplit(url)
    if not isinstance(url,str) or len(url)>1000 or any(ord(c)<=32 or ord(c)==127 for c in url) or "\\" in url or p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None or p.path not in ("","/") or p.query or p.fragment:raise ValueError("HTTPS root origin required")
    headers={"Accept":"application/json","Accept-Encoding":"identity","Connection":"close"}
    if authorization:
        if len(authorization)>8192 or not authorization.isascii() or any(ord(c)<32 or ord(c)==127 for c in authorization):raise ValueError("invalid authorization")
        headers["Authorization"]=authorization
    c=http.client.HTTPSConnection(p.hostname,p.port or 443,timeout=10,context=ssl.create_default_context())
    try:
        c.request("GET",path,headers=headers);r=c.getresponse()
        if r.status!=200 or r.getheader("Content-Encoding","identity").lower()!="identity":raise ValueError("request refused")
        b=r.read(2097153)
        if len(b)>2097152:raise ValueError("response limit")
        return json.loads(b.decode("utf-8"))
    finally:c.close()
def router_auth():
    u=os.environ.get("ROUTEROS_USER");p=os.environ.get("ROUTEROS_PASSWORD")
    if not u or p is None or ":" in u or len(u)+len(p)>4096:raise ValueError("read-only credentials required")
    return "Basic "+base64.b64encode((u+":"+p).encode()).decode()
from collections import Counter
def flag(x):
    if x in ("true",True):return True
    if x in ("false",False):return False
    if x is None:return None
    raise ValueError("invalid flag")
def counts(xs,key,allowed):
    out=Counter()
    for x in xs:
        k=x.get(key);out[k if isinstance(k,str) and k in allowed else "other"]+=1
    return dict(sorted(out.items()))
def run(d):
    i,r,f=(rows(d[k],2000) for k in ("interfaces","routes","filter"))
    return {"interfaces":{"count":len(i),"types":counts(i,"type",{"ether","bridge","vlan","wireguard","pppoe-out","wlan"}),"disabled":sum(flag(x.get("disabled")) is True for x in i)},"routes":{"count":len(r),"active":sum(flag(x.get("active")) is True for x in r)},"filter":{"count":len(f),"chains":counts(f,"chain",{"input","forward","output"}),"actions":counts(f,"action",{"accept","drop","reject","fasttrack-connection","log","jump","return"}),"disabled":sum(flag(x.get("disabled")) is True for x in f)}}
def collect(url):
    auth=router_auth()
    return run({k:get(url,p,auth) for k,p in (("interfaces","/rest/interface"),("routes","/rest/ip/route"),("filter","/rest/ip/firewall/filter"))})
