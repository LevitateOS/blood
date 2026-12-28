#!/usr/bin/env python3
"""recipe, login and web on an installed LevitateOS computer: Rust (R-*) against Blood (B-*), taking turns.

Put the stripped programs beside this file as R-<Rust name> and B-<Rust name> (recipe, recipe-ginux-guard,
reclogind, reclogin-greeter, reclogin-page, recweb), with the catalog as recipes/ and tools/reclogin/assets/levitateos
as assets/ with its fonts in assets/fonts/, in a new folder under /tmp, and run it as an ordinary user:
    taskset -c 0-7 python3 on_levitateos_software.py start|recipe|login|web ROUND
start: rounds 1 and 2 are login and web, 3 and up are recipe. web: rounds below 5 are the light pages, 5 and up the
heavy ones. It writes only beside itself, and web listens on 127.0.0.1.
"""
import os,sys,json,subprocess,time,statistics as st,tempfile,http.client,re,socket,shutil
D=os.path.dirname(os.path.abspath(__file__));part=sys.argv[1]
W=tempfile.mkdtemp(prefix="w-",dir=D);NUL=subprocess.DEVNULL;out={}
def env(t):
    h=f"{W}/home{t}";os.makedirs(h,exist_ok=True)
    return {**{k:v for k,v in os.environ.items() if not k.startswith("RECIPE")},"HOME":h,"XDG_STATE_HOME":h+"/s","XDG_CONFIG_HOME":h+"/c","XDG_DATA_HOME":h+"/d","XDG_CACHE_HOME":h+"/k"}
EV={k:env(k) for k in "RB"}
def once(c,e):
    t=time.perf_counter_ns();p=subprocess.run(c,env=e,stdin=NUL,stdout=NUL,stderr=NUL);return (time.perf_counter_ns()-t)/1e6,p.returncode
def report(label,T,rc,**x):
    n=len(T["R"]);h=n//2;m={k:st.median(v) for k,v in T.items()};q=[st.median(T["R"][a:b])/st.median(T["B"][a:b]) for a,b in((0,h),(h,n))]
    out[label]=dict(rust=m["R"],blood=m["B"],ratio=m["R"]/m["B"],halves=q,rc=rc,runs=n,**x)
    print(f'{label:28s} rust {m["R"]:9.3f} blood {m["B"]:9.3f} x{m["R"]/m["B"]:.3f} halves {q[0]:.3f} {q[1]:.3f} rc {rc} {x or ""}',flush=True)
def job(label,name,args,runs):
    T={"R":[],"B":[]};rc={}
    f=args if callable(args) else (lambda k:args)
    for k in "RB":
        for _ in range(3):once([f"{D}/{k}-{name}",*f(k)],EV[k])
    for i in range(runs):
        for k in("RB" if i%2 else "BR"):
            ms,r=once([f"{D}/{k}-{name}",*f(k)],EV[k]);T[k].append(ms);rc[k]=r
    report(label,T,rc)
def text(name,args,k):return subprocess.run([f"{D}/{k}-{name}",*args],env=EV[k],stdin=NUL,capture_output=True,text=True)
if part=="start":
    for n in ("recipe recipe-ginux-guard" if sys.argv[2]>="3" else "reclogind reclogin-greeter reclogin-page recweb").split():job("start "+n,n,["--version"],200)
if part=="recipe":
    cat=["-r",D+"/recipes"]
    big=W+"/big";open(big,"wb").write(os.urandom(1<<20)*64)
    for a in(["list","--json"],["info","ripgrep","--json"],["info","firefox","--json"],["installed","--json"],["hash",big]):
        r,b=(text("recipe",cat+a,k) for k in "RB");same=r.stdout==b.stdout
        try:same=same or json.loads(r.stdout)==json.loads(b.stdout)
        except Exception:pass
        print(a[:2],"same output",same,"rc",r.returncode,b.returncode,len(r.stdout),len(b.stdout),(r.stderr+b.stderr)[:200])
    job("recipe list","recipe",cat+["list","--json"],20)
    job("recipe info ripgrep","recipe",cat+["info","ripgrep","--json"],60)
    job("recipe installed","recipe",cat+["installed","--json"],60)
    job("recipe hash 64M","recipe",["hash",big],15)
if part=="login":
    A=D+"/assets";pg=["--brand-dir",A,"--html",A+"/page/page.html","--css",A+"/page/page.css"]
    job("login check","reclogin-page",["check"]+pg,15)
    job("login preview","reclogin-page",["preview"]+pg+["--preset","login","--size","1920x1080"],10)
    job("login guide","reclogin-page",["guide"],60)
    job("greeter picture","reclogin-greeter",lambda k:["--render-png",f"{W}/{k}.png","--brand-dir",A,"--size","1920x1080"],10)
if part=="web":
    P={"R":19191,"B":19192};S={};C={};ck={}
    for k in "RB":
        t=time.perf_counter();lg=open(f"{W}/{k}.log","w+")
        S[k]=subprocess.Popen([f"{D}/{k}-recweb","--dev","--bind",f"127.0.0.1:{P[k]}"],env=EV[k],stdin=NUL,stdout=lg,stderr=lg)
        while True:
            m=re.search(r"\?token=(\S+)",open(f"{W}/{k}.log").read())
            if m:break
            if time.perf_counter()-t>10 or S[k].poll() is not None:sys.exit("no start "+k+open(f"{W}/{k}.log").read())
            time.sleep(.0005)
        print(k,"serving after ms",round((time.perf_counter()-t)*1e3,2))
        c=http.client.HTTPConnection("127.0.0.1",P[k]);c.request("GET","/?token="+m[1]);r=c.getresponse();r.read();ck[k]=(r.getheader("Set-Cookie")or"").split(";")[0];c.close();C[k]=http.client.HTTPConnection("127.0.0.1",P[k])
    def get(k,u):
        t=time.perf_counter_ns();c=C[k];c.request("GET",u,headers={"Cookie":ck[k]});r=c.getresponse();b=r.read();return (time.perf_counter_ns()-t)/1e6,r.status,len(b)
    try:
        c=C["R"];c.request("GET","/roots",headers={"Cookie":ck["R"]});css=re.search(rb'href="([^"]*\.css[^"]*)"',c.getresponse().read())[1].decode();print(css)
        light=(("/ui/ping",2000),(css,1000),("/firewall",20),("/roots",10),("/logs",20))
        heavy=(("/sources",4),("/installed",5),("/browse",6),("/storage",6),("/network",6),("/services",6))
        for u,n in(light if sys.argv[2]<"5" else heavy):
            T={"R":[],"B":[]};rc={}
            try:
                for k in "RB":
                    for _ in range(2):get(k,u)
                for i in range(n):
                    for k in("RB" if i%2 else "BR"):
                        ms,s,l=get(k,u);T[k].append(ms);rc[k]=(s,l)
                report('web '+u[:24],T,rc)
            except Exception as e:
                print("web",u,"failed",k,repr(e));C={x:http.client.HTTPConnection("127.0.0.1",P[x]) for x in "RB"}
        def rss(pid):
            t=0
            kids=[pid]+[int(x) for x in subprocess.run(["pgrep","-P",str(pid)],capture_output=True,text=True).stdout.split()]
            for q in kids:
                t+=sum(int(l.split()[1]) for l in open(f"/proc/{q}/status") if l.startswith("VmRSS:"))
            return round(t/1024,1)
        out["web memory"]={k:rss(S[k].pid) for k in "RB"};print("memory MiB",out["web memory"])
    finally:
        for p in S.values():p.terminate()
json.dump(out,open(f"{D}/out-{part}-{sys.argv[2]}.json","w"),indent=1);shutil.rmtree(W)
