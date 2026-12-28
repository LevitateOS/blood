#!/usr/bin/env python3
"""Rust vs Blood on an installed LevitateOS computer, as an ordinary user.

Put the stripped programs beside this file as R-<name> (Rust) and B-<name> (Blood), with
busybox-static, in a new folder under /tmp, and run it on the fast cores:
    SEED=<base64 of 32 bytes, a throwaway key> taskset -c 0-7 python3 on_levitateos.py start|work|crypto 1
Rust and Blood take turns, so that neither gets the warmer machine. It writes only beside itself.
"""
import os,sys,json,subprocess,time,statistics as st,socket,pty,select,tempfile
D=os.path.dirname(os.path.abspath(__file__));part=sys.argv[1]
W=tempfile.mkdtemp(prefix="w-",dir=D);HOME=W+"/home";os.makedirs(HOME)
E0={**os.environ,"HOME":HOME,"XDG_STATE_HOME":HOME+"/s","XDG_CONFIG_HOME":HOME+"/c","XDG_DATA_HOME":HOME+"/d"}
NUL=subprocess.DEVNULL;out={}
def once(cmd,env,inp):
    t=time.perf_counter_ns();p=subprocess.run(cmd,env=env,input=inp,stdin=None if inp else NUL,stdout=NUL,stderr=NUL);return (time.perf_counter_ns()-t)/1e6,p.returncode
def job(label,name,args,runs,envR=None,envB=None,inp=None,argsB=None):
    c={"R":([f"{D}/R-{name}",*args],envR or E0),"B":([f"{D}/B-{name}",*(argsB or args)],envB or envR or E0)};T={"R":[],"B":[]};rc={}
    for k in "RB":
        for _ in range(4): once(*c[k],inp)
    for i in range(runs):
        for k in ("RB" if i%2 else "BR"):
            ms,r=once(*c[k],inp);T[k].append(ms);rc[k]=r
    h=runs//2;m={k:st.median(v) for k,v in T.items()}
    halves=[st.median(T["R"][:h])/st.median(T["B"][:h]),st.median(T["R"][h:])/st.median(T["B"][h:])]
    out[label]=dict(rust=round(m["R"],3),blood=round(m["B"],3),ratio=round(m["R"]/m["B"],3),halves=[round(x,3) for x in halves],rc=rc,runs=runs)
    print(f'{label:26s} rust {m["R"]:9.3f}  blood {m["B"]:9.3f}  x{m["R"]/m["B"]:.3f}  halves {halves[0]:.3f} {halves[1]:.3f} rc {rc["R"]},{rc["B"]}',flush=True)
def fw(tag,text):
    b=f"{W}/{tag}";[os.makedirs(b+x) for x in("/state","/run")];open(b+"/recfirewall.toml","w").write(text)
    return {**E0,"RECFIREWALL_CONFIG":b+"/recfirewall.toml","RECFIREWALL_STATE_DIR":b+"/state","RECFIREWALL_RUN_DIR":b+"/run","RECFIREWALL_FIREWALLD_ETC":b+"/firewalld"}
if part=="start":
    for n in "guest levitate-release-key fstab iso agent agent-launcher agent-start agent-check firewall init part boot init-boot strap chroot setup ab mcp install-split update power".split(): job("start "+n,n,["--version"],200)
if part=="work":
    pass
    job("agent list","agent",["list","--json"],100,envR=dict(os.environ));job("agent-start find sh","agent-start",["--find","sh"],200,envR=dict(os.environ))
    ship='[[open]]\nport = "22/tcp"\nfrom = "anywhere"\nwhy = "SSH"\n\n[[open]]\nport = "5353/udp"\nfrom = "multicast"\nwhy = "mDNS"\n'
    hund="".join(f'[[open]]\nport = "{20000+i}/tcp"\nfrom = "private"\nwhy = "Service {i}"\n\n' for i in range(100))
    a,b,c,d=fw("a",ship),fw("b",ship),fw("c",hund),fw("d",hund)
    job("firewall state","firewall",["state","--json"],60,a,b)
    job("firewall preview 100","firewall",["change","open","8096/tcp","--from","private","--why","Jellyfin","--preview","--json"],60,c,d)
    job("firewall check","firewall",["check","8096/tcp","--from","192.168.1.20","--json"],60,a,b)
    m=W+"/mods/6.12.0";os.makedirs(m);[open(f"{m}/{x}","w").close() for x in("modules.order","modules.builtin.modinfo","modules.dep")]
    open(m+"/modules.builtin","w").write("".join(f"kernel/drivers/{x}.ko\n" for x in "virtio virtio_ring virtio_pci scsi_mod cdrom sr_mod sd_mod virtio_scsi isofs libata libahci ahci virtio_blk loop overlay".split()))
    ia=["build-tiny","-q","--modules-dir",m,"--busybox",D+"/busybox-static","--iso-label","TESTISO","-o"]
    job("init build","init",ia+[W+"/r.img"],60,argsB=ia+[W+"/b.img"]);print("init sizes",os.path.getsize(W+"/r.img"),os.path.getsize(W+"/b.img"))
    job("part list disks","part",["list-disks","--json"],60)
    job("ab status","ab",["status","--json"],15)
    pl='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"b","version":"1"}}}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n'
    job("mcp tools","mcp",[],100,inp=pl.encode())
    os.makedirs(W+"/k");os.makedirs(W+"/us");job("update check","update",["check","--json"],100,envR={**E0,"RECUPDATE_KEYS_DIR":W+"/k","RECUPDATE_STATE_DIR":W+"/us"})
if part=="crypto":
    n="levitate-release-key";k,pub=W+"/t.key",W+"/t.pub";R,B=f"{D}/R-{n}",f"{D}/B-{n}"
    r=subprocess.run([R,"--help"],capture_output=True,text=True).stdout
    key=os.environ["SEED"];open(k,"w").write(key+"\n");os.chmod(k,0o600)
    p=subprocess.run([R,"public",k],capture_output=True,text=True);p=p if p.returncode==0 else subprocess.run([R,"public","--allow-plain-key",k],capture_output=True,text=True)
    print("pub rc",p.returncode,p.stderr[:200]);open(pub,"w").write(p.stdout)
    big,med=W+"/big",W+"/med";bl=os.urandom(1<<20);open(big,"wb").write(bl*64);open(med,"wb").write(bl)
    job("sign 64M",n,["sign","--allow-plain-key",k,big],9);job("verify 64M",n,["verify",big,pub],9)
    subprocess.run([R,"sign","--allow-plain-key",k,med],stdout=NUL,stderr=NUL);job("verify 1M",n,["verify",med,pub],60)
    def ask(cmd,pairs):
        t=time.perf_counter();pid,fd=pty.fork()
        if pid==0:os.execv(cmd[0],cmd)
        o=b"";i=0
        while True:
            try:d=os.read(fd,4096)
            except OSError:break
            if not d:break
            o+=d
            while i<len(pairs) and pairs[i][0].encode() in o: o=o.split(pairs[i][0].encode(),1)[1];os.write(fd,pairs[i][1].encode()+b"\n");i+=1
        _,s=os.waitpid(pid,0);return time.perf_counter()-t,s
    pw="correct-horse-battery-staple";T={x:[] for x in("eR","eB","dR","dB")};bad=0
    for i in range(5):
        for q,b in (("R",R),("B",B)):
            f=f"{W}/{q}{i}.age";t,s=ask([b,"encrypt",k,"--out",f,"--name","b"],[("New passphrase",pw),("again:",pw)]);T["e"+q].append(t);bad+=s!=0
            t,s=ask([b,"public",f],[("Passphrase for",pw)]);T["d"+q].append(t);bad+=s!=0
    M={x:st.median(v)*1000 for x,v in T.items()};out["lock key"]=dict(rust=M["eR"],blood=M["eB"],ratio=M["eR"]/M["eB"],bad=bad);out["open key"]=dict(rust=M["dR"],blood=M["dB"],ratio=M["dR"]/M["dB"],bad=bad);print(out["lock key"],out["open key"])
    q=[b'{"execute":"guest-ping"}\n',b'{"execute":"guest-sync","arguments":{"id":123456}}\n',b'{"execute":"guest-sync-delimited","arguments":{"id":789012}}\n',b'{"execute":"guest-info"}\n']
    def ga(x,i):
        sp=f"{W}/g{x}{i}";s=socket.socket(socket.AF_UNIX);s.bind(sp);s.listen(1);p=subprocess.Popen([f"{D}/{x}-guest","--port",sp],stderr=NUL);c,_=s.accept();f=c.makefile("rb")
        for j in range(200):c.sendall(q[j&3]);f.readline()
        t=time.perf_counter()
        for j in range(20000):c.sendall(q[j&3]);f.readline()
        t=time.perf_counter()-t;f.close();c.close();s.close();p.wait(5);return t*1000
    G={"R":[],"B":[]}
    for i in range(5):
        for x in("RB" if i%2 else "BR"):G[x].append(ga(x,i))
    out["guest 20k answers"]=dict(rust=st.median(G["R"]),blood=st.median(G["B"]),ratio=st.median(G["R"])/st.median(G["B"]));print(out["guest 20k answers"])
json.dump(out,open(f"{D}/out-{part}-{sys.argv[2]}.json","w"),indent=1)
