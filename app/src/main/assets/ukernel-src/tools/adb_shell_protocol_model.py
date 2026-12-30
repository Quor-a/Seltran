#!/usr/bin/env python3
"""SeltranShell ADB protocol/transport own model (clean-room, phase1).
Facts from public AOSP adb docs in research/adb-shell/ (Apache-2.0,
read-only reference, no code copied). Authorized devices only: AUTH
needs known key fingerprint or explicit user confirmation.
SELinux allow-only; write/read/delete retained. GPL-3.0-or-later."""
import struct
A_CNXN,A_OPEN,A_OKAY=0x4E584E43,0x4E45504F,0x59414B4F
A_CLSE,A_WRTE,A_AUTH,A_STLS=0x45534C43,0x45545257,0x48545541,0x534C5453
COMMANDS={A_CNXN:"CNXN",A_OPEN:"OPEN",A_OKAY:"OKAY",A_CLSE:"CLSE",
          A_WRTE:"WRTE",A_AUTH:"AUTH",A_STLS:"STLS"}
A_VERSION_MIN,A_VERSION_SKIP_CHECKSUM,A_VERSION=0x01000000,0x01000001,0x01000001
MAX_PAYLOAD_V1,MAX_PAYLOAD=4*1024,1024*1024
AUTH_TOKEN,AUTH_SIGNATURE,AUTH_RSAPUBLICKEY=1,2,3
HEADER=struct.Struct("<6I")
class AdbError(Exception): pass
def checksum(p): return sum(p)&0xFFFFFFFF
def encode_frame(cmd,arg0=0,arg1=0,payload=b"",version=A_VERSION):
    if cmd not in COMMANDS: raise AdbError(f"unknown command {cmd:#x}")
    if len(payload)>MAX_PAYLOAD: raise AdbError("payload over MAX_PAYLOAD")
    crc=0 if version>=A_VERSION_SKIP_CHECKSUM else checksum(payload)
    return HEADER.pack(cmd,arg0,arg1,len(payload),crc,cmd^0xFFFFFFFF)+payload
def decode_frame(buf,version=A_VERSION):
    if len(buf)<HEADER.size: return None
    cmd,arg0,arg1,length,crc,magic=HEADER.unpack_from(buf)
    if magic!=(cmd^0xFFFFFFFF) or cmd not in COMMANDS:
        raise AdbError("invalid header: close connection")
    if length>MAX_PAYLOAD: raise AdbError("payload over MAX_PAYLOAD: close")
    if len(buf)<HEADER.size+length: return None
    payload=bytes(buf[HEADER.size:HEADER.size+length])
    if version<A_VERSION_SKIP_CHECKSUM and crc!=checksum(payload):
        raise AdbError("corrupt payload: close connection")
    return cmd,arg0,arg1,payload,HEADER.size+length

SERVICES={
 "shell":"shell PTY/raw uid2000","shell,v2":"stdin/out/err/exit/window API>=24",
 "exec":"exec no PTY binary-safe","abb":"Binder Bridge API>=30",
 "abb_exec":"abb exec","sync":"LIST/RECV/SEND/STAT write/read",
 "tcp":"forward tcp","udp":"forward udp","vsock":"forward vsock",
 "local":"unix socket","localreserved":"reserved socket",
 "localabstract":"abstract socket","localfilesystem":"fs socket",
 "dev":"device node","jdwp":"JDWP debug pid","track-jdwp":"track debuggable",
 "track-app":"track apps","framebuffer":"framebuffer","remount":"remount priv",
 "reverse":"reverse forward","host":"host server version/devices/transport",
 "root":"adbd root userdebug only","unroot":"adbd unroot",
 "tcpip":"adbd tcpip port","usb":"adbd usb","reboot":"reboot modes",
 "dns":"dns","mdns":"mdns discovery host","pair":"wireless pairing user code"}
def parse_service(dest):
    if not dest or "\x00" in dest: raise AdbError("empty/NUL destination")
    name,sep,arg=dest.partition(":")
    if name.startswith("shell,v2"): name="shell,v2"
    elif name.startswith("shell,"): name="shell"
    if name not in SERVICES: raise AdbError(f"unknown service {name!r}")
    if name in ("tcp","udp","vsock"):
        p=arg.rsplit(":",1)
        if len(p)!=2 or not p[1].isdigit() or not 0<int(p[1])<65536:
            raise AdbError(f"bad {name} destination")
    if name=="jdwp" and not arg.isdigit(): raise AdbError("jdwp numeric pid")
    return {"kind":name,"arg":arg,"capability":SERVICES[name],
            "identity":"shell uid2000 authorized only"}

SHELL_V2_IDS={0:"stdin",1:"stdout",2:"stderr",3:"exit",4:"close-stdin",
              5:"window-size-change"}
def shell_v2_encode(pid,payload=b""):
    if pid not in SHELL_V2_IDS: raise AdbError("bad shell v2 id")
    if pid==3 and len(payload)!=1: raise AdbError("exit 1 byte")
    if pid==5 and len(payload)!=8: raise AdbError("window rows+cols u32le")
    return bytes([pid])+struct.pack("<I",len(payload))+payload
def shell_v2_decode(buf):
    if len(buf)<5: return None
    pid,length=buf[0],struct.unpack_from("<I",buf,1)[0]
    if pid not in SHELL_V2_IDS: raise AdbError("bad shell v2 id")
    if len(buf)<5+length: return None
    return pid,bytes(buf[5:5+length]),5+length

SYNC_IDS={b"LIST",b"RECV",b"SEND",b"STAT",b"DATA",b"DONE",b"OKAY",b"FAIL",b"DENT",b"QUIT"}
def sync_encode(sid,arg,payload=b""):
    if sid not in SYNC_IDS: raise AdbError("bad sync id")
    return sid+struct.pack("<I",arg)+payload
class SyncStore:
    """SEND write / RECV read / LIST / STAT / delete truly deletes."""
    def __init__(self): self.files={}
    def send(self,spec,chunks,mtime=0):
        path,sep,mode=spec.rpartition(",")
        if not sep or not mode.isdigit(): raise AdbError("SEND path,mode")
        self.files[path]=(int(mode),mtime,b"".join(chunks))
        return sync_encode(b"OKAY",0)
    def recv(self,path):
        if path not in self.files: return sync_encode(b"FAIL",4)+b"nope"
        d=self.files[path][2]
        return b"".join(sync_encode(b"DATA",len(d[i:i+65536]),d[i:i+65536])
                        for i in range(0,len(d),65536))+sync_encode(b"DONE",0)
    def stat(self,path):
        mode,mtime,d=self.files.get(path,(0,0,b""))
        return sync_encode(b"STAT",mode)+struct.pack("<II",len(d),mtime)
    def list(self,prefix):
        out=b""
        for path in sorted(self.files):
            if path.startswith(prefix):
                mode,mtime,d=self.files[path]
                name=path[len(prefix):].lstrip("/").encode()
                if b"/" in name: continue
                out+=b"DENT"+struct.pack("<IIII",mode,len(d),mtime,len(name))+name
        return out+sync_encode(b"DONE",0)
    def delete(self,path):
        if path not in self.files: raise AdbError("delete missing")
        del self.files[path]

class AdbConnection:
    """Device-side model; authorized_keys=paired fingerprints,
    confirm(fp)->bool on-screen user confirmation. Neither => no AUTH."""
    def __init__(self,identity="device:seltran:SeltranShell",
                 maxdata=MAX_PAYLOAD,authorized_keys=(),confirm=None,
                 tls_pin=None,sync_store=None,shell_exec=True,
                 abb_handlers=None,session_factory=None,
                 exec_session_factory=None,abb_binder=None):
        self.identity,self.maxdata=identity,maxdata
        self.authorized=set(authorized_keys); self.confirm=confirm
        self.state="await-cnxn"; self.peer_version=None
        self.streams={}; self._next=1
        self.selinux={"decision":"allow-only","granted":1}
        # phase2: split frames must survive across feed() calls (TCP
        # chunking); phase1 dropped the partial remainder.
        self._rx=bytearray()
        # phase2: STLS required + peer cert fingerprint pin (hex sha256).
        self.tls_pin=tls_pin.lower() if tls_pin else None
        self.tls_done=False
        # phase3: OPEN data plane. sync streams serve SyncStore;
        # shell,v2 streams run a ShellV2Session (model host process,
        # not a guest claim). shell_exec=False keeps phase1/2 shape.
        self.sync_store=sync_store if sync_store is not None else SyncStore()
        self.shell_exec=shell_exec
        # phase4: abb: handler registry + shell,v2 session factory
        # (guest-session wiring point; default model host process).
        self.abb_handlers=abb_handlers or {}
        self.session_factory=session_factory
        # phase5: exec: guest-session factory + abb: Binder registry.
        self.exec_session_factory=exec_session_factory
        self.abb_binder=abb_binder
    def feed(self,buf):
        self._rx.extend(buf); replies=[]
        while self._rx:
            got=decode_frame(bytes(self._rx),
                             self.peer_version or A_VERSION_MIN)
            if got is None: break
            cmd,a0,a1,payload,used=got; del self._rx[:used]
            replies+=self._handle(cmd,a0,a1,payload)
        return replies
    def tls_handshake(self,peer_fingerprint):
        """Complete STLS upgrade; pin mismatch closes, never AUTH."""
        if self.state!="stls": raise AdbError("STLS not pending")
        if (peer_fingerprint or "").lower()!=self.tls_pin:
            self.state="closed"; raise AdbError("TLS pin mismatch: close")
        self.tls_done=True; self.state="auth"
        return [encode_frame(A_AUTH,AUTH_TOKEN,0,b"\x00"*20,A_VERSION_MIN)]
    def _cnxn(self):
        self.state="ready"
        return [encode_frame(A_CNXN,A_VERSION,self.maxdata,
                             self.identity.encode(),A_VERSION_MIN)]
    def _handle(self,cmd,a0,a1,payload):
        if self.state=="closed": raise AdbError("closed")
        if cmd==A_CNXN:
            if a0<A_VERSION_MIN or a1<MAX_PAYLOAD_V1:
                self.state="closed"; raise AdbError("bad version/maxdata close")
            self.peer_version=a0
            if self.tls_pin and not self.tls_done:
                self.state="stls"
                return [encode_frame(A_STLS,1,0,b"",A_VERSION_MIN)]
            self.state="auth"
            return [encode_frame(A_AUTH,AUTH_TOKEN,0,b"\x00"*20,A_VERSION_MIN)]
        if self.state=="await-cnxn": return []
        if self.state=="stls":
            raise AdbError("message before STLS handshake: close")
        if cmd==A_AUTH:
            fp=payload.decode("utf-8","replace").strip("\x00")
            if a0==AUTH_SIGNATURE and fp in self.authorized: return self._cnxn()
            if a0==AUTH_RSAPUBLICKEY and self.confirm and self.confirm(fp):
                self.authorized.add(fp); return self._cnxn()
            if a0 in (AUTH_SIGNATURE,AUTH_RSAPUBLICKEY):
                return [encode_frame(A_AUTH,AUTH_TOKEN,0,b"\x01"*20,A_VERSION_MIN)]
            raise AdbError("bad AUTH type")
        if self.state!="ready": raise AdbError("stream before authorization")
        if cmd==A_OPEN:
            if a0==0: raise AdbError("OPEN local-id nonzero")
            try: svc=parse_service(payload.rstrip(b"\x00").decode())
            except AdbError: return [encode_frame(A_CLSE,0,a0)]
            local=self._next; self._next+=1
            st={"dest":svc,"remote_id":a0,"credit":True,
                "received":bytearray(),"sync_rx":bytearray(),
                "sync_send":None,"session":None}
            if svc["kind"]=="shell,v2" and self.shell_exec:
                # dest shape shell,v2,raw:<cmd> / shell,v2,pty:<cmd>;
                # parse_service kept arg after first ':'.
                raw=payload.rstrip(b"\x00").decode()
                mode="pty" if ",pty:" in raw else "exec"
                cmd=svc["arg"] or "true"
                st["session"]=(self.session_factory(cmd,mode)
                               if self.session_factory
                               else ShellV2Session(cmd,mode=mode))
            if svc["kind"] in ("exec","abb_exec") and self.shell_exec:
                st["session"]=(self.exec_session_factory(svc["arg"] or "true")
                               if self.exec_session_factory
                               else ExecSession(svc["arg"] or "true"))
            elif svc["kind"]=="abb":
                st["session"]=(BinderAbbSession(svc["arg"],self.abb_binder)
                               if self.abb_binder is not None
                               else AbbSession(svc["arg"],self.abb_handlers))
            self.streams[local]=st
            return [encode_frame(A_OKAY,local,a0)]
        if cmd==A_OKAY:
            st=self.streams.get(a1)
            if st: st["credit"]=True
            return []
        if cmd==A_WRTE:
            st=self.streams.get(a1)
            if st is None: return []
            if len(payload)>self.maxdata: raise AdbError("WRTE over maxdata")
            if not st["credit"]:
                self.state="closed"; raise AdbError("WRTE without READY close")
            st["credit"]=False; st["received"].extend(payload)
            replies=[encode_frame(A_OKAY,a1,a0)]
            kind=st["dest"]["kind"]
            if kind=="sync":
                for out in self._sync_feed(st,payload):
                    replies.append(encode_frame(A_WRTE,a1,a0,out))
            elif st["session"] is not None:
                st["session"].feed(payload)  # v2 packets / exec raw
            # phase3 fix: OKAY reply re-grants peer WRTE credit;
            # phase1/2 never restored it, second WRTE closed conn.
            st["credit"]=True
            return replies
        if cmd==A_CLSE:
            st=self.streams.get(a1)
            # phase4: exec: peer CLSE is stdin EOF half-close; stream
            # stays until process exit, then poll_streams sends CLSE.
            if st is not None and isinstance(st["session"],ExecSession):
                st["session"].close_stdin(); return []
            st=self.streams.pop(a1,None)
            if st and st["session"] is not None: st["session"].close()
            return []
        if cmd==A_STLS: return []
        raise AdbError("unrecognized command close")

    def _sync_feed(self,st,payload):
        """phase3 sync data plane: incremental LIST/STAT/RECV/SEND
        (+DATA/DONE)/QUIT over WRTE payloads against SyncStore.
        Returns list of sync reply byte strings. Bad id -> FAIL."""
        st["sync_rx"].extend(payload); out=[]
        while len(st["sync_rx"])>=8:
            sid=bytes(st["sync_rx"][:4])
            arg=struct.unpack_from("<I",st["sync_rx"],4)[0]
            if sid in (b"LIST",b"RECV",b"SEND",b"STAT"):
                if len(st["sync_rx"])<8+arg: break
                name=bytes(st["sync_rx"][8:8+arg]).decode("utf-8","replace")
                del st["sync_rx"][:8+arg]
                if sid==b"LIST": out.append(self.sync_store.list(name))
                elif sid==b"STAT": out.append(self.sync_store.stat(name))
                elif sid==b"RECV": out.append(self.sync_store.recv(name))
                else: st["sync_send"]={"spec":name,"chunks":[]}
            elif sid==b"DATA":
                if len(st["sync_rx"])<8+arg: break
                chunk=bytes(st["sync_rx"][8:8+arg]); del st["sync_rx"][:8+arg]
                if st["sync_send"] is None:
                    out.append(sync_encode(b"FAIL",9)+b"no-send")
                else: st["sync_send"]["chunks"].append(chunk)
            elif sid==b"DONE":
                del st["sync_rx"][:8]
                if st["sync_send"] is None:
                    out.append(sync_encode(b"FAIL",9)+b"no-send")
                else:
                    s=st["sync_send"]; st["sync_send"]=None
                    try: out.append(self.sync_store.send(
                        s["spec"],s["chunks"],mtime=arg))
                    except AdbError:
                        out.append(sync_encode(b"FAIL",8)+b"bad-spec")
            elif sid==b"QUIT":
                del st["sync_rx"][:8]; st["sync_quit"]=True
            else:
                del st["sync_rx"][:8]
                out.append(sync_encode(b"FAIL",7)+b"bad-id")
        return out
    def poll_streams(self,timeout=0.2):
        """phase3: collect shell,v2 session output as WRTE frames;
        exit packet followed by CLSE for that stream."""
        replies=[]
        for local,st in list(self.streams.items()):
            sess=st["session"]
            if sess is None: continue
            for pkt in sess.poll(timeout):
                replies.append(encode_frame(A_WRTE,local,st["remote_id"],pkt))
            # exec:/abb: sessions poll() returns raw bytes (no v2
            # framing); shell,v2 returns framed packets. Same path.
            if sess._exit_sent:
                replies.append(encode_frame(A_CLSE,local,st["remote_id"]))
                sess.close(); del self.streams[local]
        return replies

# ---- phase2: TCP transport, forward/reverse, shell,v2 execution ----
import os as _os, select as _select, socket as _socket
import subprocess as _sp, threading as _th

class ForwardTable:
    """host forward / reverse registry (adb forward, reverse:forward:).
    Entries are explicit; removal truly deletes; duplicates rejected."""
    def __init__(self): self.forwards={}; self.reverses={}; self.audit=[]
    def _spec(self,spec):
        name,sep,arg=spec.partition(":")
        if name not in ("tcp","udp","vsock","localabstract",
                        "localfilesystem","localreserved") or not sep:
            raise AdbError(f"bad forward spec {spec!r}")
        if name in ("tcp","udp","vsock") and not arg.rsplit(":",1)[-1].isdigit():
            raise AdbError(f"bad forward port {spec!r}")
        return spec
    def add_forward(self,local,remote):
        self._spec(local); parse_service(remote)
        if local in self.forwards: raise AdbError("forward exists")
        self.forwards[local]=remote; self.audit.append(("forward",local,remote))
        return local
    def remove_forward(self,local):
        if local not in self.forwards: raise AdbError("no such forward")
        del self.forwards[local]; self.audit.append(("killforward",local))
    def add_reverse(self,remote,local):
        self._spec(remote); parse_service(local)
        if remote in self.reverses: raise AdbError("reverse exists")
        self.reverses[remote]=local; self.audit.append(("reverse",remote,local))
        return remote
    def remove_reverse(self,remote):
        if remote not in self.reverses: raise AdbError("no such reverse")
        del self.reverses[remote]; self.audit.append(("killreverse",remote))
    def list(self):
        return {"forward":dict(self.forwards),"reverse":dict(self.reverses)}

class TcpForwarder:
    """True loopback TCP relay for one forward entry (host side).
    Binds 127.0.0.1 (port 0 = ephemeral), pumps bytes both ways."""
    def __init__(self,target_host,target_port):
        self.target=(target_host,target_port); self._stop=_th.Event()
        self._srv=_socket.socket(); self._srv.setsockopt(
            _socket.SOL_SOCKET,_socket.SO_REUSEADDR,1)
        self._srv.bind(("127.0.0.1",0)); self._srv.listen(4)
        self._srv.settimeout(0.2); self.port=self._srv.getsockname()[1]
        self.connections=0
        self._th=_th.Thread(target=self._loop,daemon=True); self._th.start()
    def _loop(self):
        while not self._stop.is_set():
            try: cli,_=self._srv.accept()
            except _socket.timeout: continue
            except OSError: break
            self.connections+=1
            _th.Thread(target=self._pump,args=(cli,),daemon=True).start()
    def _pump(self,cli):
        try: up=_socket.create_connection(self.target,timeout=5)
        except OSError: cli.close(); return
        socks=[cli,up]
        try:
            while not self._stop.is_set():
                r,_,_= _select.select(socks,[],[],0.2)
                for s in r:
                    data=s.recv(65536)
                    if not data: return
                    (up if s is cli else cli).sendall(data)
        except OSError: pass
        finally:
            for s in socks:
                try: s.close()
                except OSError: pass
    def close(self):
        self._stop.set()
        try: self._srv.close()
        except OSError: pass
        self._th.join(timeout=2)

class ShellV2Session:
    """shell,v2 execution wiring (model host process, not guest claim).
    mode='exec': stdout/stderr separated. mode='pty': real PTY, window
    size applied via TIOCSWINSZ, output merged like a terminal."""
    def __init__(self,command,mode="exec",cwd=None,env=None):
        if mode not in ("exec","pty"): raise AdbError("bad shell mode")
        self.mode=mode; self.window=(24,80); self._rx=bytearray()
        self._exit_sent=False; self._master=None
        if mode=="exec":
            self.proc=_sp.Popen(["/bin/sh","-c",command],cwd=cwd,env=env,
                stdin=_sp.PIPE,stdout=_sp.PIPE,stderr=_sp.PIPE)
            self._outs={self.proc.stdout.fileno():1,
                        self.proc.stderr.fileno():2}
        else:
            import pty as _pty
            master,slave=_pty.openpty(); self._master=master
            self.proc=_sp.Popen(["/bin/sh","-c",command],cwd=cwd,env=env,
                stdin=slave,stdout=slave,stderr=slave,close_fds=True,
                start_new_session=True)
            _os.close(slave); self._outs={master:1}
            self._apply_window()
    def _apply_window(self):
        if self._master is not None:
            import fcntl as _fcntl, termios as _termios
            rows,cols=self.window
            _fcntl.ioctl(self._master,_termios.TIOCSWINSZ,
                         struct.pack("HHHH",rows,cols,0,0))
    def feed(self,data):
        """Consume shell,v2 packets from peer; returns None."""
        self._rx.extend(data)
        while self._rx:
            got=shell_v2_decode(bytes(self._rx))
            if got is None: break
            pid,payload,used=got; del self._rx[:used]
            if pid==0:  # stdin
                try:
                    if self.mode=="pty": _os.write(self._master,payload)
                    elif self.proc.stdin and not self.proc.stdin.closed:
                        self.proc.stdin.write(payload); self.proc.stdin.flush()
                except (OSError,ValueError): pass
            elif pid==4:  # close-stdin
                if self.mode=="exec" and self.proc.stdin \
                        and not self.proc.stdin.closed:
                    self.proc.stdin.close()
                elif self.mode=="pty":
                    try: _os.write(self._master,b"\x04")
                    except OSError: pass
            elif pid==5:  # window-size-change rows,cols u32le
                # phase6: validate range; bad window rejected loudly,
                # previous window kept (never applied half-way).
                rows,cols=struct.unpack("<II",payload)
                if not (1<=rows<=4096 and 1<=cols<=4096):
                    raise AdbError(f"bad window {rows}x{cols}")
                self.window=(rows,cols); self._apply_window()
            else:
                raise AdbError(f"peer sent shell,v2 id {pid}")
    def poll(self,timeout=0.2):
        """Return list of shell,v2 packets ready (stdout/stderr/exit)."""
        packets=[]; fds=list(self._outs)
        if fds:
            r,_,_=_select.select(fds,[],[],timeout)
            for fd in r:
                try: data=_os.read(fd,65536)
                except OSError: data=b""
                if data: packets.append(shell_v2_encode(self._outs[fd],data))
                else: self._outs.pop(fd,None)  # phase3: EOF fd stays
                # readable forever; drop it or poll() busy-spins and
                # callers burn their retry budget before proc exits.
        elif self.proc.poll() is None:
            import time as _t; _t.sleep(timeout)
        if self.proc.poll() is not None and not self._exit_sent:
            # drain remaining output before exit packet
            for fd in fds:
                while True:
                    r,_,_=_select.select([fd],[],[],0)
                    if not r: break
                    try: data=_os.read(fd,65536)
                    except OSError: data=b""
                    if not data: break
                    packets.append(shell_v2_encode(self._outs[fd],data))
            self._exit_sent=True
            packets.append(shell_v2_encode(3,bytes([self.proc.returncode&0xFF])))
        return packets
    def run_to_exit(self,timeout=10):
        import time as _time; end=_time.time()+timeout; out=[]
        while not self._exit_sent:
            if _time.time()>end: raise AdbError("shell,v2 timeout")
            out+=self.poll(0.2)
        return out
    def close(self):
        if self.proc.poll() is None: self.proc.kill()
        self.proc.wait()
        if self._master is not None:
            try: _os.close(self._master)
            except OSError: pass
            self._master=None

class AdbTcpServer:
    """Device-side ADB over real TCP loopback: each connection gets an
    AdbConnection; replies written back; AdbError closes that conn."""
    def __init__(self,**conn_kw):
        self.conn_kw=conn_kw; self._stop=_th.Event(); self.connections=[]
        self._srv=_socket.socket(); self._srv.setsockopt(
            _socket.SOL_SOCKET,_socket.SO_REUSEADDR,1)
        self._srv.bind(("127.0.0.1",0)); self._srv.listen(4)
        self._srv.settimeout(0.2); self.port=self._srv.getsockname()[1]
        self._th=_th.Thread(target=self._loop,daemon=True); self._th.start()
    def _loop(self):
        while not self._stop.is_set():
            try: cli,_=self._srv.accept()
            except _socket.timeout: continue
            except OSError: break
            conn=AdbConnection(**self.conn_kw); self.connections.append(conn)
            _th.Thread(target=self._serve,args=(cli,conn),daemon=True).start()
    def _serve(self,cli,conn):
        cli.settimeout(5)
        try:
            while not self._stop.is_set():
                data=cli.recv(65536)
                if not data: break
                for reply in conn.feed(data): cli.sendall(reply)
        except (OSError,AdbError): pass
        finally:
            try: cli.close()
            except OSError: pass
    def close(self):
        self._stop.set()
        try: self._srv.close()
        except OSError: pass
        self._th.join(timeout=2)

def adb_tcp_exchange(port,frames,expect_replies,timeout=5):
    """Client helper: send frames, collect expect_replies frames."""
    buf=bytearray(); replies=[]
    with _socket.create_connection(("127.0.0.1",port),timeout=timeout) as s:
        s.settimeout(timeout)
        for f in frames: s.sendall(f)
        while len(replies)<expect_replies:
            data=s.recv(65536)
            if not data: break
            buf.extend(data)
            while buf:
                got=decode_frame(bytes(buf),A_VERSION_MIN)
                if got is None: break
                cmd,a0,a1,payload,used=got; del buf[:used]
                replies.append((cmd,a0,a1,payload))
    return replies

# ---- phase3: real TLS handshake bytes + pin, reverse device listen ----
import hashlib as _hashlib, ssl as _ssl

def make_self_signed(dirpath,name):
    """Throwaway RSA cert via openssl CLI (model pairing material).
    Returns (cert_path,key_path,sha256_fingerprint_hex_of_DER)."""
    import subprocess as _sp2
    cert=f"{dirpath}/{name}.crt"; key=f"{dirpath}/{name}.key"
    r=_sp2.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                "-keyout",key,"-out",cert,"-days","1",
                "-subj",f"/CN={name}"],capture_output=True)
    if r.returncode!=0:
        raise AdbError("openssl cert generation failed: "
                       +r.stderr.decode("utf-8","replace")[-200:])
    der=_ssl.PEM_cert_to_DER_cert(open(cert).read())
    return cert,key,_hashlib.sha256(der).hexdigest()

class AdbStlsServer:
    """Device-side ADB with real TLS byte handshake after STLS frame.
    Client cert required; its DER sha256 must equal tls_pin (the
    paired fingerprint) or connection closes before AUTH. Server
    presents its own cert for client-side pinning."""
    def __init__(self,cert,key,client_ca=None,**conn_kw):
        if not conn_kw.get("tls_pin"):
            raise AdbError("STLS server needs tls_pin")
        # client_ca = paired client cert trusted for handshake shape;
        # DER fingerprint pin remains the authorization decision.
        self.cert,self.key,self.conn_kw=cert,key,conn_kw
        self.client_ca=client_ca or cert
        self._stop=_th.Event(); self.connections=[]; self.tls_errors=0
        self._srv=_socket.socket(); self._srv.setsockopt(
            _socket.SOL_SOCKET,_socket.SO_REUSEADDR,1)
        self._srv.bind(("127.0.0.1",0)); self._srv.listen(4)
        self._srv.settimeout(0.2); self.port=self._srv.getsockname()[1]
        self._th=_th.Thread(target=self._loop,daemon=True); self._th.start()
    def _loop(self):
        while not self._stop.is_set():
            try: cli,_=self._srv.accept()
            except _socket.timeout: continue
            except OSError: break
            conn=AdbConnection(**self.conn_kw); self.connections.append(conn)
            _th.Thread(target=self._serve,args=(cli,conn),daemon=True).start()
    def _serve(self,cli,conn):
        cli.settimeout(5)
        try:
            # plaintext phase: CNXN -> STLS frame
            buf=b""
            while conn.state=="await-cnxn":
                data=cli.recv(65536)
                if not data: return
                for reply in conn.feed(data): cli.sendall(reply)
            if conn.state!="stls": return
            ctx=_ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.cert,self.key)
            ctx.verify_mode=_ssl.CERT_OPTIONAL
            ctx.load_verify_locations(cafile=self.client_ca)
            # self-signed client certs: accept chain shape, pin decides
            ctx.verify_flags=_ssl.VERIFY_X509_PARTIAL_CHAIN
            try:
                tls=ctx.wrap_socket(cli,server_side=True)
            except (OSError,_ssl.SSLError):
                self.tls_errors+=1; conn.state="closed"; return
            der=tls.getpeercert(binary_form=True)
            fp=_hashlib.sha256(der).hexdigest() if der else ""
            try:
                for reply in conn.tls_handshake(fp): tls.sendall(reply)
            except AdbError:
                self.tls_errors+=1; tls.close(); return
            while not self._stop.is_set():
                data=tls.recv(65536)
                if not data: break
                for reply in conn.feed(data): tls.sendall(reply)
                for reply in conn.poll_streams(0.05): tls.sendall(reply)
            tls.close()
        except (OSError,AdbError):
            try: cli.close()
            except OSError: pass
    def close(self):
        self._stop.set()
        try: self._srv.close()
        except OSError: pass
        self._th.join(timeout=2)

def adb_stls_exchange(port,cert,key,server_pin,frames,expect_replies,
                      timeout=5):
    """Client: CNXN, expect STLS, real TLS handshake presenting
    cert/key, verify server DER sha256 == server_pin (mismatch
    aborts before AUTH), then send frames over TLS."""
    raw=_socket.create_connection(("127.0.0.1",port),timeout=timeout)
    raw.settimeout(timeout)
    raw.sendall(encode_frame(A_CNXN,A_VERSION,MAX_PAYLOAD,b"host::",
                             A_VERSION_MIN))
    buf=bytearray()
    while True:
        got=decode_frame(bytes(buf),A_VERSION_MIN) if buf else None
        if got: break
        data=raw.recv(65536)
        if not data: raise AdbError("closed before STLS")
        buf.extend(data)
    if got[0]!=A_STLS: raise AdbError("expected STLS frame")
    ctx=_ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname=False; ctx.verify_mode=_ssl.CERT_NONE
    ctx.load_cert_chain(cert,key)
    tls=ctx.wrap_socket(raw,server_hostname="seltran")
    der=tls.getpeercert(binary_form=True)
    fp=_hashlib.sha256(der).hexdigest() if der else ""
    if server_pin and fp!=server_pin.lower():
        tls.close(); raise AdbError("server TLS pin mismatch: abort")
    replies=[]; buf=bytearray()
    for f in frames: tls.sendall(f)
    tls.settimeout(timeout)
    while len(replies)<expect_replies:
        data=tls.recv(65536)
        if not data: break
        buf.extend(data)
        while buf:
            got=decode_frame(bytes(buf),A_VERSION_MIN)
            if got is None: break
            cmd,a0,a1,payload,used=got; del buf[:used]
            replies.append((cmd,a0,a1,payload))
    tls.close()
    return replies

class ReverseListener:
    """Device-side reverse forward: device listens on loopback,
    accepted conns pump to host target (host service endpoint).
    Registered in ForwardTable; remove truly closes the listener."""
    def __init__(self,table,remote_spec,target_host,target_port):
        table.add_reverse(remote_spec,f"tcp:{target_host}:{target_port}")
        self.table,self.spec=table,remote_spec
        self._fwd=TcpForwarder(target_host,target_port)
        self.port=self._fwd.port
    @property
    def connections(self): return self._fwd.connections
    def close(self):
        self._fwd.close()
        if self.spec in self.table.reverses:
            self.table.remove_reverse(self.spec)

# ---- phase4: exec:/abb: data plane, rootfs sync, mDNS, SPAKE2 ----
import hmac as _hmac

class ExecSession:
    """exec:/abb_exec: data plane (model host process, not guest).
    Raw stdin in, stdout+stderr merged raw out (no PTY, no v2
    framing); peer CLSE = stdin EOF half-close."""
    def __init__(self,command,cwd=None,env=None):
        self.proc=_sp.Popen(["/bin/sh","-c",command],cwd=cwd,env=env,
                            stdin=_sp.PIPE,
                            stdout=_sp.PIPE,stderr=_sp.STDOUT)
        self._fd=self.proc.stdout.fileno(); self._exit_sent=False
        self.exit_code=None
    def feed(self,data):
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.write(data); self.proc.stdin.flush()
        except (OSError,ValueError): pass
    def close_stdin(self):
        if self.proc.stdin and not self.proc.stdin.closed:
            try: self.proc.stdin.close()
            except OSError: pass
    def poll(self,timeout=0.2):
        out=[]
        if self._fd is not None:
            r,_,_=_select.select([self._fd],[],[],timeout)
            if r:
                try: data=_os.read(self._fd,65536)
                except OSError: data=b""
                if data: out.append(data)
                else: self._fd=None
        elif self.proc.poll() is None:
            import time as _t; _t.sleep(timeout)
        if self.proc.poll() is not None and not self._exit_sent:
            while self._fd is not None:
                r,_,_=_select.select([self._fd],[],[],0)
                if not r: break
                try: data=_os.read(self._fd,65536)
                except OSError: data=b""
                if not data: break
                out.append(data)
            self.exit_code=self.proc.returncode; self._exit_sent=True
        return out
    def run_to_exit(self,timeout=10):
        import time as _time; end=_time.time()+timeout
        while not self._exit_sent:
            if _time.time()>end: raise AdbError("exec timeout")
            self.poll(0.2)
        return self.exit_code
    def close(self):
        self.close_stdin()
        if self.proc.poll() is None: self.proc.kill()
        self.proc.wait()

class AbbSession:
    """abb: Binder-bridge model: first token names a registered
    handler, rest are args. Unknown service replies FAIL loudly.
    Model dispatch only; not a true Binder transaction."""
    def __init__(self,arg,handlers):
        parts=(arg or "").split()
        self.service=parts[0] if parts else ""; self.args=parts[1:]
        fn=handlers.get(self.service)
        if fn is None:
            self._reply=b"FAIL unknown abb service\n"
        else:
            r=fn(self.args)
            self._reply=r.encode() if isinstance(r,str) else bytes(r)
        self._exit_sent=False
    def feed(self,data): pass
    def poll(self,timeout=0.2):
        if self._exit_sent: return []
        self._exit_sent=True; return [self._reply]
    def close(self): pass

class RootfsSyncStore:
    """sync: against a real rootfs directory: SEND writes a true
    file (parents created, mode/mtime applied), RECV/STAT/LIST read
    the true filesystem, delete truly unlinks. Paths escaping the
    root (../) are refused FAIL, never served."""
    def __init__(self,root):
        self.root=_os.path.realpath(root)
        _os.makedirs(self.root,exist_ok=True)
    def _resolve(self,path):
        cand=_os.path.realpath(_os.path.join(self.root,path.lstrip("/")))
        if cand!=self.root and not cand.startswith(self.root+_os.sep):
            return None
        return cand
    def send(self,spec,chunks,mtime=0):
        path,sep,mode=spec.rpartition(",")
        if not sep or not mode.isdigit(): raise AdbError("SEND path,mode")
        real=self._resolve(path)
        if real is None: raise AdbError("path escapes rootfs")
        _os.makedirs(_os.path.dirname(real),exist_ok=True)
        with open(real,"wb") as f: f.write(b"".join(chunks))
        _os.chmod(real,int(mode)&0o7777)
        if mtime: _os.utime(real,(mtime,mtime))
        return sync_encode(b"OKAY",0)
    def recv(self,path):
        real=self._resolve(path)
        if real is None or not _os.path.isfile(real):
            return sync_encode(b"FAIL",4)+b"nope"
        with open(real,"rb") as f: d=f.read()
        return b"".join(sync_encode(b"DATA",len(d[i:i+65536]),d[i:i+65536])
                        for i in range(0,len(d),65536))+sync_encode(b"DONE",0)
    def stat(self,path):
        real=self._resolve(path)
        if real is None or not _os.path.exists(real):
            return sync_encode(b"STAT",0)+struct.pack("<II",0,0)
        st=_os.stat(real)
        return sync_encode(b"STAT",st.st_mode)+struct.pack(
            "<II",st.st_size,int(st.st_mtime))
    def list(self,prefix):
        real=self._resolve(prefix); out=b""
        if real is not None and _os.path.isdir(real):
            for name in sorted(_os.listdir(real)):
                st=_os.stat(_os.path.join(real,name)); nb=name.encode()
                out+=b"DENT"+struct.pack("<IIII",st.st_mode,st.st_size,
                                          int(st.st_mtime),len(nb))+nb
        return out+sync_encode(b"DONE",0)
    def delete(self,path):
        real=self._resolve(path)
        if real is None or not _os.path.isfile(real):
            raise AdbError("delete missing/escape")
        _os.unlink(real)

class MdnsRegistry:
    """mDNS discovery registry model (_adb-tls-connect._tcp /
    _adb-tls-pairing._tcp): announce/browse with TTL expiry,
    re-announce updates, withdraw truly deletes. Registry only;
    no multicast socket is opened or claimed."""
    TYPES={"_adb-tls-connect._tcp","_adb-tls-pairing._tcp"}
    def __init__(self): self._svc={}
    def announce(self,name,stype,host,port,txt=None,ttl=120,now=0):
        if stype not in self.TYPES: raise AdbError(f"bad mdns type {stype}")
        if not 0<int(port)<65536: raise AdbError("bad mdns port")
        self._svc[(name,stype)]={"name":name,"type":stype,"host":host,
            "port":int(port),"txt":dict(txt or {}),"expires":now+ttl}
    def browse(self,stype,now=0):
        return [dict(v) for (n,t),v in sorted(self._svc.items())
                if t==stype and v["expires"]>now]
    def withdraw(self,name,stype):
        if (name,stype) not in self._svc: raise AdbError("no such service")
        del self._svc[(name,stype)]
    def ingest_wire(self,parsed,now=0):
        """phase5: register services decoded from a wire packet.
        phase6: TTL=0 goodbye truly withdraws (entry deleted, not
        merely expired-invisible)."""
        for svc in parsed.get("services",[]):
            if parsed.get("ttl",120)==0:
                self._svc.pop((svc["name"],svc["type"]),None)
                continue
            self.announce(svc["name"],svc["type"],svc["host"],
                          svc["port"],svc.get("txt"),ttl=parsed.get("ttl",120),
                          now=now)

# SPAKE2 (structure per RFC 9382) on P-256, pure Python. M/N are
# own nothing-up-my-sleeve points (hash-derived, unknown discrete
# log), NOT the RFC constants: model pairing, no interop claim.
_P=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_B=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
_N=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
def _ec_add(p1,p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1,y1=p1; x2,y2=p2
    if x1==x2 and (y1+y2)%_P==0: return None
    if p1==p2: lam=(3*x1*x1-3)*pow(2*y1,-1,_P)%_P
    else: lam=(y2-y1)*pow((x2-x1)%_P,-1,_P)%_P
    x3=(lam*lam-x1-x2)%_P
    return x3,(lam*(x1-x3)-y1)%_P
def _ec_mul(k,pt):
    # Jacobian coordinates (a=-3): one inversion at the end instead
    # of one per add; affine result identical to repeated _ec_add.
    if k%_N==0 or pt is None: return None
    k%= _N
    rx,ry,rz=0,1,0; qx,qy,qz=pt[0],pt[1],1
    while k:
        if k&1:
            if rz==0: rx,ry,rz=qx,qy,qz
            else:
                z1z1=rz*rz%_P; z2z2=qz*qz%_P
                u1=rx*z2z2%_P; u2=qx*z1z1%_P
                s1=ry*qz*z2z2%_P; s2=qy*rz*z1z1%_P
                if u1==u2:
                    if s1!=s2: rx,ry,rz=0,1,0
                    else: rx,ry,rz=_jac_double(rx,ry,rz)
                else:
                    h=(u2-u1)%_P; r=(s2-s1)%_P
                    h2=h*h%_P; h3=h*h2%_P
                    rx=(r*r-h3-2*u1*h2)%_P
                    ry=(r*(u1*h2-rx)-s1*h3)%_P
                    rz=h*rz*qz%_P
        qx,qy,qz=_jac_double(qx,qy,qz); k>>=1
    if rz==0: return None
    zi=pow(rz,-1,_P); zi2=zi*zi%_P
    return rx*zi2%_P,ry*zi2*zi%_P
def _jac_double(x,y,z):
    if z==0 or y==0: return 0,1,0
    yy=y*y%_P; s=4*x*yy%_P; zz=z*z%_P
    m=(3*(x-zz)*(x+zz))%_P
    nx=(m*m-2*s)%_P
    return nx,(m*(s-nx)-8*yy*yy)%_P,2*y*z%_P
def _hash_point(seed):
    for i in range(256):
        x=int.from_bytes(_hashlib.sha256(seed+bytes([i])).digest(),
                         "big")%_P
        y2=(pow(x,3,_P)-3*x+_B)%_P
        y=pow(y2,(_P+1)//4,_P)
        if y*y%_P==y2: return x,(y if y%2==0 else _P-y)
    raise AdbError("hash point failed")
_M=_hash_point(b"seltran-spake2-M"); _NN=_hash_point(b"seltran-spake2-N")

class Spake2Pairing:
    """Wireless pairing with a 6-digit user code: device=A (M),
    host=B (N). finish(peer_share) derives the shared key;
    confirm_tag() is role-bound, expected_peer_tag() verifies the
    peer. Wrong code => different key, confirmation fails."""
    def __init__(self,role,code):
        if role not in ("device","host"): raise AdbError("bad role")
        if not (isinstance(code,str) and len(code)==6 and code.isdigit()):
            raise AdbError("pairing code must be 6 digits")
        self.role=role
        self._w=int.from_bytes(_hashlib.sha256(
            b"seltran-spake2-code:"+code.encode()).digest(),"big")%_N
        self._x=int.from_bytes(_os.urandom(32),"big")%(_N-1)+1
        self._share=None; self._key=None
    def share(self):
        if self._share is None:
            blind=_M if self.role=="device" else _NN
            pt=_ec_add(_ec_mul(self._x,_G),_ec_mul(self._w,blind))
            self._share=b"\x04"+pt[0].to_bytes(32,"big") \
                        +pt[1].to_bytes(32,"big")
        return self._share
    def finish(self,peer_share):
        if len(peer_share)!=65 or peer_share[0]!=4:
            raise AdbError("bad SPAKE2 share")
        x=int.from_bytes(peer_share[1:33],"big")
        y=int.from_bytes(peer_share[33:65],"big")
        if x>=_P or y>=_P or (y*y-(pow(x,3,_P)-3*x+_B))%_P!=0:
            raise AdbError("share not on curve")
        blind=_NN if self.role=="device" else _M
        unblinded=_ec_add((x,y),_ec_mul(_N-self._w,blind))
        if unblinded is None: raise AdbError("degenerate share")
        shared=_ec_mul(self._x,unblinded)
        if shared is None: raise AdbError("degenerate shared point")
        shares=sorted([self.share(),bytes(peer_share)])
        self._key=_hashlib.sha256(b"seltran-spake2-key"+shares[0]
            +shares[1]+shared[0].to_bytes(32,"big")).digest()
        return self._key
    def _tag(self,role):
        if self._key is None: raise AdbError("finish first")
        return _hmac.new(self._key,b"confirm:"+role.encode(),
                         _hashlib.sha256).digest()
    def confirm_tag(self): return self._tag(self.role)
    def expected_peer_tag(self):
        return self._tag("host" if self.role=="device" else "device")

class PairingGate:
    """Device-side pairing attempts: begin(code)->device share,
    verify(host_share,host_tag,tls_pin) registers the pin only on
    confirmation match; max_attempts failures lock pairing."""
    def __init__(self,max_attempts=3,profile="own",device_id=b"device",
                 host_id=b"host",iterations=20000):
        if profile not in ("own","rfc9382","adbd-mhf"):
            raise AdbError("bad profile")
        self.profile=profile
        # phase6: adbd-mhf identity/MHF parameters (own口径, see
        # AdbdPairing; adbd byte-compat not claimed).
        self.device_id=bytes(device_id); self.host_id=bytes(host_id)
        self.iterations=iterations
        self.max_attempts=max_attempts; self.failures=0
        self.locked=False; self.paired_pins=set(); self._pending=None
    def begin(self,code):
        if self.locked: raise AdbError("pairing locked")
        self._pending=(AdbdPairing("device",code,self.device_id,
                                   self.host_id,self.iterations)
                       if self.profile=="adbd-mhf" else
                       RfcSpake2("A",code=code,identity_a=b"device",
                                 identity_b=b"host")
                       if self.profile=="rfc9382"
                       else Spake2Pairing("device",code))
        return self._pending.share()
    def verify(self,host_share,host_tag,tls_pin):
        if self._pending is None: raise AdbError("no pairing pending")
        dev,self._pending=self._pending,None
        try:
            dev.finish(host_share)
            ok=_hmac.compare_digest(dev.expected_peer_tag(),host_tag)
        except AdbError:
            ok=False
        if not ok:
            self.failures+=1
            if self.failures>=self.max_attempts: self.locked=True
            raise AdbError("pairing confirmation failed")
        self.failures=0; self.paired_pins.add(tls_pin.lower())
        return tls_pin.lower()

# ---- phase5: RFC9382 SPAKE2, mDNS wire/UDP, abb Binder, guest rootfs ----
def _decompress_point(comp):
    if len(comp)!=33 or comp[0] not in (2,3): raise AdbError("bad point")
    x=int.from_bytes(comp[1:],"big")
    if x>=_P: raise AdbError("point x out of range")
    y2=(pow(x,3,_P)-3*x+_B)%_P
    y=pow(y2,(_P+1)//4,_P)
    if y*y%_P!=y2: raise AdbError("point not on curve")
    if (y&1)!=(comp[0]&1): y=_P-y
    return x,y
# RFC 9382 section 6 P-256 M/N, compressed SEC1 (public constants).
_RFC_M=_decompress_point(bytes.fromhex(
    "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
_RFC_N=_decompress_point(bytes.fromhex(
    "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))
def spake2_rfc_points_on_curve():
    return all((y*y-(pow(x,3,_P)-3*x+_B))%_P==0
               for x,y in (_RFC_M,_RFC_N)) and _RFC_M!=_RFC_N
def _hkdf_sha256(ikm,salt,info,length):
    prk=_hmac.new(salt or b"\x00"*32,ikm,_hashlib.sha256).digest()
    out=b""; block=b""; counter=1
    while len(out)<length:
        block=_hmac.new(prk,block+info+bytes([counter]),
                        _hashlib.sha256).digest()
        out+=block; counter+=1
    return out[:length]
def _enc_point(pt):
    return b"\x04"+pt[0].to_bytes(32,"big")+pt[1].to_bytes(32,"big")

class RfcSpake2:
    """SPAKE2 P256-SHA256-HKDF-HMAC per RFC 9382: A blinds with M,
    B with N; TT=len-prefixed identities/shares/K/w; Ke||Ka=
    SHA256(TT); KcA||KcB=HKDF(Ka,nil,'ConfirmationKeys'||AAD,32);
    confirmation=HMAC(Kc,TT). code=6-digit pairing code (w derived
    by own hash; MHF choice is application-defined per RFC), or
    explicit w/scalar for vector checks. Not constant-time."""
    def __init__(self,role,code=None,w=None,scalar=None,
                 identity_a=b"",identity_b=b"",aad=b""):
        if role not in ("A","B"): raise AdbError("bad SPAKE2 role")
        if w is None:
            if not (isinstance(code,str) and len(code)==6 and code.isdigit()):
                raise AdbError("pairing code must be 6 digits")
            w=int.from_bytes(_hashlib.sha256(
                b"seltran-spake2-code:"+code.encode()).digest(),"big")%_N
        if not 0<w<_N: raise AdbError("w out of range")
        self.role=role; self._w=w
        self._x=scalar if scalar is not None else \
            int.from_bytes(_os.urandom(32),"big")%(_N-1)+1
        if not 0<self._x<_N: raise AdbError("scalar out of range")
        self.identity_a=bytes(identity_a); self.identity_b=bytes(identity_b)
        self.aad=bytes(aad)
        self._share=None; self.transcript=None
        self.ke=self.ka=self.kca=self.kcb=None
    def share(self):
        if self._share is None:
            blind=_RFC_M if self.role=="A" else _RFC_N
            self._share=_enc_point(_ec_add(_ec_mul(self._x,_G),
                                           _ec_mul(self._w,blind)))
        return self._share
    def finish(self,peer_share):
        if len(peer_share)!=65 or peer_share[0]!=4:
            raise AdbError("bad SPAKE2 share")
        x=int.from_bytes(peer_share[1:33],"big")
        y=int.from_bytes(peer_share[33:65],"big")
        if x>=_P or y>=_P or (y*y-(pow(x,3,_P)-3*x+_B))%_P!=0:
            raise AdbError("share not on curve")
        blind=_RFC_N if self.role=="A" else _RFC_M
        unblinded=_ec_add((x,y),_ec_mul(_N-self._w,blind))
        if unblinded is None: raise AdbError("degenerate share")
        shared=_ec_mul(self._x,unblinded)
        if shared is None: raise AdbError("degenerate shared point")
        pa,pb=((self.share(),bytes(peer_share)) if self.role=="A"
               else (bytes(peer_share),self.share()))
        def lp(s): return struct.pack("<Q",len(s))+s
        self.transcript=(lp(self.identity_a)+lp(self.identity_b)
            +lp(pa)+lp(pb)+lp(_enc_point(shared))
            +lp(self._w.to_bytes(32,"big")))
        digest=_hashlib.sha256(self.transcript).digest()
        self.ke,self.ka=digest[:16],digest[16:]
        kc=_hkdf_sha256(self.ka,None,b"ConfirmationKeys"+self.aad,32)
        self.kca,self.kcb=kc[:16],kc[16:]
        return self.ke
    def _tag(self,role):
        if self.transcript is None: raise AdbError("finish first")
        key=self.kca if role=="A" else self.kcb
        return _hmac.new(key,self.transcript,_hashlib.sha256).digest()
    def confirm_tag(self): return self._tag(self.role)
    def expected_peer_tag(self):
        return self._tag("B" if self.role=="A" else "A")

# mDNS DNS wire format (RFC 6762/6763 shape): PTR/SRV/TXT/A records
# under .local; parser follows compression pointers, truncation and
# bad labels fail loudly. UDP endpoint is a true socket; loopback in
# gates, multicast address is caller's choice, not claimed tested.
def _dns_name(name):
    out=b""
    for label in name.rstrip(".").split("."):
        lb=label.encode()
        if not 0<len(lb)<64: raise AdbError("bad DNS label")
        out+=bytes([len(lb)])+lb
    return out+b"\x00"
def _dns_read_name(pkt,off):
    labels=[]; jumped=False; end=None; hops=0
    while True:
        if off>=len(pkt): raise AdbError("truncated DNS name")
        ln=pkt[off]
        if ln==0:
            if not jumped: end=off+1
            break
        if ln&0xC0==0xC0:
            if off+1>=len(pkt): raise AdbError("truncated DNS pointer")
            if not jumped: end=off+2
            off=((ln&0x3F)<<8)|pkt[off+1]; jumped=True; hops+=1
            if hops>16: raise AdbError("DNS pointer loop")
            continue
        if ln&0xC0: raise AdbError("bad DNS label type")
        if off+1+ln>len(pkt): raise AdbError("truncated DNS label")
        labels.append(pkt[off+1:off+1+ln].decode("utf-8","replace"))
        off+=1+ln
    return ".".join(labels),end
def mdns_encode_query(stype):
    if stype not in MdnsRegistry.TYPES: raise AdbError(f"bad mdns type {stype}")
    return (struct.pack(">HHHHHH",0,0,1,0,0,0)
            +_dns_name(stype+".local")+struct.pack(">HH",12,1))
def mdns_encode_announce(svc,ttl=120):
    stype=svc.get("type")
    if stype not in MdnsRegistry.TYPES: raise AdbError(f"bad mdns type {stype}")
    name=svc["name"]; host=svc["host"]; port=int(svc["port"])
    if not 0<port<65536: raise AdbError("bad mdns port")
    inst=f"{name}.{stype}.local"; target=f"{name}.local"
    def rr(rname,rtype,rdata,flush=False):
        # phase6: unique records (SRV/TXT/A) carry cache-flush bit
        # (class 0x8001, RFC 6762 10.2); shared PTR stays class 1.
        return (_dns_name(rname)+struct.pack(
            ">HHIH",rtype,0x8001 if flush else 1,ttl,len(rdata))+rdata)
    txt=b"".join(bytes([len(kv)])+kv for kv in
                 (f"{k}={v}".encode() for k,v in sorted(
                     (svc.get("txt") or {}).items()))) or b"\x00"
    try: addr=_socket.inet_aton(host)
    except OSError: raise AdbError("mdns host must be IPv4 for A record")
    answers=(rr(stype+".local",12,_dns_name(inst))
        +rr(inst,33,struct.pack(">HHH",0,0,port)+_dns_name(target),flush=True)
        +rr(inst,16,txt,flush=True)+rr(target,1,addr,flush=True))
    return struct.pack(">HHHHHH",0,0x8400,0,4,0,0)+answers
def mdns_parse_packet(pkt):
    if len(pkt)<12: raise AdbError("truncated DNS header")
    _id,flags,qd,an,ns,ar=struct.unpack_from(">HHHHHH",pkt)
    off=12; questions=[]
    for _ in range(qd):
        name,off=_dns_read_name(pkt,off)
        if off+4>len(pkt): raise AdbError("truncated DNS question")
        qtype,_qclass=struct.unpack_from(">HH",pkt,off); off+=4
        questions.append((name,qtype))
    records=[]; ttl=None; cache_flush=[]
    for _ in range(an+ns+ar):
        name,off=_dns_read_name(pkt,off)
        if off+10>len(pkt): raise AdbError("truncated DNS record")
        rtype,rclass,rttl,rdlen=struct.unpack_from(">HHIH",pkt,off); off+=10
        cache_flush.append(bool(rclass&0x8000))  # phase6
        if off+rdlen>len(pkt): raise AdbError("truncated DNS rdata")
        rdata=pkt[off:off+rdlen]
        if rtype==12: value,_=_dns_read_name(pkt,off)
        elif rtype==33:
            if rdlen<7: raise AdbError("truncated SRV rdata")
            _pri,_wei,port=struct.unpack_from(">HHH",rdata)
            target,_=_dns_read_name(pkt,off+6); value=(port,target)
        elif rtype==16:
            value={}; i=0
            while i<len(rdata):
                ln=rdata[i]; i+=1
                if i+ln>len(rdata): raise AdbError("truncated TXT rdata")
                kv=rdata[i:i+ln].decode("utf-8","replace"); i+=ln
                if "=" in kv:
                    k,v=kv.split("=",1); value[k]=v
        elif rtype==1 and rdlen==4: value=_socket.inet_ntoa(rdata)
        else: value=rdata
        records.append((name,rtype,value)); ttl=rttl; off+=rdlen
    services=[]
    srv={n:v for n,t,v in records if t==33}
    txts={n:v for n,t,v in records if t==16}
    addrs={n:v for n,t,v in records if t==1}
    for _n,t,inst in records:
        if t!=12: continue
        for stype in MdnsRegistry.TYPES:
            suffix=f".{stype}.local"
            if inst.endswith(suffix) and inst in srv:
                port,target=srv[inst]
                services.append({"name":inst[:-len(suffix)],"type":stype,
                    "host":addrs.get(target,""),"port":port,
                    "txt":txts.get(inst,{})})
    return {"flags":flags,"questions":questions,"records":records,
            "services":services,"ttl":ttl,"cache_flush":cache_flush}
class MdnsWireEndpoint:
    """True UDP socket speaking mDNS wire packets (bind loopback by
    default; send target may be a multicast group on a real LAN)."""
    def __init__(self,bind=("127.0.0.1",0)):
        self._sock=_socket.socket(_socket.AF_INET,_socket.SOCK_DGRAM)
        self._sock.bind(bind); self.port=self._sock.getsockname()[1]
    def _send(self,data,addr):
        try: self._sock.sendto(data,addr)
        except OSError as e: raise AdbError(f"mdns udp send refused: {e}")
    def announce_to(self,addr,svc,ttl=120):
        self._send(mdns_encode_announce(svc,ttl),addr)
    def query_to(self,addr,stype):
        self._send(mdns_encode_query(stype),addr)
    def recv_once(self,timeout=3):
        self._sock.settimeout(timeout)
        try: data,_addr=self._sock.recvfrom(65536)
        except _socket.timeout: raise AdbError("mdns recv timeout")
        return mdns_parse_packet(data)
    def close(self): self._sock.close()

# abb: Binder parcel model: interface token (UTF-16LE, 4-aligned)
# + transaction code + length-prefixed UTF-8 string args; reply is
# status i32 + strings. Registry dispatch only, not a true Binder
# driver transaction; unknown service/code/token => status != 0.
def _parcel_strings(strings):
    out=b""
    for s in strings:
        sb=str(s).encode(); out+=struct.pack("<I",len(sb))+sb
        out+=b"\x00"*((-len(sb))%4)
    return out
def _read_parcel_strings(buf,off):
    strings=[]
    while off<len(buf):
        if off+4>len(buf): raise AdbError("truncated parcel string")
        ln=struct.unpack_from("<I",buf,off)[0]; off+=4
        if off+ln>len(buf): raise AdbError("truncated parcel string body")
        strings.append(buf[off:off+ln].decode("utf-8","replace"))
        off+=ln+((-ln)%4)
    return strings
def binder_parcel_encode(interface,code,args=()):
    token=interface.encode("utf-16-le")
    return (struct.pack("<II",int(code),len(interface))+token
            +b"\x00"*((-len(token))%4)+_parcel_strings(args))
def binder_parcel_decode(parcel):
    if len(parcel)<8: raise AdbError("truncated parcel")
    code,tok_len=struct.unpack_from("<II",parcel)
    tok_bytes=tok_len*2
    if 8+tok_bytes>len(parcel): raise AdbError("truncated parcel token")
    interface=parcel[8:8+tok_bytes].decode("utf-16-le","replace")
    args=_read_parcel_strings(parcel,8+tok_bytes+((-tok_bytes)%4))
    return interface,code,args
def binder_reply_encode(status,strings=()):
    return struct.pack("<i",status)+_parcel_strings(strings)
def binder_parcel_decode_reply(reply):
    if len(reply)<4: raise AdbError("truncated binder reply")
    return struct.unpack_from("<i",reply)[0],_read_parcel_strings(reply,4)
class BinderAbbRegistry:
    """abb: service registry: register(name,interface,{code:fn});
    transact(name,parcel)->reply parcel; ledger counts attempts."""
    def __init__(self):
        self._svc={}; self.transactions=0; self.last=None
        self._ledger=[]  # phase6: per-transaction ledger
    def register(self,name,interface,handlers):
        if name in self._svc: raise AdbError("binder service exists")
        self._svc[name]=(interface,dict(handlers))
    def unregister(self,name):
        if name not in self._svc: raise AdbError("no such binder service")
        del self._svc[name]
    def transact(self,name,parcel):
        interface,code,args=binder_parcel_decode(parcel)
        self.transactions+=1; self.last=(name,code)
        entry=self._svc.get(name)
        if entry is None:
            status,strings=-1,["unknown service"]
        else:
            want,handlers=entry
            fn=handlers.get(code)
            if interface!=want: status,strings=-2,["token mismatch"]
            elif fn is None: status,strings=-3,["unknown code"]
            else:
                try: status,strings=0,fn(args)
                except Exception:  # phase6: handler fault is a
                    status,strings=-4,["handler exception"]  # status,
                    # never a crashed dispatch / fake success.
        self._ledger.append({"service":name,"code":code,
                             "status":status,"args":len(args)})
        return binder_reply_encode(status,strings)
    def ledger(self):
        """phase6: copy of per-transaction ledger entries."""
        return [dict(e) for e in self._ledger]
    def stats(self):
        by={}
        for e in self._ledger: by[e["service"]]=by.get(e["service"],0)+1
        ok=sum(1 for e in self._ledger if e["status"]==0)
        return {"transactions":len(self._ledger),"ok":ok,
                "errors":len(self._ledger)-ok,"by_service":by}
    def clear_ledger(self):
        self._ledger.clear(); self.transactions=0; self.last=None
class BinderAbbSession:
    """abb:<service> <code> [args...] over BinderAbbRegistry."""
    def __init__(self,arg,registry):
        parts=(arg or "").split()
        self._reply=b"FAIL abb usage\n"; self._exit_sent=False
        if len(parts)>=2 and parts[1].isdigit():
            service,code,args=parts[0],int(parts[1]),parts[2:]
            entry=registry._svc.get(service)
            interface=entry[0] if entry else ""
            status,strings=binder_parcel_decode_reply(registry.transact(
                service,binder_parcel_encode(interface,code,args)))
            self._reply=(("".join(s+"\n" for s in strings)).encode()
                         if status==0 else
                         f"FAIL binder status {status}\n".encode())
    def feed(self,data): pass
    def poll(self,timeout=0.2):
        if self._exit_sent: return []
        self._exit_sent=True; return [self._reply]
    def close(self): pass

# guest rootfs sessions: shell,v2/exec processes rooted at the guest
# rootfs directory (cwd + guest env), sharing files with sync:
# RootfsSyncStore on the same root. Model host process in guest
# rootfs, not a guest-kernel claim.
def _guest_env(rootfs):
    env=dict(_os.environ); env.update(
        {"HOME":"/root","PWD":_os.path.realpath(rootfs),
         "UK_GUEST_ROOTFS":_os.path.realpath(rootfs)})
    return env
def _check_rootfs(rootfs):
    if not _os.path.isdir(rootfs): raise AdbError("guest rootfs missing")
    return _os.path.realpath(rootfs)
def guest_rootfs_session_factory(rootfs):
    root=_check_rootfs(rootfs)
    return lambda cmd,mode: ShellV2Session(cmd,mode=mode,cwd=root,
                                           env=_guest_env(root))
def guest_rootfs_exec_factory(rootfs):
    root=_check_rootfs(rootfs)
    return lambda cmd: ExecSession(cmd,cwd=root,env=_guest_env(root))

# ---- phase6: pairing identity/MHF, signal+window, mDNS goodbye ----
# Pairing identity/MHF口径: w = PBKDF2-HMAC-SHA256(code,
# salt="adb-pairing\0"+device_id+"\0"+host_id, iterations) mod N,
# identities bound into the RFC 9382 transcript (identity_a=device,
# identity_b=host), AAD="adb pairing". Own documented profile:
# research/adb-shell pairing.md download 404'd, so adbd byte-level
# MHF/identity compatibility is NOT claimed or faked.
def pairing_w_mhf(code,device_id,host_id,iterations=20000):
    if not (isinstance(code,str) and len(code)==6 and code.isdigit()):
        raise AdbError("pairing code must be 6 digits")
    if not isinstance(iterations,int) or iterations<1:
        raise AdbError("bad MHF iterations")
    salt=b"adb-pairing\x00"+bytes(device_id)+b"\x00"+bytes(host_id)
    dk=_hashlib.pbkdf2_hmac("sha256",code.encode(),salt,iterations,32)
    w=int.from_bytes(dk,"big")%_N
    if w==0: raise AdbError("degenerate w")
    return w
class AdbdPairing:
    """Wireless pairing, device=A/host=B over RfcSpake2 with MHF w
    and identity-bound transcript. Wrong code or either identity
    mismatched => confirmation fails. Authorized pairing only."""
    def __init__(self,role,code,device_id=b"device",host_id=b"host",
                 iterations=20000):
        if role not in ("device","host"): raise AdbError("bad role")
        self.role=role
        w=pairing_w_mhf(code,device_id,host_id,iterations)
        self._inner=RfcSpake2("A" if role=="device" else "B",w=w,
            identity_a=bytes(device_id),identity_b=bytes(host_id),
            aad=b"adb pairing")
    def share(self): return self._inner.share()
    def finish(self,peer_share): return self._inner.finish(peer_share)
    def confirm_tag(self): return self._inner.confirm_tag()
    def expected_peer_tag(self): return self._inner.expected_peer_tag()

# exec:/shell,v2 signal + window deep face. ADB shell,v2 has no
# signal packet; signal delivery is a session-control face (pty:
# process group, exec: process), ledgered on the session. Window
# resize goes through the v2 window-size-change packet path.
import signal as _signal
SESSION_SIGNALS={"HUP":_signal.SIGHUP,"INT":_signal.SIGINT,
    "QUIT":_signal.SIGQUIT,"TERM":_signal.SIGTERM,
    "KILL":_signal.SIGKILL,"USR1":_signal.SIGUSR1,
    "USR2":_signal.SIGUSR2,"WINCH":_signal.SIGWINCH}
def session_signal(sess,sig):
    """Deliver an allowlisted signal to a live session; returns the
    signal number and ledgers it in sess.signals_sent. Unknown
    signal or dead process fails loudly, nothing is faked."""
    if isinstance(sig,str):
        num=SESSION_SIGNALS.get(sig.upper().removeprefix("SIG"))
        if num is None: raise AdbError(f"bad signal {sig!r}")
    elif sig in SESSION_SIGNALS.values(): num=int(sig)
    else: raise AdbError(f"bad signal {sig!r}")
    proc=getattr(sess,"proc",None)
    if proc is None or proc.poll() is not None:
        raise AdbError("signal to dead session")
    if getattr(sess,"mode",None)=="pty":
        _os.killpg(_os.getpgid(proc.pid),num)
    else:
        proc.send_signal(num)
    if not hasattr(sess,"signals_sent"): sess.signals_sent=[]
    sess.signals_sent.append(num)
    return num
def session_resize(sess,rows,cols):
    """Resize a shell,v2 session via its window packet path (range
    validated there); returns the applied (rows,cols)."""
    if not isinstance(sess,ShellV2Session):
        raise AdbError("resize needs shell,v2 session")
    sess.feed(shell_v2_encode(5,struct.pack("<II",int(rows),int(cols))))
    return sess.window
def session_exit_info(sess):
    """Decode finished session exit: normal code xor killing signal
    (returncode<0), never both, None while still running fields."""
    rc=sess.proc.returncode
    if rc is None: return {"exit_code":None,"signal":None}
    if rc<0: return {"exit_code":None,"signal":-rc}
    return {"exit_code":rc,"signal":None}
def mdns_encode_goodbye(svc):
    """mDNS goodbye: same announce shape with TTL=0 (RFC 6762
    10.1); ingest_wire truly withdraws the service."""
    return mdns_encode_announce(svc,ttl=0)
