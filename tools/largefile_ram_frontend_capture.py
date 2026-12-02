"""Private bounded transport for the opt-in RAM frontend; no standalone work.
Supplied manifest hash is caller authority, never inferred from observed maps.
All blocking I/O still needs the documented external hard watchdog.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import time

MIB=1<<20
STDOUT_CAP=64*MIB
STDERR_CAP=128*MIB
JOURNAL_CAP=128*MIB
REPORT_CAP=32*MIB
NATIVE_READY_NS=2000000000
ACK_NS=250000000
DB_LOAD_ATTESTATION_PREFIX=b"CLAMAV_RAM_DB_LOAD_ATTESTATION_V2"
DB_LOAD_ATTESTATION_LINE_CAP=4096
DB_LOAD_ATTESTATION_RE=re.compile(
    rb"CLAMAV_RAM_DB_LOAD_ATTESTATION_V2 "
    rb"digest_status=(complete|failed) "
    rb"callback_events=(0|[1-9][0-9]*) "
    rb"cl_load_signatures=(0|[1-9][0-9]*) "
    rb"official_events=(0|[1-9][0-9]*) "
    rb"custom_events=(0|[1-9][0-9]*) "
    rb"digest=(unavailable|[0-9a-f]{64}) "
    rb"type_events=(\S{1,2400}) "
    rb"scope=parsed_sigload_callback_events_only\Z")
DB_LOAD_TYPE_EVENT_RE=re.compile(
    rb"([A-Za-z0-9_.+-]{1,31}):"
    rb"(0|[1-9][0-9]*):(0|[1-9][0-9]*)\Z")
DB_LOAD_UINT32_MAX=(1<<32)-1
DB_LOAD_UINT64_MAX=(1<<64)-1

def require(ok,message):
    if not ok:raise RuntimeError(message)

def parse_database_load_attestation(line):
    """Parse the exact non-filtering V2 signature-load callback record."""
    require(isinstance(line,bytes) and len(line)<=DB_LOAD_ATTESTATION_LINE_CAP,
            'database-load attestation line exceeds its cap')
    match=DB_LOAD_ATTESTATION_RE.fullmatch(line)
    require(match is not None,'database-load attestation line malformed')
    status,callback,loaded,official,custom,digest,type_events=match.groups()
    callback,loaded,official,custom=map(int,(callback,loaded,official,custom))
    require(callback<=DB_LOAD_UINT64_MAX and
            official<=DB_LOAD_UINT64_MAX and custom<=DB_LOAD_UINT64_MAX and
            loaded<=DB_LOAD_UINT32_MAX,
            'database-load attestation counters exceed producer integer widths')
    require(callback>0 and loaded>0 and official+custom==callback,
            'database-load attestation event counts are incomplete or inconsistent')
    require(type_events!=b'-','database-load attestation lacks signature type events')
    type_rows=type_events.split(b',')
    require(len(type_rows)<=32,'database-load attestation has too many signature types')
    type_names=set();type_official=0;type_custom=0
    for row in type_rows:
        type_match=DB_LOAD_TYPE_EVENT_RE.fullmatch(row)
        require(type_match is not None,'database-load attestation type event is malformed')
        type_name,official_text,custom_text=type_match.groups()
        require(type_name not in type_names,'database-load attestation repeats a signature type')
        type_names.add(type_name)
        type_official+=int(official_text);type_custom+=int(custom_text)
        require(type_official<=DB_LOAD_UINT64_MAX and type_custom<=DB_LOAD_UINT64_MAX,
                'database-load attestation type totals exceed producer integer widths')
    require(type_official==official and type_custom==custom,
            'database-load attestation type totals disagree with aggregate counts')
    require((status==b'complete' and re.fullmatch(rb'[0-9a-f]{64}',digest) is not None),
            'database-load attestation digest is incomplete')
    return {'schema':'clamav-ram-db-load-attestation-v2',
            'digest_status':status.decode('ascii'),
            'callback_events':callback,
            'cl_load_signatures':loaded,
            'official_events':official,
            'custom_events':custom,
            'digest_sha256':digest.decode('ascii'),
            'type_events':type_events.decode('ascii'),
            'scope':'parsed_sigload_callback_events_only',
            'line_sha256':hashlib.sha256(line+b'\n').hexdigest()}

def stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns)

def strict_object(pairs):
    out={}
    for key,value in pairs:
        require(key not in out,'duplicate manifest key');out[key]=value
    return out

def append_jsonl(path,value,limit=JOURNAL_CAP):
    data=(json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode()
    require(len(data)<=4*MIB,'process metadata row exceeds4MiB; incomplete')
    fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    try:
        before=os.fstat(fd);require(stat.S_ISREG(before.st_mode) and before.st_size+len(data)<=limit,'process journal prewrite cap')
        view=memoryview(data)
        while view:
            n=os.write(fd,view);require(n>0,'short metadata journal write');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)

def persist_report(path,report):
    data=(json.dumps(report,sort_keys=True,allow_nan=False)+'\n').encode()
    require(len(data)<=REPORT_CAP,'terminal report32MiB cap')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        view=memoryview(data)
        while view:
            n=os.write(fd,view);require(n>0,'short terminal report write');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
    directory=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(directory)
    finally:os.close(directory)

def bounded_bytes(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd);require(stat.S_ISREG(first.st_mode) and first.st_size<=limit,'regular bounded metadata')
        chunks=[];size=0
        while True:
            b=os.read(fd,min(65536,limit-size+1))
            if not b:break
            size+=len(b);require(size<=limit,'metadata grew past cap');chunks.append(b)
        require(size==first.st_size and stamp(first)==stamp(os.fstat(fd)),'metadata FD changed')
        return b''.join(chunks)
    finally:os.close(fd)

class NativeManifest:
    def __init__(self,path,expected_sha,scanner,check):
        require(isinstance(expected_sha,str) and re.fullmatch('[0-9a-f]{64}',expected_sha),'explicit manifest SHA256 required')
        raw=bounded_bytes(path,MIB);require(hashlib.sha256(raw).hexdigest()==expected_sha,'supplied native manifest SHA mismatch')
        value=json.loads(raw,object_pairs_hook=strict_object)
        require(type(value) is dict and set(value)=={'schema','executable','files'} and value['schema']=='RAM-native-closure-v1','versioned exact native manifest schema')
        require(type(value['files']) is dict and 1<=len(value['files'])<=64,'native closed-file count')
        self.exe=str(Path(scanner).resolve(strict=True));require(value['executable']==self.exe and self.exe in value['files'],'manifest executable equals selected scanner')
        self.sha256=expected_sha;self.path=Path(path);self.expected=value['files'];self.files={};self.last_observation=None;total=0
        for name,pin in self.expected.items():
            check();p=Path(name)
            require(p.is_absolute() and str(p.resolve(strict=True))==name and '..' not in p.parts,'native canonical absolute path')
            require(type(pin) is dict and set(pin)=={'bytes','sha256'} and type(pin['bytes']) is int and 0<pin['bytes']<=256*MIB and type(pin['sha256']) is str and re.fullmatch('[0-9a-f]{64}',pin['sha256']),'exact native byte/hash pin')
            total+=pin['bytes'];require(total<=384*MIB,'native closure384MiB cap')
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            try:
                first=os.fstat(fd);require(stat.S_ISREG(first.st_mode) and first.st_size==pin['bytes'],'native file size/type')
                h=hashlib.sha256();seen=0
                while True:
                    check();block=os.read(fd,MIB)
                    if not block:break
                    h.update(block);seen+=len(block);require(seen<=pin['bytes'],'native grew')
                require(stamp(first)==stamp(os.fstat(fd)) and seen==pin['bytes'] and h.hexdigest()==pin['sha256'],'native prehash drift/mismatch')
                self.files[name]=dict(bytes=seen,sha256=h.hexdigest(),stamp=stamp(first))
            finally:os.close(fd)
        check()
    def check_paths(self):
        for name,pin in self.files.items():
            require(stamp(os.stat(name,follow_symlinks=False))==pin['stamp'],'native prehashed identity changed '+name)
    def ready(self,process,spawn_ns,work_deadline,check,capture):
        end=min(work_deadline,spawn_ns+NATIVE_READY_NS);last=None
        def proc_check():
            check()
            require(time.monotonic_ns()<end,'native authentication crossed original2s endpoint')
        while time.monotonic_ns()<end:
            check();capture.pump(0);require(process.poll() is None,'native exited before authenticated ACK')
            first=_identity(process.pid,check=proc_check);self.check_paths()
            raw=bounded_proc(Path('/proc')/str(process.pid)/'maps',4*MIB,check=proc_check)
            self.last_observation=dict(pid=process.pid,raw_stat_before=first['raw_stat'],raw_maps=raw.decode('utf-8'),spawn_monotonic_ns=spawn_ns,observed_monotonic_ns=time.monotonic_ns(),startup_endpoint_ns=end)
            exe=os.readlink('/proc/%d/exe'%process.pid);require(exe==self.exe,'actual native executable mismatch/deleted')
            present=set()
            for line in raw.decode('utf-8').splitlines():
                f=line.split(None,5);require(len(f)>=5,'native maps grammar')
                if len(f)<6 or not f[5].startswith('/'):
                    require('x' not in f[1] or (len(f)==6 and f[5] in ('[vdso]','[vsyscall]')),'unknown anonymous executable map');continue
                path=f[5];require(not path.endswith(' (deleted)'),'deleted native mapped file')
                if path not in self.files:
                    require('x' not in f[1],'unknown executable provider '+path);continue
                pin=self.files[path];device,inode=pin['stamp'][:2];major,minor=(int(v,16) for v in f[3].split(':'))
                require(int(f[4])==inode and (major,minor)==(os.major(device),os.minor(device)),'actual native VMA inode/device differs from prehash')
                if 'x' in f[1]:present.add(path)
            second=_identity(process.pid,check=proc_check);require(first['start_ticks']==second['start_ticks'],'native generation changed during maps')
            last=dict(pid=process.pid,start_ticks=first['start_ticks'],raw_stat_before=first['raw_stat'],raw_stat_after=second['raw_stat'],raw_maps=raw.decode('utf-8'),exe=exe,manifest_sha256=self.sha256,present=sorted(present),missing=sorted(set(self.files)-present),spawn_monotonic_ns=spawn_ns,observed_monotonic_ns=time.monotonic_ns(),startup_endpoint_ns=end)
            self.last_observation = last
            if present==set(self.files):
                self.check_paths();check();require(time.monotonic_ns()<end,'native authentication crossed original2s endpoint')
                return last
            capture.pump(.005)
        error=RuntimeError('native identity/maps incomplete within original2s startup window')
        error.observation=last
        raise error
    def terminal(self,check):
        # Rehash from supplied expected pins; never learn new providers after ACK.
        result={}
        require(hashlib.sha256(bounded_bytes(self.path,MIB)).hexdigest()==self.sha256,'manifest bytes changed at terminal')
        self.check_paths()
        for name,pin in self.files.items():
            check();fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC);h=hashlib.sha256();size=0
            try:
                require(stamp(os.fstat(fd))==pin['stamp'],'terminal native identity')
                while True:
                    check();b=os.read(fd,MIB)
                    if not b:break
                    size+=len(b);require(size<=pin['bytes'],'terminal native grew');h.update(b)
                require(stamp(os.fstat(fd))==pin['stamp'] and size==pin['bytes'] and h.hexdigest()==pin['sha256'],'terminal native content drift')
            finally:os.close(fd)
            result[name]=dict(bytes=size,sha256=h.hexdigest())
        return result

def bounded_proc(path,cap,*,check=None):
    # Unbuffered procfs reads may return a nonempty prefix. Only b'' is EOF;
    # retain one open description and probe one byte past an exact cap.
    chunks=[];size=0
    with path.open('rb',buffering=0) as f:
        while True:
            if check is not None:check()
            block=f.read(min(65536,cap-size+1))
            if check is not None:check()
            require(isinstance(block,bytes),'proc metadata read did not return bytes')
            if block==b'':return b''.join(chunks)
            size+=len(block);require(size<=cap,'proc metadata cap');chunks.append(block)

def _identity(pid,*,check=None):
    raw=bounded_proc(Path('/proc')/str(pid)/'stat',4096,check=check).decode('ascii');at=raw.rfind(')');f=raw[at+2:].split()
    require(at>0 and raw.split('(',1)[0].strip()==str(pid) and len(f)>=20 and f[19].isdecimal(),'native stat/start grammar')
    return dict(pid=pid,start_ticks=int(f[19]),state=f[0],raw_stat=raw)

class BoundedCapture:
    """Single owner, no reader threads or unbounded communicate. EOF is actual."""
    def __init__(self,process,evidence):
        self.selector=None;self.ready=False;self.errors=[];self.rows={};self.streams={}
        self._stderr_line=bytearray();self._stderr_line_overflow=False
        self._database_load_attestation=None;self._database_load_attestation_error=None
        for name,stream,cap in (('stdout',process.stdout,STDOUT_CAP),('stderr',process.stderr,STDERR_CAP)):
            self.rows[name]=dict(bytes=0,cap_bytes=cap,eof=False,error=None)
            self.streams[name]=dict(pipe=stream,file=None)
        try:
            self.selector=selectors.DefaultSelector()
            for name,item in self.streams.items():
                os.set_blocking(item['pipe'].fileno(),False)
                fd=os.open(Path(evidence)/('scanner.'+name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
                item['file']=os.fdopen(fd,'wb',buffering=0)
                self.selector.register(item['pipe'],selectors.EVENT_READ,name)
            self.ready=True
        except BaseException as error:
            self.errors.append('capture setup '+repr(error));raise
    def _finish_stderr_line(self, *, newline):
        line=bytes(self._stderr_line)
        has_marker=(DB_LOAD_ATTESTATION_PREFIX in line or
                    (self._stderr_line_overflow and
                     line.startswith(DB_LOAD_ATTESTATION_PREFIX)))
        if has_marker:
            if not newline:
                self._database_load_attestation_error='database-load attestation line is unterminated'
            elif self._stderr_line_overflow:
                self._database_load_attestation_error='database-load attestation line exceeds its cap'
            elif not line.startswith(DB_LOAD_ATTESTATION_PREFIX+b' '):
                self._database_load_attestation_error='database-load attestation marker is not at line start'
            elif self._database_load_attestation is not None:
                self._database_load_attestation_error='duplicate database-load attestation records'
            else:
                try:self._database_load_attestation=parse_database_load_attestation(line)
                except BaseException as error:self._database_load_attestation_error=str(error)
        self._stderr_line.clear();self._stderr_line_overflow=False
    def _observe_stderr(self,block, *, eof=False):
        remaining=block
        while remaining:
            newline=remaining.find(b'\n')
            if newline<0:
                piece=remaining;remaining=b''
                if not self._stderr_line_overflow:
                    if len(self._stderr_line)+len(piece)<=DB_LOAD_ATTESTATION_LINE_CAP:
                        self._stderr_line.extend(piece)
                    else:
                        self._stderr_line_overflow=True
                break
            piece=remaining[:newline];remaining=remaining[newline+1:]
            if not self._stderr_line_overflow:
                if len(self._stderr_line)+len(piece)<=DB_LOAD_ATTESTATION_LINE_CAP:
                    self._stderr_line.extend(piece)
                else:
                    self._stderr_line_overflow=True
            self._finish_stderr_line(newline=True)
        if eof and self._stderr_line:
            self._finish_stderr_line(newline=False)
    def wait_for_database_load_attestation(self,process,check,timeout_seconds):
        require(type(timeout_seconds) in (int,float) and timeout_seconds>0,
                'database-load attestation wait timeout is invalid')
        deadline=time.monotonic()+timeout_seconds
        while True:
            if self._database_load_attestation_error is not None:
                raise RuntimeError(self._database_load_attestation_error)
            if self._database_load_attestation is not None:
                return dict(self._database_load_attestation)
            check()
            if process.poll() is not None:
                raise RuntimeError('scanner exited before database-load attestation')
            if self.rows['stderr']['eof']:
                raise RuntimeError('scanner stderr reached EOF before database-load attestation')
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise RuntimeError('database-load attestation did not arrive before its deadline')
            self.pump(min(.05,remaining))
    def pump(self,timeout=0):
        require(self.ready and not self.errors,'capture setup/previous failure')
        for key,unused in self.selector.select(timeout):
            name=key.data;item=self.streams[name];row=self.rows[name]
            try:
                # Bounded service avoids starving cancellation/resource checks.
                for unused in range(16):
                    try:block=os.read(item['pipe'].fileno(),65536)
                    except BlockingIOError:break
                    if not block:
                        row['eof']=True;self.selector.unregister(item['pipe'])
                        if name=='stderr':self._observe_stderr(b'',eof=True)
                        break
                    require(row['bytes']+len(block)<=row['cap_bytes'],'native '+name+' prewrite capture cap; incomplete')
                    view=memoryview(block)
                    while view:
                        n=item['file'].write(view);require(n>0,'short captured output write');row['bytes']+=n;view=view[n:]
                    if name=='stderr':self._observe_stderr(block)
            except BaseException as error:
                row['error']=repr(error);self.errors.append(name+' '+repr(error));raise
    def finish(self,deadline):
        # Called independently after owned process containment/reap. No new timer.
        try:
            if self.ready and not self.errors:
                while not all(r['eof'] for r in self.rows.values()):
                    require(time.monotonic()<deadline,'capture EOF under original cleanup endpoint')
                    self.pump(min(.05,max(0,deadline-time.monotonic())))
        except BaseException as error:self.errors.append('capture drain '+repr(error))
        finally:
            for name,item in self.streams.items():
                for operation in ('flush','fsync','file-close','pipe-close'):
                    try:
                        if operation=='flush' and item['file'] is not None:item['file'].flush()
                        elif operation=='fsync' and item['file'] is not None:os.fsync(item['file'].fileno())
                        elif operation=='file-close' and item['file'] is not None:item['file'].close()
                        elif operation=='pipe-close':item['pipe'].close()
                    except BaseException as error:self.errors.append(name+' '+operation+' '+repr(error))
            try:
                if self.selector is not None:self.selector.close()
            except BaseException as error:self.errors.append('selector close '+repr(error))
        return dict(streams=self.rows,errors=list(self.errors),complete=bool(self.ready and not self.errors and all(r['eof'] for r in self.rows.values())))
