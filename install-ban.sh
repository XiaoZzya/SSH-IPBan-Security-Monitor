#!/bin/bash
# XiaoZ Ban Security Monitor v1.0.2 - standalone installer
set -euo pipefail
umask 077
if [ "$(id -u)" != 0 ]; then echo "请以 root 执行" >&2; exit 1; fi
if [ ! -x /usr/bin/python3 ]; then echo "缺少 /usr/bin/python3，请先安装 Python 3 后重试" >&2; exit 1; fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/ban.py" <<'XIAOZ_BAN_PANEL_PY'
#!/usr/bin/python3
# XiaoZ Ban Security Monitor v1.0.2
import argparse, collections, datetime as dt, gzip, glob, ipaddress, json, os, re, shutil, socket, sqlite3, subprocess, sys, time, unicodedata
from pathlib import Path

VERSION='1.0.2'
CONF=Path('/etc/xiaoz-ban/panel.json')
F2B='fail2ban-client'
COLOR='NO_COLOR' not in os.environ and (sys.stdout.isatty() or os.environ.get('FORCE_COLOR')=='1')
ENV={**os.environ,'LC_ALL':'C','LANG':'C'}

def execute(*args, timeout=8):
    try:
        p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',env=ENV,timeout=timeout)
        return p.returncode,p.stdout.strip(),p.stderr.strip()
    except (OSError,subprocess.TimeoutExpired) as e: return 1,'',str(e)
def out(*args,timeout=8):
    rc,s,_=execute(*args,timeout=timeout); return s if rc==0 else ''
def paint(s,c): return f'\033[{c}m{s}\033[0m' if COLOR else str(s)
def cyan(s): return paint(s,'1;36')
def green(s): return paint(s,'1;32')
def yellow(s): return paint(s,'1;33')
def red(s): return paint(s,'1;31')
def gray(s): return paint(s,'90')
def safe(s): return ''.join(c for c in str(s) if unicodedata.category(c) not in ('Cc','Cf'))
def ip(value):
    try:
        a=ipaddress.ip_address(value); return str(getattr(a,'ipv4_mapped',None) or a)
    except ValueError: return None

def span(v):
    try: v=int(v)
    except (ValueError,TypeError): return '未知'
    if v==-1: return '永久'
    if v<0: return '未知'
    a=[]
    for n,label in [(86400,'天'),(3600,'小时'),(60,'分钟'),(1,'秒')]:
        q,v=divmod(v,n)
        if q: a.append(str(q)+label)
    return ' '.join(a) or '0秒'
def stamp(v):
    try: return dt.datetime.fromtimestamp(float(v)).strftime('%Y-%m-%d %H:%M:%S')
    except (ValueError,TypeError,OverflowError,OSError): return '未知'
def section(s): print('\n'+gray('━'*60)+'\n'+cyan('◆ '+s)+'\n'+gray('━'*60))
def item(k,v): print('  '+k+'：'+str(v))
def config():
    try: return json.loads(CONF.read_text())
    except (OSError,ValueError): return {}
def os_name():
    if Path('/usr/trim/etc/version').is_file():
        return 'fnOS '+safe(Path('/usr/trim/etc/version').read_text().strip())
    p=out('pveversion') if shutil.which('pveversion') else ''
    if p: return safe(p)
    try:
        for l in Path('/etc/os-release').read_text().splitlines():
            if l.startswith('PRETTY_NAME='): return safe(l.split('=',1)[1].strip('"'))
    except OSError: pass
    return 'Linux'
def ssh_info():
    binary=shutil.which('sshd') or '/usr/sbin/sshd'
    raw=out(binary,'-T'); conf=collections.defaultdict(list)
    for l in raw.splitlines():
        k,_,v=l.partition(' '); conf[k].append(v)
    listen=out('ss','-H','-ltnp'); ports=set()
    for l in listen.splitlines():
        f=l.split()
        if len(f)>=5 and re.search(r'"sshd(?:-session)?"',l):
            p=f[3].rsplit(':',1)[-1]
            if p.isdigit(): ports.add(int(p))
    if out('systemctl','is-active','ssh.socket')=='active':
        for p in re.findall(r':(\d+)\s*\(Stream\)',out('systemctl','show','ssh.socket','-p','Listen','--value')):
            if re.search(r':'+p+r'\s',listen): ports.add(int(p))
    return ports,conf

def jail_names():
    rc,s,e=execute(F2B,'status')
    if rc: raise RuntimeError(e or s or 'Fail2ban 未运行或无访问权限')
    m=re.search(r'Jail list:\s*([^\n]*)',s)
    if not m:
        if re.search(r'Number of jail:\s*0\b',s): return []
        raise RuntimeError('无法解析 Jail 列表')
    return [j.strip() for j in m.group(1).split(',') if re.fullmatch(r'[\w.-]+',j.strip())]
def field(raw,key):
    m=re.search(re.escape(key)+r':[ \t]*([^\n]*)',raw); return m.group(1).strip() if m else '?'
def status(j):
    rc,s,e=execute(F2B,'status',j)
    if rc: return {'jail':j,'error':e or s}
    return {'jail':j,'failed':field(s,'Currently failed'),'total':field(s,'Total failed'),'banned':field(s,'Currently banned'),'totalban':field(s,'Total banned'),'ips':[v for v in field(s,'Banned IP list').split() if ip(v)],'raw':s}
def get(j,k): return out(F2B,'get',j,k)
def db_path():
    s=out(F2B,'get','dbfile')
    for l in s.splitlines():
        v=re.sub(r'^\s*(?:`-|\|-)?\s*','',l).strip().strip("'\"")
        if v.startswith('/') and Path(v).is_file(): return v
    return None

def db_records(jails,limit=10):
    p=db_path(); latest={}; history=[]
    if not p: return latest,history,'持久化数据库未启用或路径不可读取'
    try:
        with sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro',uri=True,timeout=2) as c:
            c.execute('PRAGMA query_only=ON')
            if not jails: return latest,history,None
            qs=','.join('?' for _ in jails)
            for row in c.execute('SELECT jail,ip,timeofban,bantime,bancount FROM bips WHERE jail IN ('+qs+')',jails): latest[(row[0],row[1])]=row
            history=c.execute('SELECT jail,ip,timeofban,bantime,bancount FROM bans WHERE jail IN ('+qs+') ORDER BY timeofban DESC LIMIT ?',(*jails,limit)).fetchall()
        return latest,history,None
    except sqlite3.Error as e: return latest,history,str(e)

EVENT=re.compile(r'\[([^\]]+)\]\s+(Restore Ban|Increase Ban|Found|Ban|Unban|Increase|Ignore)\s+(\S+)(?:\s+-\s+(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}))?')
LABEL={'Found':'异常认证','Ban':'执行封禁','Unban':'解除封禁','Increase':'延长封禁','Increase Ban':'延长封禁','Restore Ban':'恢复封禁','Ignore':'白名单放行'}
def parse_event(line,jails):
    m=EVENT.search(line)
    if not m: return None
    j,a,v,actual=m.groups(); address=ip(v)
    if j not in jails or not address: return None
    detected=line[:19].replace('T',' ')
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}',detected): detected='未知'
    return (detected,j,a,address,actual.replace('T',' ') if actual else None)
def log_target():
    s=out(F2B,'get','logtarget')
    for l in s.splitlines():
        l=re.sub(r'^\s*(?:`-|\|-)?\s*','',l).strip().strip("'\"")
        if l.startswith('/'): return l
    return None

def file_lines(paths,errors):
    for p in paths:
        if not Path(p).is_file(): continue
        try:
            with (gzip.open if p.endswith('.gz') else open)(p,'rt',encoding='utf-8',errors='replace') as f: yield from f
        except (OSError,EOFError) as e: errors.append(str(e))
def journal_lines(args,errors):
    try:
        with subprocess.Popen(['journalctl','--no-pager','-o','short-iso',*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,errors='replace',env=ENV) as p:
            yield from p.stdout
            if p.wait()!=0: errors.append('Journal 读取失败或不完整')
    except OSError as e: errors.append(str(e))
def normalize_journal(line):
    # Fail2ban 自身写入消息通常自带时间；否则使用 journal 时间。
    m=re.search(r'\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+\s+fail2ban\.',line)
    return line[m.start():] if m else line

def events(jails,live=False):
    errors=[]; target=log_target(); counts=collections.Counter(); recent=collections.deque(maxlen=15); all_recent=[]
    if target:
        if live:
            rc,s,e=execute('tail','-n','2000',target)
            if rc: errors.append(e or '日志不可读')
            lines=s.splitlines()
        else:
            paths=[p for p in glob.glob(glob.escape(target)+'*') if p==target or re.fullmatch(re.escape(target)+r'\.\d+(?:\.gz)?',p)]
            lines=file_lines(paths,errors)
    else:
        if live:
            rc,s,e=execute('journalctl','-u','fail2ban.service','-n','2000','--no-pager','-o','short-iso')
            if rc: errors.append(e or 'Journal 不可读')
            lines=map(normalize_journal,s.splitlines())
        else: lines=map(normalize_journal,journal_lines(['-u','fail2ban.service'],errors))
    # Keep a bounded list of most recent events even when rotated files are unordered.
    import heapq
    heap=[]; seq=0
    for line in lines:
        e=parse_event(line,jails)
        if not e: continue
        if e[2]=='Found': counts[(e[1],e[3])]+=1
        seq+=1; entry=(e[0],seq,e)
        if len(heap)<15: heapq.heappush(heap,entry)
        elif entry[:2]>heap[0][:2]: heapq.heapreplace(heap,entry)
    return counts,[x[2] for x in sorted(heap,reverse=True)],errors,target or 'fail2ban.service Journal（如日志未写入此处可能缺失）'
def delay_text(d,a):
    if not a or d=='未知': return '发生时间或延迟未知'
    try: n=int((dt.datetime.fromisoformat(d)-dt.datetime.fromisoformat(a)).total_seconds())
    except ValueError: return '时间无法解析'
    if n<0: return '时间异常'
    return ('近实时检测' if n<=10 else '轻微延迟' if n<=60 else '历史补读或延迟检测')+' · '+span(n)
def event_style(a): return yellow if a=='Found' else green if a in ('Ignore','Unban') else red

def policy_dump():
    import ast
    cfg={}
    for l in out(F2B,'-d',timeout=15).splitlines():
        try: x=ast.literal_eval(l)
        except (ValueError,SyntaxError): continue
        if isinstance(x,list) and len(x)==4 and x[0]=='set' and str(x[2]).startswith('bantime.'):
            cfg.setdefault(x[1],{})[x[2]]=x[3]
    return cfg

def show(jails):
    c=config(); ports,sc=ssh_info(); rows=[status(j) for j in jails]
    print(gray('━'*60)); print(cyan('              安全防护中心 · Ban')); print(gray('              XiaoZ · Security Monitor v'+VERSION)); print(gray('━'*60))
    item('主机名称',safe(c.get('name') or socket.gethostname())); item('系统主机名',socket.gethostname()); item('操作系统',os_name()); item('查询时间',stamp(time.time()))
    item('防护版本',out(F2B,'--version') or '未知'); item('开机自启',out('systemctl','is-enabled','fail2ban') or '未知')
    item('SSH 实际识别监听端口',','.join(map(str,sorted(ports))) or '未确认'); item('SSH 配置默认认证(可能有 Match 覆盖)','密码 '+','.join(sc.get('passwordauthentication',['未知']))+' / 密钥 '+','.join(sc.get('pubkeyauthentication',['未知'])))
    item('历史保留配置',safe(out(F2B,'get','dbpurgeage').splitlines()[-1]) if out(F2B,'get','dbpurgeage') else '未知')
    dump=policy_dump(); latest,hist,err=db_records(jails)
    for s in rows:
        j=s['jail']; section(j+' · 实时防护统计及策略')
        if 'error' in s: print(red(safe(s['error']))); continue
        for key,label in [('failed','当前失败追踪对象'),('total','本次运行累计失败'),('banned','当前封禁IP'),('totalban','本次运行累计封禁')]: item(label,yellow(s[key]))
        item('失败阈值',get(j,'maxretry') or '未知'); item('统计窗口',span(get(j,'findtime'))); item('初始封禁',span(get(j,'bantime')))
        item('防火墙动作',' | '.join(safe(v) for v in get(j,'actions').splitlines()) or '未知')
        jm=get(j,'journalmatch'); lp=get(j,'logpath'); item('日志来源',' | '.join(safe(v) for v in (lp if '/' in lp else jm or lp or '未读取到').splitlines()))
        item('白名单',''); white=get(j,'ignoreip'); print('\n'.join('    '+safe(v) for v in white.splitlines()[1:]) or '    未读取到')
        p=dump.get(j,{}); item('递增封禁(磁盘配置)',p.get('bantime.increment','未读取到'))
        if p.get('bantime.increment') is True or str(p.get('bantime.increment')).lower()=='true':
            item('倍率(磁盘配置)',p.get('bantime.multipliers') or '默认公式/未设置显式倍率'); item('最长时间(磁盘配置)',p.get('bantime.maxtime','未读取到'))
            # Only render fixed schedule for an explicit, simple multiplier policy.
            try:
                base=int(get(j,'bantime')); factor=float(p.get('bantime.factor',1)); maxraw=str(p.get('bantime.maxtime','')); cap=int(maxraw[:-1])*86400 if re.fullmatch(r'\d+d',maxraw) else int(maxraw)
                if str(p.get('bantime.rndtime','0'))=='0' and base>0 and cap>0:
                    item('预设时长',' → '.join(span(min(cap,int(base*factor*int(m)))) for m in str(p['bantime.multipliers']).split()))
            except (ValueError,TypeError,KeyError): pass
        section(j+' · 当前封禁详情')
        if not s['ips']: print(green('  ✓ 当前没有被封禁的 IP'))
        for v in s['ips']:
            print(red('  '+v)); r=latest.get((j,v))
            if r:
                _,_,start,length,num=r; item('数据库累计封禁',num); item('开始时间',stamp(start)); item('时长',span(length)); item('预计解除', '永久' if length==-1 else stamp(start+length)); item('预计剩余','永久' if length==-1 else span(max(0,start+length-time.time())))
            else: print(gray('  数据库时间未读取到，请用 ban list 查看原始状态'))
    section('最近10条数据库封禁记录')
    if err: print(yellow(safe(err)))
    if not hist: print(gray('  暂无可读取记录；手动解封可能移除数据库记录'))
    for j,v,t,l,n in hist: print(f'  {stamp(t)} [{safe(j)}] {safe(v)} | {span(l)} | 第{n}次')
    counts,recent,errors,source=events(jails)
    section('历史异常 IP 排行 TOP 10（Fail2ban 日志）')
    for i,((j,v),n) in enumerate(counts.most_common(10),1): print(f'  {i:02d}. [{j}] {v}  {n} 条')
    if not counts: print(gray('  暂无匹配事件'))
    item('统计来源',source); print(gray('  仅统计现存 Found 日志；ban history 可查安装前记录'))
    section('最近15条防护事件')
    for d,j,a,v,t in recent:
        print('\n  '+event_style(a)(f'[{j}] {LABEL[a]}：{v}'))
        if a=='Found': item('发生时间',t or '未知'); item('检测时间',d); item('事件性质',delay_text(d,t))
        else: item('操作时间',d)
    if not recent: print(gray('  暂无匹配事件'))
    for e in errors: print(yellow('日志读取异常：'+safe(e)))
    section('常用管理命令')
    for k,v in [('实时监控','ban live'),('历史异常统计','ban history'),('封禁列表','ban list'),('手动封禁','ban ip IP [JAIL]'),('手动解封','ban unban IP [JAIL]'),('完整帮助','ban help')]: item(k,green(v))
    print(gray('\n只读面板 · 计数按 Jail 统计 · 异常认证不代表成功入侵'))

def history(jails):
    section('历史异常认证统计（原始日志）')
    errors=[]; sources=[]; counts=collections.Counter(); first=None; last=None; today=0
    ssh=re.compile(r'(?:sshd(?:-session)?\[\d+\]:\s+)(?:Invalid user|Failed publickey|Failed password).*?\bfrom (\S+) port \d+')
    pve=re.compile(r'pvedaemon\[\d+\]:\s+authentication failure; rhost=(\S+) user=')
    def scan(lines,pattern,kind):
        nonlocal first,last,today
        for line in lines:
            m=pattern.search(line); v=ip(m.group(1)) if m else None
            if not v: continue
            counts[(kind,v)]+=1; raw=line[:19].replace('T',' ')
            if not re.match(r'\d{4}-\d{2}-\d{2} ',raw):
                # Traditional syslog omits year; don't invent it.
                continue
            first=min(first,raw) if first else raw; last=max(last,raw) if last else raw
            if raw[:10]==dt.date.today().isoformat(): today+=1
    if 'sshd' in jails:
        paths=[p for p in glob.glob('/var/log/auth.log*') if re.fullmatch(r'/var/log/auth\.log(?:\.\d+(?:\.gz)?)?',p)]
        # Prefer the actual active jail source, to avoid duplicate file+journal logs.
        jm=get('sshd','journalmatch'); lp=get('sshd','logpath')
        if paths and ('/var/log/auth.log' in lp or not jm):
            sources.append('auth.log 及轮转日志'); scan(file_lines(paths,errors),ssh,'sshd')
        else:
            sources.append('SSH Journal'); scan(journal_lines(['_COMM=sshd','+','_COMM=sshd-session','+','_SYSTEMD_UNIT=ssh.service','+','_SYSTEMD_UNIT=sshd.service'],errors),ssh,'sshd')
    if 'pve-web' in jails:
        sources.append('pvedaemon Journal'); scan(journal_lines(['-u','pvedaemon.service'],errors),pve,'pve-web')
    item('来源',' / '.join(sources) or '无受支持的原始认证日志规则'); item('历史匹配日志总数',sum(counts.values())); item('涉及独立IP',len({v for _,v in counts})); item('今日记录（含明确日期）',today); item('最早明确日期',first or '未知'); item('最近明确日期',last or '未知')
    for i,((j,v),n) in enumerate(counts.most_common(30),1): print(f'  {i:02d}. [{j}] {v}  {n} 条')
    print(gray('  包含白名单及本人误操作；日志条数不等于独立攻击次数。传统 syslog 无年份的记录计入总数，不计入日期统计。'))
    other=set(jails)-{'sshd','pve-web'}
    if other: print(gray('  其他 Jail 原始历史尚未适配：'+', '.join(sorted(other))+'；请参考主面板 Found 统计。'))
    for e in errors: print(yellow(safe(e)))

def fit(s,w):
    result=[]; used=0
    for c in safe(s):
        n=0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ('W','F') else 1
        if used+n>w: break
        result.append(c); used+=n
    return ''.join(result)
def live_snapshot(jails, width, height):
    rows=[]; width=max(1,width-1); height=max(1,height-1)
    def add(s,style=None):
        s=fit(s,width); rows.append(style(s) if style else s)
    add('◆ '+safe(config().get('name') or socket.gethostname())+' · 实时安全监控',cyan); add(stamp(time.time())+' | 5秒刷新 | Ctrl+C退出',gray)
    add('━'*min(width,60),gray)
    data=[status(j) for j in jails]
    for s in data:
        j=s['jail']
        if len(rows)>=max(3,height//3): break
        if 'error' in s: add(j+' 状态读取失败',red); continue
        add(f"{j} | 追踪 {s['failed']} | 失败 {s['total']} | 封禁 {s['banned']} | 累计 {s['totalban']}",yellow if s['banned']!='0' else green)
    if not data: add('没有运行中的 Jail',yellow)
    if len(data)>max(0,max(3,height//3)-3): add('完整规则及计数：ban',gray)
    add('◆ 当前封禁 IP',cyan)
    ips=[(s['jail'],v) for s in data for v in s.get('ips',[])]
    if not ips: add('  无封禁 IP' if data and all('error' not in s for s in data) else '  没有可确认的封禁状态',green if data and all('error' not in s for s in data) else yellow)
    for j,v in ips[:min(4,max(1,height//8))]: add(f'  [{j}] {v}',red)
    if len(ips)>min(4,max(1,height//8)): add('  更多封禁：ban list',gray)
    add('◆ 最近防护事件（日志末尾）',cyan)
    _,recent,errors,_=events(jails,True)
    shown=0
    for d,j,a,v,t in recent:
        event=[(f'[{j}] {LABEL[a]}：{v}',event_style(a))]
        if a=='Found': event.extend([(f'  发生：{t or "未知"}',gray),(f'  检测：{d}',gray),('  '+delay_text(d,t),gray)])
        else: event.append(('  时间：'+d,gray))
        if len(rows)+len(event)+1>height: break
        for text,style in event: add(text,style)
        shown+=1
    if not recent: add('  暂无匹配事件或日志不可用',gray)
    elif shown<len(recent): add(f'  还有 {len(recent)-shown} 条近期事件 · ban 查看',gray)
    if errors: add('日志读取异常 · ban 查看详情',yellow)
    return '\n'.join(rows[:height])
def live():
    import select, termios
    def render():
        size=shutil.get_terminal_size((100,30))
        try: return live_snapshot(jail_names(),size.columns,size.lines)
        except RuntimeError as e: return red('Fail2ban 状态不可用：'+safe(e))
    if not (sys.stdout.isatty() and sys.stdin.isatty()):
        print(render()); return
    fd=sys.stdin.fileno()
    old=termios.tcgetattr(fd)
    mode=termios.tcgetattr(fd)
    mode[3] &= ~(termios.ECHO | termios.ICANON | termios.ECHONL)
    mode[6][termios.VMIN]=1
    mode[6][termios.VTIME]=0
    try:
        termios.tcsetattr(fd,termios.TCSAFLUSH,mode)
        sys.stdout.write('\033[?1049h\033[?25l'); sys.stdout.flush()
        while True:
            sys.stdout.write('\033[H\033[2J'+render()); sys.stdout.flush()
            deadline=time.monotonic()+5
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0: break
                ready,_,_=select.select([fd],[],[],remaining)
                if not ready: break
                data=os.read(fd,4096)
                if not data: return
    except KeyboardInterrupt: pass
    finally:
        try:
            termios.tcsetattr(fd,termios.TCSAFLUSH,old)
        finally:
            sys.stdout.write('\033[?25h\033[?1049l'); sys.stdout.flush()

def choose(jails,j):
    if j:
        if j not in jails: raise RuntimeError('Jail 未启用：'+j)
        return j
    if len(jails)==1: return jails[0]
    raise RuntimeError('请明确指定 Jail：'+', '.join(jails))
def help_text():
    print('''Ban Security Monitor v1.0.2
  ban                     完整中文面板
  ban live                自适应实时监控（5秒刷新）
  ban history             安装前原始认证日志统计（SSH / PVE Web）
  ban list [JAIL]         当前封禁列表与原始时间
  ban info IP             指定IP当前状态及数据库记录
  ban ip IP [JAIL]        手动封禁（需确认）
  ban unban IP [JAIL]     手动解封（可能清除递增历史）
  ban status              Fail2ban原始状态
  ban log                 实时日志（Ctrl+C退出）
  ban reload              检查并重载已有配置（需确认）
  ban version             查看工具版本
  ban help                完整帮助
  多个 Jail 时，手动封禁/解封必须明确指定 Jail。
  配置：/etc/xiaoz-ban/panel.json（面板名称，不更改系统主机名）
  原有 Fail2ban 配置：/etc/fail2ban/''')
    print('\n◆ 如何修改封禁策略')
    managed=Path('/etc/fail2ban/jail.d/99-xiaoz-ban-ssh.local')
    if managed.is_file():
        print('  编辑配置（nano 或 vi）：nano '+str(managed))
    else:
        print('  已有自定义 Fail2ban：先定位对应 Jail 的 .local 配置，不覆盖原规则。')
        print('  配置目录：/etc/fail2ban/jail.local 和 /etc/fail2ban/jail.d/')
    print('  以下为本工具新安装的默认参数示例（现有规则可能不同）：')
    print('    maxretry = 5            # 失败计数阈值')
    print('    findtime = 24h          # 统计窗口')
    print('    bantime = 10m           # 首次封禁时长')
    print('    bantime.increment = true  # 启用递增封禁')
    print('    bantime.factor = 1')
    print('    bantime.multipliers = 1 144 1008 2016 4032 8064 16128 32256 52560')
    print('    bantime.maxtime = 365d    # 最长封禁')
    print('    bantime.rndtime = 0       # 不添加随机时长')
    print('  默认预设：10分钟→24小时→7天→14天→28天→56天→112天→224天→365天')
    print('  倍率以 bantime 为基准；修改首次时长时请同步调整倍率和上限。')
    print('  修改前备份配置；修改后执行 ban reload（确认后检查语法并重载）。')
    print('  执行 ban 查看当前参数；已封禁 IP 的时长不保证随新策略立即改变。')
def confirm(msg): return sys.stdin.isatty() and input(msg+' [y/N]：').strip().lower() in ('y','yes')
def main():
    p=argparse.ArgumentParser(add_help=False); p.add_argument('command',nargs='?',default='show'); p.add_argument('args',nargs='*'); ns=p.parse_args()
    cmd,args=ns.command,ns.args
    if cmd in ('help','version'): print(VERSION) if cmd=='version' else help_text(); return
    if cmd=='live' and not args: live(); return
    if cmd=='log' and not args:
        t=log_target(); subprocess.run(['tail','-F',t] if t else ['journalctl','-fu','fail2ban.service']); return
    jails=jail_names()
    if cmd=='show' and not args: show(jails)
    elif cmd=='history' and not args: history(jails)
    elif cmd=='status' and not args:
        print(out(F2B,'status')); [print(out(F2B,'status',j)) for j in jails]
    elif cmd=='list' and len(args)<=1:
        for j in ([choose(jails,args[0])] if args else jails):
            print(cyan(j)); rc,s,e=execute(F2B,'get',j,'banip','--with-time'); print(s if rc==0 else status(j).get('raw',e))
    elif cmd=='info' and len(args)==1:
        v=ip(args[0]);
        if not v: raise RuntimeError('IP 地址无效')
        latest,_,err=db_records(jails)
        for j in jails:
            s=status(j); item(j,'当前封禁' if v in [ip(x) for x in s.get('ips',[])] else '未列入当前封禁' if 'error' not in s else '未知')
            for (jj,a),r in latest.items():
                if jj==j and ip(a)==v: item('最近数据库记录',f'{stamp(r[2])} | {span(r[3])} | 第{r[4]}次')
        if err: print(yellow(safe(err)))
    elif cmd in ('ip','unban') and 1<=len(args)<=2:
        v=ip(args[0]); j=choose(jails,args[1] if len(args)==2 else None)
        if not v: raise RuntimeError('IP 地址无效，仅允许单个 IPv4/IPv6')
        if cmd=='ip':
            addr=ipaddress.ip_address(v); trusted=os.environ.get('SSH_CONNECTION','').split()
            if addr.is_loopback or (trusted and v==ip(trusted[0])): raise RuntimeError('拒绝封禁本机回环或当前 SSH 来源')
            rc,w,e=execute(F2B,'get',j,'ignoreip')
            if rc: raise RuntimeError('无法确认白名单：'+e)
            for token in w.split():
                try:
                    if addr in ipaddress.ip_network(token,strict=False): raise RuntimeError('拒绝封禁白名单IP')
                except ValueError: pass
        if confirm(f'确认在 {j} 中'+('封禁' if cmd=='ip' else '解封')+' '+v+('（可能清除历史）' if cmd=='unban' else '')):
            rc,s,e=execute(F2B,'set',j,'banip' if cmd=='ip' else 'unbanip',v,timeout=30)
            print(s or e); 
            if rc: raise RuntimeError('操作失败')
        else: print('已取消')
    elif cmd=='reload' and not args:
        if confirm('确认检查并重载现有 Fail2ban 配置'):
            subprocess.run([F2B,'-t'],check=True); subprocess.run([F2B,'reload'],check=True)
    else: raise RuntimeError('用法错误，请运行 ban help')
if __name__=='__main__':
    try: main()
    except KeyboardInterrupt: pass
    except (RuntimeError,OSError,subprocess.CalledProcessError) as e: print(red('错误：'+safe(e)),file=sys.stderr); sys.exit(1)
XIAOZ_BAN_PANEL_PY
cat > "$work/install.py" <<'XIAOZ_BAN_INSTALL_PY'
#!/usr/bin/python3
import datetime, ipaddress, json, os, re, shutil, subprocess, sys, tempfile, time
import readline  # Protect the prompt and support editable terminal input.
from pathlib import Path
from ban import ssh_info, execute, out, ip

PANEL=Path('/usr/local/bin/ban'); CONF=Path('/etc/xiaoz-ban/panel.json'); FDIR=Path('/etc/fail2ban'); JAIL=FDIR/'jail.d/99-xiaoz-ban-ssh.local'; DB=FDIR/'fail2ban.d/99-xiaoz-ban-history.local'; FILTER=FDIR/'filter.d/sshd.local'; TAG='XiaoZ Ban Security Monitor'

def ask(s):
    try: return input(s).strip()
    except EOFError: raise RuntimeError('需要交互式终端；请先下载脚本，再执行 bash install-ban.sh')
def yes(s, default=False):
    hint = ' [Y/n]（回车默认 Y）：' if default else ' [y/N]（回车默认 N）：'
    while True:
        value = ask(s + hint).lower()
        if not value: return default
        if value in ('y','yes'): return True
        if value in ('n','no'): return False
        print('请输入 y 或 n，或直接回车使用默认值。')
def run(*args): subprocess.run(args,check=True)
def atomic(path,content,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(content if isinstance(content,bytes) else content.encode())
        os.chmod(tmp,mode); os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def active(name): return out('systemctl','is-active',name)=='active'
def package(name): return out('dpkg-query','-W','-f=${db:Status-Status}',name)=='installed'
def validate_apt(pkgs):
    rc,s,e=execute('apt-get','-s','install','--no-install-recommends','--no-upgrade',*pkgs,timeout=90)
    if rc: raise RuntimeError('APT 模拟安装失败：\n'+s+'\n'+e)
    print(s)
    if re.search(r'^Remv\s',s,re.M) or re.search(r'^Inst\s+\S+\s+\[',s,re.M): raise RuntimeError('APT 计划升级或移除已有软件，安装器已停止')
    m=re.search(r'\b(\d+) upgraded, (\d+) newly installed, (\d+) to remove',s)
    if not m or int(m[1]) or int(m[3]): raise RuntimeError('无法确认 APT 不升级/移除软件')

def main():
    if os.geteuid()!=0: raise RuntimeError('请以 root 执行')
    if not sys.stdin.isatty() or not sys.stdout.isatty(): raise RuntimeError('请在交互式 SSH 终端执行脚本，而不是通过管道输入')
    readline.set_auto_history(False)
    if not Path('/run/systemd/system').is_dir(): raise RuntimeError('仅支持 systemd Linux 主机')
    release={}
    for l in Path('/etc/os-release').read_text().splitlines():
        k,sep,v=l.partition('=')
        if sep: release[k]=v.strip('"\'')
    if release.get('ID') not in ('debian','ubuntu') and not Path('/usr/trim/etc/version').is_file() and not shutil.which('pveversion'): raise RuntimeError('当前仅支持 Debian、Ubuntu、PVE、fnOS')
    vendor=Path('/usr/trim/etc/version').is_file() or bool(shutil.which('pveversion'))
    existing=bool(shutil.which('fail2ban-client')) or package('fail2ban')
    # Only treat a known previous Ban script as ours; never replace unrelated commands.
    if os.path.lexists(PANEL):
        if PANEL.is_symlink() or not PANEL.is_file(): raise RuntimeError('ban 已存在且非普通文件，拒绝覆盖')
        original=PANEL.read_text(errors='replace')
        if not any(x in original for x in (TAG,'XiaoZ · fnOS Security Monitor','XiaoZ · PVE Security Monitor','WEBBAN_LIVE_V1','FNBAN_LIVE_V1')): raise RuntimeError('ban 已被其他程序占用，请先人工确认')
    other=shutil.which('ban')
    if other and Path(other).resolve()!=PANEL.resolve(): raise RuntimeError('PATH 中已有其他 ban 命令：'+other)
    if os.path.lexists(CONF) and (CONF.is_symlink() or not CONF.is_file()): raise RuntimeError('面板配置路径异常')
    default=os.uname().nodename
    if CONF.is_file():
        try: default=json.loads(CONF.read_text()).get('name') or default
        except (ValueError,OSError): pass
    print('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━')
    print('  XiaoZ · Ban Security Monitor v1.0.2')
    print('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━')
    print('系统：'+release.get('PRETTY_NAME','Linux'))
    name=ask(f'主机名称：[{default}]（回车为默认）：') or default
    if len(name)>80 or any(ord(c)<32 or ord(c)==127 for c in name): raise RuntimeError('主机名称过长或含控制字符')
    print('面板名称：'+name+'（不修改系统 hostname）')
    ports,sshconf=ssh_info(); print('SSH 实际识别监听端口：'+(','.join(map(str,sorted(ports))) or '未确认'))
    print('SSH 默认认证：密码 '+','.join(sshconf.get('passwordauthentication',['未知']))+' / 密钥 '+','.join(sshconf.get('pubkeyauthentication',['未知'])))
    if existing:
        if not shutil.which('fail2ban-client'): raise RuntimeError('Fail2ban 包已安装但命令不可用，请修复后重试')
        print('检测到已有 Fail2ban：仅安装/更新管理面板，不启动、重载或修改已有规则。')
        print(out('fail2ban-client','status') or '现有服务状态不可读；面板安装后仍需自行检查服务。')
    else:
        if vendor: raise RuntimeError('PVE/fnOS 未安装 Fail2ban：为避免影响厂商系统，本版不自动安装其底层防护。请先针对系统部署 Fail2ban。')
        if FDIR.exists() and any(p.is_file() or p.is_symlink() for p in FDIR.rglob('*')): raise RuntimeError('发现残留 /etc/fail2ban 配置，拒绝覆盖；请先人工检查')
        if not ports: raise RuntimeError('未确认实际 SSH 监听端口，拒绝自动启用')
        if not sshconf: raise RuntimeError('sshd -T 无法读取配置，拒绝自动启用')
        if any(not 1<=p<=65535 for p in ports): raise RuntimeError('SSH 端口无效')
        configured={int(p) for p in sshconf.get('port',[]) if p.isdigit()}
        # Socket-activated SSH may legitimately differ from sshd -T.
        if ports!=configured: print('注意：实际监听端口与 sshd -T 不同；以识别到的监听端口为准。')
        raw=ask('SSH 防护端口：['+','.join(map(str,sorted(ports)))+']（回车确认，可输入已识别端口的子集）：')
        if raw:
            try: selected={int(x.strip()) for x in raw.split(',')}
            except ValueError: raise RuntimeError('端口输入无效')
            if not selected or not selected<=ports: raise RuntimeError('输入包含未经确认的监听端口')
            ports=selected
        # Journal evidence preferred, especially on Debian 13 / Ubuntu socket activation.
        match=['_COMM=sshd','+','_COMM=sshd-session','+','_SYSTEMD_UNIT=ssh.service','+','_SYSTEMD_UNIT=sshd.service']
        j=out('journalctl','--no-pager','-n','30','-o','short-iso',*match)
        auth=Path('/var/log/auth.log'); backend=None
        if j and '-- No entries --' not in j and re.search(r'sshd(?:-session)?\[\d+\]:',j): backend='systemd'
        elif auth.is_file():
            sample=out('tail','-n','500',str(auth))
            if re.search(r'sshd(?:-session)?\[\d+\]:',sample): backend='polling'
        if not backend: raise RuntimeError('未在 Journal 或 auth.log 确认 SSH 日志，请先检查日志来源')
        if shutil.which('nft') and execute('nft','list','ruleset')[0]==0: action='nftables[type=multiport]'; pkg=[]
        elif shutil.which('iptables') and execute('iptables','-S','INPUT')[0]==0: action='iptables-multiport'; pkg=[]
        elif not shutil.which('nft') and not shutil.which('iptables'):
            action='iptables-multiport'; pkg=['iptables']
            print('未发现防火墙命令，将随 Fail2ban 安装 iptables 工具（不安装 iptables-persistent，不启动防火墙服务）。')
        else: raise RuntimeError('现有 nftables/iptables 不可用，拒绝自动更换或修改现有规则')
        if action=='iptables-multiport' and not pkg and Path('/proc/net/if_inet6').exists() and Path('/proc/net/if_inet6').read_text().strip():
            if not shutil.which('ip6tables') or execute('ip6tables','-S','INPUT')[0]!=0: raise RuntimeError('IPv6 已启用但 ip6tables 不可用，拒绝自动启用')
        whitelist=['127.0.0.0/8','::1']; conn=os.environ.get('SSH_CONNECTION','').split(); current=ip(conn[0]) if conn else None
        if current:
            print('当前 SSH 来源：'+current+'。若客户端会尝试多把错误密钥，可能达到封禁阈值。')
            if yes('将当前 SSH 来源加入长期白名单（固定可信地址才建议）'): whitelist.append(current)
        more=ask('其他可信 IP/CIDR 白名单（空格分隔，回车跳过）：')
        for v in more.split():
            try:
                n=ipaddress.ip_network(v,strict=True)
                if n.prefixlen==0: raise ValueError('不允许全网白名单')
                whitelist.append(str(n))
            except ValueError: raise RuntimeError('白名单无效或过宽：'+v)
        whitelist=list(dict.fromkeys(whitelist))
        pkgs=['fail2ban']+(['python3-systemd'] if backend=='systemd' else [])+pkg
        print('\n新安装计划：')
        print('  SSH TCP '+','.join(map(str,sorted(ports)))+' | '+backend+' | '+action)
        print('  24小时5次；10分钟→24小时→7天→14天→28天→56天→112天→224天→365天')
        print('  白名单：'+' '.join(whitelist)+'；数据库保留730天')
        print('  不修改 sshd、其他服务、系统防火墙默认策略。安装后请保留当前 SSH 会话，并开第二个窗口验证。')
        if not yes('确认安装并启用 SSH 防护', default=True): print('已取消'); return
        if yes('先刷新 APT 软件包索引（不升级系统）', default=True): run('apt-get','update')
        validate_apt(pkgs)
        # Stage the disabled jail before package installation, because package scripts may start Fail2ban.
        text='''# Managed by XiaoZ Ban installer v1.0.2
[sshd]
enabled = false
filter = sshd[mode=normal,publickey=any]
backend = {backend}
{logpath}port = {ports}
protocol = tcp
banaction = {action}
maxretry = 5
findtime = 24h
bantime = 10m
bantime.increment = true
bantime.factor = 1
bantime.multipliers = 1 144 1008 2016 4032 8064 16128 32256 52560
bantime.maxtime = 365d
bantime.rndtime = 0
bantime.overalljails = false
ignoreself = true
ignoreip = {white}
usedns = no
'''.format(backend=backend,logpath='logpath = /var/log/auth.log\n' if backend=='polling' else '',ports=','.join(map(str,sorted(ports))),action=action,white=' '.join(whitelist))
        atomic(JAIL,text)
        try:
            run('apt-get','install','-y','--no-install-recommends','--no-upgrade',*pkgs)
            if action=='iptables-multiport':
                if execute('iptables','-S','INPUT')[0]!=0: raise RuntimeError('iptables 不可用')
                if Path('/proc/net/if_inet6').exists() and Path('/proc/net/if_inet6').read_text().strip() and execute('ip6tables','-S','INPUT')[0]!=0: raise RuntimeError('ip6tables 不可用')
            atomic(DB,'[Definition]\ndbpurgeage = 63072000\n')
            if backend=='systemd':
                if os.path.lexists(FILTER): raise RuntimeError('发现额外 SSH filter 配置，拒绝覆盖')
                atomic(FILTER,'[Definition]\njournalmatch = _COMM=sshd + _COMM=sshd-session + _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service\n')
            # Verify real filter syntax and matches on a synthetic sample; no live connection is generated.
            with tempfile.TemporaryDirectory() as t:
                sample=Path(t)/'sample.log'; now=datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S')
                sample.write_text(f'{now} test sshd[12345]: Invalid user sample from 192.0.2.123 port 23456\n')
                rc,s,e=execute('fail2ban-regex',str(sample),'sshd[mode=normal,publickey=any]',timeout=30)
                print(s)
                if rc or not re.search(r'\b1 matched\b',s): raise RuntimeError('SSH 过滤器样本测试未通过：'+e)
            atomic(JAIL,text.replace('enabled = false','enabled = true',1))
            run('fail2ban-client','-t')
            run('systemctl','enable','--now','fail2ban')
            run('fail2ban-client','reload')
            for _ in range(5):
                rc,s,e=execute('fail2ban-client','status','sshd')
                if rc==0: print(s); break
                time.sleep(1)
            else: raise RuntimeError('SSH Jail 未启动')
            if out('fail2ban-client','get','sshd','maxretry')!='5' or out('fail2ban-client','get','sshd','findtime')!='86400' or out('fail2ban-client','get','sshd','bantime')!='600': raise RuntimeError('运行时封禁参数与计划不一致')
            print('SSH Jail 已启动；实际防火墙封禁与递增效果尚未实测。')
        except BaseException:
            atomic(JAIL,text)
            # This is a fresh install only; stop our newly installed jail safely.
            if shutil.which('fail2ban-client'):
                subprocess.run(['systemctl','stop','fail2ban'],check=False)
                subprocess.run(['systemctl','disable','fail2ban'],check=False)
            print('安装防护失败：已将新建 Jail 设为禁用并尝试停止服务。已安装软件及配置保留供检查；未自动卸载。',file=sys.stderr)
            raise
    # Panel backup and installation; existing Fail2ban config is not changed.
    if PANEL.exists() or CONF.exists():
        b=Path('/root')/('ban-backup-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')); b.mkdir(mode=0o700)
        for p in (PANEL,CONF):
            if p.exists(): shutil.copy2(p,b/('ban' if p==PANEL else 'panel.json'))
        print('旧面板备份：'+str(b))
    data=(Path(__file__).parent/'ban.py').read_bytes(); compile(data,str(PANEL),'exec')
    atomic(CONF,json.dumps({'name':name},ensure_ascii=False,indent=2)+'\n',0o644)
    atomic(PANEL,data,0o755)
    print('\n安装完成：/usr/local/bin/ban')
    run(str(PANEL),'help')
    if existing and not active('fail2ban'): print('注意：原有 Fail2ban 未运行，安装器没有改变其服务状态。')
    print('请输入 ban；如刚安装防护，请保持本会话并另开 SSH 窗口测试。')
if __name__=='__main__':
    try: main()
    except (RuntimeError,OSError,subprocess.CalledProcessError,KeyboardInterrupt) as e: print('安装停止：'+str(e),file=sys.stderr); sys.exit(1)
XIAOZ_BAN_INSTALL_PY
/usr/bin/python3 "$work/install.py"
