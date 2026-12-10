#!/bin/bash
# XiaoZ Ban Security Monitor v1.0.8 - standalone installer
set -euo pipefail
umask 077
if [ "$(id -u)" != 0 ]; then echo "请以 root 执行" >&2; exit 1; fi
if [ ! -x /usr/bin/python3 ]; then echo "缺少 /usr/bin/python3，请先安装 Python 3 后重试" >&2; exit 1; fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/ban.py" <<'XIAOZ_BAN_PANEL_PY'
#!/usr/bin/python3
# XiaoZ Ban Security Monitor v1.0.8
import argparse, collections, datetime as dt, gzip, glob, ipaddress, json, os, re, shutil, socket, sqlite3, subprocess, sys, time, unicodedata
from pathlib import Path

VERSION='1.0.8'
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
    print('''Ban Security Monitor v1.0.8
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
    managed=Path('/etc/fail2ban/jail.d/zz-xiaoz-ban-policy.local')
    if not managed.is_file(): managed=Path('/etc/fail2ban/jail.d/99-xiaoz-ban-ssh.local')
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
    print('\n◆ 恢复应用推荐策略前的原配置')
    print('  原始备份：/var/lib/xiaoz-ban/backups/original/')
    print('  上一版本：/var/lib/xiaoz-ban/backups/previous/')
    print('  恢复原策略（如有）：python3 /var/lib/xiaoz-ban/backups/original/restore.py')
    print('  仅恢复本项目覆盖文件；上一版面板及配置在 previous 中。')
    print('  恢复将定向重启 sshd Jail（不是 SSH 服务），可能短暂影响封禁。')
    print('  不回滚数据库，不保证恢复已到期封禁或已清理历史。')
    print('  卸载并恢复：重新执行 install-ban.sh，选择主菜单 2。')
def confirm(msg):
    if not sys.stdin.isatty(): return False
    while True:
        value=input(msg+' [y/N]（回车默认 N）：').strip().casefold()
        if value in ('y','yes'): return True
        if value in ('','n','no'): return False
        print('请输入 Y/y 或 N/n，或直接回车使用默认值。')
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
import policy
import lifecycle
print=policy.notice

PANEL=Path('/usr/local/bin/ban'); CONF=Path('/etc/xiaoz-ban/panel.json'); FDIR=Path('/etc/fail2ban'); JAIL=FDIR/'jail.d/99-xiaoz-ban-ssh.local'; DB=FDIR/'fail2ban.d/99-xiaoz-ban-history.local'; FILTER=FDIR/'filter.d/sshd.local'; TAG='XiaoZ Ban Security Monitor'

def ask(s):
    try: return input(policy.prompt(s)).strip()
    except EOFError: raise RuntimeError('需要交互式终端；请先下载脚本，再执行 bash install-ban.sh')
def yes(s, default=False):
    hint = ' [Y/n]（回车默认 Y）：' if default else ' [y/N]（回车默认 N）：'
    while True:
        value = ask(s + hint).casefold()
        if not value: return default
        if value in ('y','yes'): return True
        if value in ('n','no'): return False
        print('请输入 y 或 n，或直接回车使用默认值。')
def run(*args):
    # Stream output while retaining command failures for the final copyable diagnostic.
    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace') as p:
        lines=[]
        for line in p.stdout:
            print(line.rstrip('\n'),flush=True); lines.append(line)
        if p.wait(): raise RuntimeError('命令失败：'+' '.join(args)+'\n'+''.join(lines))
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
    import fcntl
    lock_path=policy.backup_root().parent/'install.lock'
    lock_fd=os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try: fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: raise RuntimeError('另一个 ban 安装器正在运行')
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
    print('  XiaoZ · Ban Security Monitor v1.0.8')
    print('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━')
    print('系统：'+release.get('PRETTY_NAME','Linux'))
    print('\n◆ 请选择操作')
    print('  [1] 安装/升级')
    print('  [2] 卸载并恢复原有配置')
    print('  [0] 退出')
    while True:
        operation=ask('请输入选项 [1/2/0]（回车默认 1）：') or '1'
        if operation in ('1','2','0'): break
        print('请输入 1、2 或 0。')
    if operation=='0': return
    lifecycle.migrate_backups()
    if operation=='2':
        lifecycle.uninstall(yes,atomic,PANEL,CONF,JAIL,DB,FILTER)
        return
    previous=lifecycle.snapshot_previous(Path(__file__).parent,PANEL,CONF,JAIL,DB,FILTER)
    initial=Path(__file__).parent/'initial-snapshot'; initial.mkdir(mode=0o700)
    if existing and not (policy.BACKUP_ROOT/'original').exists() and not any(policy.read(p) is not None for p in (policy.SSH,policy.DB,JAIL)) and FDIR.is_dir() and not FDIR.is_symlink():
        shutil.copytree(FDIR,initial/'fail2ban',symlinks=True)
    name=ask(f'主机名称：[{default}]（回车为默认）：') or default
    if len(name)>80 or any(ord(c)<32 or ord(c)==127 for c in name): raise RuntimeError('主机名称过长或含控制字符')
    print('面板名称：'+name+'（不修改系统 hostname）')
    ports,sshconf=ssh_info(); print('SSH 实际识别监听端口：'+(','.join(map(str,sorted(ports))) or '未确认'))
    print('SSH 默认认证：密码 '+','.join(sshconf.get('passwordauthentication',['未知']))+' / 密钥 '+','.join(sshconf.get('pubkeyauthentication',['未知'])))
    policy_backup=None
    if existing:
        if not shutil.which('fail2ban-client'): raise RuntimeError('Fail2ban 包已安装但命令不可用，请修复后重试')
        print('检测到已有 Fail2ban。')
        print(out('fail2ban-client','status') or '现有服务状态不可读；模式2将先检查并引导修复。')
        print('\n◆ 请选择安装模式')
        print('  [1] 保留原有防护配置，仅安装/更新 ban 面板')
        print('  [2] 应用推荐 SSH 防护策略（备份原配置，保留原白名单并可追加）')
        print('  [0] 取消安装')
        while True:
            choice=ask('请输入选项 [1/2/0]（回车默认 2）：') or '2'
            if choice in ('1','2','0'): break
            print('请输入 1、2 或 0。')
        if choice=='0': print('已取消'); return
        if choice=='2':
            if not lifecycle.preflight(yes): return
            policy_backup=policy.apply(ask,yes,ports)
            if policy_backup is None: return
        else: print('仅安装/更新管理面板，不启动、重载或修改已有规则。')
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
        if not policy.confirm_install(yes): return
        validate_apt(pkgs)
        # Stage the disabled jail before package installation, because package scripts may start Fail2ban.
        text='''# Managed by XiaoZ Ban installer v1.0.8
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
    # Panel backup and installation; separate policy transaction may already have completed.
    data=(Path(__file__).parent/'ban.py').read_bytes(); compile(data,str(PANEL),'exec')
    panel_conf=(json.dumps({'name':name},ensure_ascii=False,indent=2)+'\n').encode()
    try:
        atomic(CONF,panel_conf,0o644)
        atomic(PANEL,data,0o755)
    except BaseException:
        # Restore the old panel pair if either write fails.
        for p,n in ((PANEL,'ban'),(CONF,'panel.json')):
            entry=next(r for r in json.loads((previous/'snapshot.json').read_text())['files'] if r['file']==n)
            if entry['sha256'] is None: p.unlink(missing_ok=True)
            else: atomic(p,(previous/n).read_bytes(),entry['mode'])
        raise
    print('\n安装完成：/usr/local/bin/ban')
    try:
        policy_backup=lifecycle.compact_backups(previous,initial)
    except Exception as e:
        print('安装已完成，但旧备份未能全部安全清理：'+str(e),file=sys.stderr)
        print('请保留未验证的旧备份并反馈，不影响当前 SSH 防护。',file=sys.stderr)
        policy_backup=None
    run(str(PANEL),'help')
    print('卸载并恢复原有配置：重新执行本安装脚本，选择主菜单 2。')
    if existing and not active('fail2ban'): print('注意：原有 Fail2ban 未运行，安装器没有改变其服务状态。')
    print('集中备份目录：'+str(policy.BACKUP_ROOT))
    if policy_backup:
        print('\n首次原配置备份：'+str(policy_backup))
        print('恢复首次应用策略前配置：python3 '+str(policy_backup/'restore.py'))
        print('恢复须确认；仅还原本项目覆盖文件及相关全局保留参数，不回滚封禁数据库。')
    print('请输入 ban；如刚安装防护或应用策略，请保持本会话并另开 SSH 窗口测试。')
if __name__=='__main__':
    try: main()
    except KeyboardInterrupt: print('已取消',file=sys.stderr); sys.exit(130)
    except Exception as e: lifecycle.report(e); sys.exit(1)
XIAOZ_BAN_INSTALL_PY
cat > "$work/policy.py" <<'XIAOZ_BAN_POLICY_PY'
#!/usr/bin/python3
"""Existing Fail2ban policy transaction and offline recovery helper."""
import ast, datetime, hashlib, ipaddress, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
FDIR=Path('/etc/fail2ban')
BACKUP_ROOT=Path('/var/lib/xiaoz-ban/backups')
SSH=FDIR/'jail.d/zz-xiaoz-ban-policy.local'
DB=FDIR/'fail2ban.d/zz-xiaoz-ban-history.local'
TAG='# Managed by XiaoZ Ban policy'
MULT='1 144 1008 2016 4032 8064 16128 32256 52560'
ENV={**os.environ,'LC_ALL':'C','LANG':'C'}


# Installer output only: use readline-safe prompts and highlight validated IPs.
import builtins
_COLOR = sys.stdout.isatty() and os.environ.get('TERM') != 'dumb' and 'NO_COLOR' not in os.environ
_IP = re.compile(r'(?<![\w.])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/\d{1,3})?|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+(?:/\d{1,3})?)(?![\w.])')
def paint(s, code): return '\033['+code+'m'+str(s)+'\033[0m' if _COLOR else str(s)
def highlight(line):
    # Ordinary numbered menus use the terminal's default style.
    if line in ('◆ 请选择操作', '◆ 请选择安装模式', '请输入 1、2 或 0。') or re.match(r'^\s*\[[012]\] ',line):
        return line
    # Do not color ordinary timestamps as IPv6 addresses.
    if re.search(r'安装完成|卸载成功|配置格式修复成功|服务恢复成功|推荐 SSH 策略已应用',line): code='1;32'
    elif re.search(r'错误|失败|停止|拒绝|ERROR|Traceback',line,re.I) and not re.search(r'失败阈值|失败计数阈值',line): code='1;31'
    elif re.search(r'备份|恢复|注意|请|白名单|确认|策略|卸载|防护端口|实际 SSH|密码|数据库|APT|计划|默认|maxretry|findtime|bantime|不可|风险',line): code='1;33'
    elif re.search(r'安装完成|已应用|成功|正常运行|已启动|\bban (?:live|help|version|reload|history|list|info|log|status|ip|unban)\b',line): code='1;32'
    elif line.startswith(('◆','━━','  XiaoZ','Ban Security Monitor')): code='1;36'
    else: code='0'
    if not _COLOR: return line
    def sub(m):
        v=m.group()
        try:
            if v.count(':')==2 and re.fullmatch(r'\d{2}:\d{2}:\d{2}',v): return v
            ipaddress.ip_network(v,strict=False)
        except ValueError: return v
        return '\033[1;36m'+v+'\033['+code+'m'
    # Remove escape sequences from subprocess output before applying our styles.
    line=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',line)
    return '\033['+code+'m'+_IP.sub(sub,line)+'\033[0m'
def notice(*args,**kwargs):
    sep=kwargs.pop('sep',' '); value=sep.join(map(str,args))
    builtins.print('\n'.join(highlight(l) for l in value.split('\n')),**kwargs)
def prompt(s):
    if s.startswith('请输入选项 [1/2/0]'): return s
    # Readline uses SOH/STX to delimit nonprinting escape sequences.
    return '\001\033[1;33m\002'+s+'\001\033[0m\002' if _COLOR else s
print=notice

def call(*args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',env=ENV,timeout=90)
    if p.returncode: raise RuntimeError('命令失败：'+' '.join(args)+'\n'+p.stdout+p.stderr)
    return p.stdout.strip()
def run(*args):
    print(call(*args))
def cfg():
    a=[]
    for l in call('fail2ban-client','-d').splitlines():
        try: x=ast.literal_eval(l)
        except (SyntaxError,ValueError): continue
        if isinstance(x,list): a.append(x)
    if not a: raise RuntimeError('无法解析 Fail2ban 配置')
    return a

def get(j,k): return call('fail2ban-client','get',j,k)
def names():
    s=call('fail2ban-client','status'); m=re.search(r'Jail list:[ \t]*([^\n]*)',s)
    if m: return [x.strip() for x in m[1].split(',') if x.strip()]
    if re.search(r'Number of jail:\s*0\b',s): return []
    raise RuntimeError('无法解析已运行 Jail')
def purge():
    s=call('fail2ban-client','get','dbpurgeage'); m=re.search(r'(\d+)\s*seconds',s)
    if not m and s.isdecimal(): return int(s)
    if not m: raise RuntimeError('无法读取数据库保留时间')
    return int(m[1])
def db_enabled():
    for l in call('fail2ban-client','get','dbfile').splitlines():
        v=re.sub(r'^\s*(?:`-|\|-)?\s*','',l).strip().strip("'\"")
        if v.startswith('/') and Path(v).is_file(): return True
    return False

def white_token(v):
    try: return str(ipaddress.ip_network(v,strict=False))
    except ValueError:
        # Preserve simple DNS names already configured, not new arbitrary input.
        if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*\.?',v): return v
        raise RuntimeError('现有白名单含自定义语法，停止自动合并：'+v)
def disk_white(c):
    return [white_token(str(v)) for x in c if x[:3]==['set','sshd','addignoreip'] for v in x[3:]]
def runtime_white():
    s=get('sshd','ignoreip'); a=re.findall(r'^\s*(?:\|-|`-)\s*(\S+)\s*$',s,re.M)
    if not a and not re.search(r'no (?:ip|address)|not ignor|are ignored:\s*$',s,re.I): raise RuntimeError('无法安全解析现有白名单：'+s)
    return [white_token(v) for v in a]
def allowed_change(x,global_change):
    return ((x[:2]==['set','sshd'] and len(x)>2 and (x[2] in ('maxretry','findtime','bantime','addignoreip','ignoreself') or str(x[2]).startswith('bantime.'))) or (global_change and x[:2]==['set','dbpurgeage']))
def unchanged(c,global_change): return [x for x in c if not allowed_change(x,global_change)]
def settings(c): return {x[2]:x[3] for x in c if x[:2]==['set','sshd'] and len(x)==4}
def seconds(x):
    return int(call('fail2ban-client','--str2sec',str(x)))
def validate_new(before,after,whitelist,db_new):
    if unchanged(before,db_new is not None)!=unchanged(after,db_new is not None): raise RuntimeError('发现非预期配置变化（其他 Jail 或 SSH 动作/过滤器），拒绝重载')
    p=settings(after)
    for k,v in {'maxretry':5,'findtime':86400,'bantime':600,'bantime.maxtime':31536000,'bantime.rndtime':0}.items():
        if k not in p or seconds(p[k])!=v: raise RuntimeError('覆盖配置未生效：'+k)
    if str(p.get('bantime.increment')).lower()!='true' or str(p.get('bantime.overalljails')).lower()!='false' or float(p.get('bantime.factor',0))!=1 or str(p.get('bantime.multipliers','')).split()!=MULT.split(): raise RuntimeError('递增封禁配置未生效或被更高优先级文件覆盖')
    if not set(whitelist)<=set(disk_white(after)): raise RuntimeError('白名单覆盖校验失败')
    if db_new is not None:
        v=[x[2] for x in after if x[:2]==['set','dbpurgeage'] and len(x)==3]
        if not v or seconds(v[-1])!=db_new: raise RuntimeError('数据库保留配置被覆盖')
def read(p):
    if not os.path.lexists(p): return None
    if p.is_symlink() or not p.is_file(): raise RuntimeError('配置不是普通文件：'+str(p))
    return p.read_bytes()
def put(p,data):
    if p.parent.is_symlink() or p.is_symlink(): raise RuntimeError('拒绝修改软链接配置：'+str(p))
    if data is None:
        p.unlink(missing_ok=True); return
    p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data)
        os.chmod(tmp,0o644); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def digest(data): return hashlib.sha256(data).hexdigest() if data is not None else None

def backup_root():
    for p in (BACKUP_ROOT.parent,BACKUP_ROOT):
        if not os.path.lexists(p): p.mkdir(mode=0o700)
        if p.is_symlink() or not p.is_dir() or p.stat().st_uid!=0 or p.stat().st_mode & 0o077:
            raise RuntimeError('备份目录不安全：'+str(p))
    return BACKUP_ROOT

def backup_plan(changes,old_purge,new_purge):
    # Only store the actual managed file changes; the original Fail2ban config stays in place.
    for p in changes:
        old=read(p)
        if old is not None and not old.startswith(TAG.encode()): raise RuntimeError('发现非本项目的同名覆盖文件：'+str(p))
    b=backup_root()/('ban-policy-backup-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')); b.mkdir(mode=0o700)
    records=[]
    for i,(p,data) in enumerate(changes.items()):
        old=read(p)
        if old is not None and not old.startswith(TAG.encode()): raise RuntimeError('发现非本项目的同名覆盖文件：'+str(p))
        if old is not None: (b/f'{i}.before').write_bytes(old)
        (b/f'{i}.after').write_bytes(data)
        records.append({'path':str(p),'before':digest(old),'after':digest(data),'mode':p.stat().st_mode & 0o777 if old is not None else None})
    (b/'manifest.json').write_text(json.dumps({'files':records,'old_purge':old_purge,'new_purge':new_purge},indent=2)+'\n')
    shutil.copy2(__file__,b/'restore.py'); os.chmod(b/'restore.py',0o700)
    print('原配置备份：'+str(b)); return b

def load_plan(b):
    m=json.loads((b/'manifest.json').read_text()); rows=[]
    for i,r in enumerate(m['files']):
        p=Path(r['path'])
        if p not in (SSH,DB): raise RuntimeError('非法备份路径')
        old=(b/f'{i}.before').read_bytes() if r['before'] is not None else None
        new=(b/f'{i}.after').read_bytes()
        if digest(old)!=r['before'] or digest(new)!=r['after']: raise RuntimeError('备份校验失败')
        rows.append((p,old,new,r['mode']))
    return m,rows

def restore_files(rows):
    for p,old,new,mode in rows:
        put(p,old)
        if old is not None: os.chmod(p,mode)
def rollback(b,automatic=False):
    m,rows=load_plan(b)
    if not automatic:
        for p,old,new,_ in rows:
            if read(p)!=new: raise RuntimeError('覆盖文件已被后续修改或恢复，拒绝覆盖：'+str(p)+'；请人工对比 '+str(b))
        if 'sshd' not in names(): raise RuntimeError('sshd Jail 未运行，请先人工检查；未修改配置')
        if m['new_purge'] is not None and purge()!=m['new_purge']: raise RuntimeError('全局历史保留参数已被后续修改，请先人工检查')
        while True:
            value=input(paint('确认恢复本次应用前的配置（仅涉及本次覆盖文件，可能影响后续封禁） [y/N]（回车默认 N）：','1;33')).strip().casefold()
            if value in ('y','yes'): break
            if value in ('','n','no'): print('已取消'); return
            print('请输入 Y/y 或 N/n，或直接回车使用默认值。')
    try:
        restore_files(rows)
        run('fail2ban-client','-t')
        if m['new_purge'] is not None: run('fail2ban-client','set','dbpurgeage',str(m['old_purge']))
        # Targeted restart restores defaults on versions that retain omitted options after reload.
        # No --unban flag; existing bans are not intentionally deleted.
        run('fail2ban-client','reload','--restart','sshd')
        run('fail2ban-client','status','sshd')
        print('原配置已恢复。请用 ban 检查策略；已有封禁期限和已清理历史不保证回到过去。')
    except BaseException:
        print('恢复未完成，请保留 SSH 会话并检查 '+str(b),file=sys.stderr)
        if not automatic:
            try:
                for p,_,new,_ in rows: put(p,new)
                run('fail2ban-client','-t')
                if m['new_purge'] is not None: run('fail2ban-client','set','dbpurgeage',str(m['new_purge']))
                run('fail2ban-client','reload','--restart','sshd')
            except BaseException as e: print('恢复前状态也未能重新应用：'+str(e),file=sys.stderr)
        raise

def confirm_install(yes):
    # Shared by fresh installs and existing Fail2ban policy migrations.
    if not yes('确认安装并启用 SSH 防护', default=True):
        print('已取消'); return False
    if yes('先刷新 APT 软件包索引（不升级系统）', default=True):
        with subprocess.Popen(['apt-get','update'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace') as proc:
            lines=[]
            for line in proc.stdout:
                print(line.rstrip('\n'),flush=True); lines.append(line)
            if proc.wait(): raise RuntimeError('apt-get update 失败：\n'+''.join(lines))
    else:
        print('已跳过 APT 软件包索引刷新。')
    return True

def apply(ask,yes,ports):
    if 'sshd' not in names(): raise RuntimeError('已有 Fail2ban 但 sshd Jail 未运行；为避免改动其他服务，请选择模式1或先人工启用 sshd')
    if not ports: raise RuntimeError('未确认实际 SSH 监听端口，拒绝自动应用')
    if not db_enabled(): raise RuntimeError('未确认持久化数据库已启用，不能安全应用递增策略')
    before=cfg(); old_purge=purge(); current_white=runtime_white(); original_white=list(dict.fromkeys(disk_white(before)+current_white))
    whitelist=list(dict.fromkeys(original_white+['127.0.0.0/8','::1/128']))
    print('\n当前 SSH 防护：')
    for k,label in [('maxretry','失败阈值'),('findtime','统计窗口（秒）'),('bantime','初始封禁（秒）'),('actions','动作')]: print('  '+label+'：'+get('sshd',k))
    print('  实际 SSH 监听端口：'+','.join(map(str,sorted(ports))))
    print('  保留现有 SSH Jail 的端口、日志后端、过滤器及防火墙动作（可能包含自定义或全端口动作）。')
    print('  原白名单（默认保留）：'+(' '.join(original_white) or '无'))
    conn=os.environ.get('SSH_CONNECTION','').split(); current=None
    if conn:
        try: current=ipaddress.ip_address(conn[0])
        except ValueError: pass
    if current:
        print('当前 SSH 来源：'+str(current)+'。请保留当前会话及服务商控制台。')
        if yes('将当前 SSH 来源加入长期白名单（固定可信地址才建议）'): whitelist.append(white_token(str(current)))
    more=ask('其他可信 IP/CIDR 白名单（空格分隔，回车保留原白名单）：')
    for v in more.split():
        try:
            n=ipaddress.ip_network(v,strict=True)
            if n.prefixlen==0: raise ValueError()
            whitelist.append(str(n))
        except ValueError: raise RuntimeError('白名单无效或过宽：'+v)
    whitelist=list(dict.fromkeys(whitelist)); new_purge=None
    if old_purge<63072000:
        print('当前数据库保留：'+str(old_purge)+'秒；延长到730天会影响所有 Jail 的历史保留（不改变其他 Jail 封禁策略）。')
        if yes('将全局历史保留延长至730天',default=True): new_purge=63072000
    print('\n应用计划：仅统一 sshd 封禁参数，原配置保留；原白名单保留，可追加。')
    print('  24小时5次；10分钟→24小时→7天→14天→28天→56天→112天→224天→365天')
    print('  白名单：'+' '.join(whitelist))
    print('  数据库保留：'+str(new_purge if new_purge is not None else old_purge)+'秒；不删除现有数据库。')
    print('  已有 Fail2ban：备份原配置并应用推荐策略，不重复安装软件。')
    print('  可选刷新 APT 索引（不升级系统）；不修改其他 Jail，将定向重载 sshd。')
    if not confirm_install(yes): return None
    text=f'''{TAG} v1.0.8\n[sshd]\nmaxretry = 5\nfindtime = 24h\nbantime = 10m\nbantime.increment = true\nbantime.factor = 1\nbantime.multipliers = {MULT}\nbantime.maxtime = 365d\nbantime.rndtime = 0\nbantime.overalljails = false\nignoreself = true\nignoreip = {' '.join(whitelist)}\n'''
    changes={SSH:text.encode()}
    if new_purge is not None: changes[DB]=(TAG+' v1.0.8\n[Definition]\ndbpurgeage = '+str(new_purge)+'\n').encode()
    # Ignore only the managed version-comment when detecting an unchanged policy.
    old=read(SSH)
    if new_purge is None and old is not None and old.startswith(TAG.encode()) and old.splitlines()[1:]==changes[SSH].splitlines()[1:]:
        try:
            validate_new(before,before,whitelist,None)
            if any(get('sshd',k)!=str(v) for k,v in [('maxretry',5),('findtime',86400),('bantime',600)]): raise RuntimeError('运行参数不同')
            if not set(whitelist)<=set(runtime_white()): raise RuntimeError('运行白名单不同')
        except Exception:
            pass  # Repair drift using the normal transaction below.
        else:
            print('推荐 SSH 策略已一致，跳过重复配置备份及重载。')
            return False
    b=backup_plan(changes,old_purge,new_purge); started=False
    try:
        for p,data in changes.items(): put(p,data)
        run('fail2ban-client','-t'); validate_new(before,cfg(),whitelist,new_purge)
        started=True
        if new_purge is not None: run('fail2ban-client','set','dbpurgeage',str(new_purge))
        run('fail2ban-client','reload','sshd')
        if any(get('sshd',k)!=str(v) for k,v in [('maxretry',5),('findtime',86400),('bantime',600)]): raise RuntimeError('运行时策略检查失败')
        if not set(whitelist)<=set(runtime_white()): raise RuntimeError('运行时白名单检查失败')
        if new_purge is not None and purge()!=new_purge: raise RuntimeError('运行时数据库保留检查失败')
        run('fail2ban-client','status','sshd')
    except BaseException:
        try:
            if started: rollback(b,automatic=True)
            else: restore_files(load_plan(b)[1]); print('未重载，已恢复磁盘配置。')
        except BaseException as e: print('自动恢复失败：'+str(e)+'；备份：'+str(b),file=sys.stderr)
        raise
    print('推荐 SSH 策略已应用；真实封禁效果仍需验证。')
    print('策略事务备份已保存，安装完成后将整理为固定备份路径。')
    return b

if __name__=='__main__':
    try:
        if os.geteuid()!=0 or not sys.stdin.isatty(): raise RuntimeError('请在 root 交互式终端执行')
        rollback(Path(__file__).resolve().parent)
    except (Exception,KeyboardInterrupt) as e: print('停止：'+str(e),file=sys.stderr); sys.exit(1)
XIAOZ_BAN_POLICY_PY
cat > "$work/lifecycle.py" <<'XIAOZ_BAN_LIFECYCLE_PY'
#!/usr/bin/python3
"""Conservative repair and removal helpers. No package purge or database deletion."""
import datetime, ipaddress, json, os, re, shutil, subprocess, sys, time, tempfile
from pathlib import Path
import policy
print=policy.notice
ROOT=Path('/root')
BACKUP_ROOT=policy.BACKUP_ROOT
FDIR=Path('/etc/fail2ban')

def capture(*args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',timeout=90,env=policy.ENV)
    return p.returncode,p.stdout.strip()

def stamp(): return datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')

def backup(prefix):
    root=policy.backup_root()
    b=root/(prefix+stamp()); b.mkdir(mode=0o700)
    return b

def migrate_backups():
    root=policy.backup_root()
    moved=0
    for b in sorted(ROOT.glob('ban-*-backup-*'))+sorted(ROOT.glob('ban-backup-*')):
        if not re.fullmatch(r'ban-(?:backup|policy-backup|repair-backup|uninstall-backup)-\d{8}-\d{6}(?:-\d{6})?',b.name): continue
        if b.is_symlink() or not b.is_dir() or b.stat().st_uid!=0: continue
        if b.name.startswith('ban-policy-backup-'):
            # Validate the recovery manifest and file digests before moving.
            try: policy.load_plan(b)
            except Exception as e:
                print('旧策略备份校验失败，保留原位置：'+str(b)+'；'+str(e)); continue
        elif b.name.startswith('ban-repair-backup-'):
            if not (b/'jail.local').is_file(): continue
        elif b.name.startswith('ban-backup-'):
            if not any((b/n).is_file() for n in ('ban','panel.json')): continue
        elif not any((b/n).exists() for n in ('ban','panel.json','fail2ban')): continue
        dest=root/b.name
        if os.path.lexists(dest):
            print('备份目标已存在，原目录保留：'+str(b)); continue
        try: b.rename(dest)
        except OSError as e:
            print('旧备份迁移失败，保留原位置：'+str(b)+'；'+str(e)); continue
        moved+=1
    if moved: print(f'已集中迁移 {moved} 个旧备份目录至 {root}；安装成功后校验并清理被替代的备份。')
    return moved

def safe_backup_dir(p):
    return p.is_dir() and not p.is_symlink() and p.stat().st_uid==0 and not (p.stat().st_mode & 0o077)

def snapshot_previous(work,PANEL,CONF,JAIL,DB,FILTER):
    """Snapshot the installed version before touching any service or panel files."""
    b=work/'previous-snapshot'; b.mkdir(mode=0o700)
    entries=[]
    for i,p in enumerate((PANEL,CONF,JAIL,DB,FILTER,policy.SSH,policy.DB,FDIR/'jail.local')):
        data=policy.read(p)
        name='ban' if p==PANEL else 'panel.json' if p==CONF else f'config-{i}'
        if data is not None:
            (b/name).write_bytes(data)
        entries.append({'path':str(p),'file':name,'sha256':policy.digest(data),'mode':p.stat().st_mode & 0o777 if data is not None else None})
    (b/'snapshot.json').write_text(json.dumps({'files':entries},indent=2)+'\n')
    return b

def snapshot_changed(b):
    m=json.loads((b/'snapshot.json').read_text())
    # Only rotate on a changed installed panel, not on same-version policy/name edits.
    return any(r['file']=='ban' and policy.digest(policy.read(Path(r['path'])))!=r['sha256'] for r in m['files'])

def replace_backup(stage,dest):
    """Replace a fixed backup set, leaving a recoverable temporary copy on interruption."""
    if os.path.lexists(dest) and not safe_backup_dir(dest): raise RuntimeError('备份目录不安全：'+str(dest))
    temp=Path(tempfile.mkdtemp(prefix='.rotate-',dir=dest.parent))
    old=temp/'old'
    try:
        if dest.exists(): dest.rename(old)
        try: stage.rename(dest)
        except BaseException:
            if old.exists(): old.rename(dest)
            raise
        if old.exists(): shutil.rmtree(old)
    finally:
        if not any(temp.iterdir()): temp.rmdir()

def save_previous(previous):
    root=policy.backup_root(); prev=root/'previous'
    if previous is not None and snapshot_changed(previous) and (previous/'ban').is_file():
        pstage=Path(tempfile.mkdtemp(prefix='.previous-',dir=root))
        shutil.copytree(previous,pstage,dirs_exist_ok=True)
        replace_backup(pstage,prev)
    elif not prev.exists() and safe_backup_dir(root/'panel-previous'):
        (root/'panel-previous').rename(prev)

def compact_backups(previous=None,initial=None):
    """Merge verified policy deltas into a single first-state snapshot, then prune superseded copies."""
    root=policy.backup_root(); original=root/'original'; prev=root/'previous'
    if os.path.lexists(original) and not safe_backup_dir(original): raise RuntimeError('原始备份目录不安全')
    if os.path.lexists(prev) and not safe_backup_dir(prev): raise RuntimeError('上一版本备份目录不安全')
    # Preserve the previous installed version even if legacy policy cleanup cannot proceed.
    save_previous(previous)
    current,desired,old_purge,expected,used=policy_chain()
    legacy=[b for b in used if b!=original]
    # Do not silently discard a chain that no longer matches the installed files.
    candidates=list(root.glob('ban-policy-backup-*'))+list(ROOT.glob('ban-policy-backup-*'))
    unmatched=[b for b in candidates if b not in used]
    if unmatched:
        raise RuntimeError('存在未能验证为连续恢复链的旧策略备份，未清理：'+', '.join(map(str,unmatched)))
    # Migration must not drop a backup that remains at its original path.
    if any(not safe_backup_dir(b) for b in legacy): raise RuntimeError('旧策略备份权限或类型异常，未清理')
    stage=Path(tempfile.mkdtemp(prefix='.original-',dir=root))
    try:
        if original.exists(): shutil.copytree(original,stage,dirs_exist_ok=True,symlinks=True)
        # Preserve the first available complete configuration snapshot once, not every upgrade.
        if not (stage/'fail2ban').exists():
            first=(used[-1]/'fail2ban') if used and (used[-1]/'fail2ban').is_dir() and not (used[-1]/'fail2ban').is_symlink() else None
            if first is None and initial is not None and (initial/'fail2ban').is_dir(): first=initial/'fail2ban'
            if first is not None: shutil.copytree(first,stage/'fail2ban',symlinks=True)
        if not (stage/'origin.json').exists():
            meta={'first_available_policy_backup':str(legacy[-1]) if legacy else None,'complete_config_snapshot':(stage/'fail2ban').is_dir(),'note':'仅保留能够验证的最早状态；旧版本未备份的首次安装前文件无法重建。'}
            (stage/'origin.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2)+'\n')
        # A repaired broken file is retained for reference, never restored automatically.
        repairs=sorted(list(root.glob('ban-repair-backup-*'))+list(ROOT.glob('ban-repair-backup-*')),key=lambda b:b.name)
        removable_repairs=[]
        for b in repairs:
            if not safe_backup_dir(b) or set(p.name for p in b.iterdir())!={'jail.local','jail.local.fixed'} or any(p.is_symlink() or not p.is_file() for p in b.iterdir()): continue
            repair=stage/'repair-original'
            if not repair.exists(): shutil.copytree(b,repair)
            removable_repairs.append(b)
        # Flatten all verified deltas: the earliest BEFORE and current AFTER are sufficient.
        for p in stage.glob('[0-9]*.*'):
            if re.fullmatch(r'\d+\.(before|after)',p.name): p.unlink()
        records=[]
        for p in (policy.SSH,policy.DB):
            if current[p] is None: continue
            old=desired[p]; new=current[p]
            if old==new: continue
            i=len(records); mode=None
            if old is not None:
                for b in reversed(used):
                    _,rows=policy.load_plan(b)
                    row=next((r for r in rows if r[0]==p),None)
                    if row is not None: mode=row[3]; break
                if mode is None: raise RuntimeError('原始权限无法验证')
                (stage/f'{i}.before').write_bytes(old)
            (stage/f'{i}.after').write_bytes(new)
            records.append({'path':str(p),'before':policy.digest(old),'after':policy.digest(new),'mode':mode})
        (stage/'manifest.json').write_text(json.dumps({'files':records,'old_purge':old_purge,'new_purge':expected},indent=2)+'\n')
        if records:
            shutil.copy2(policy.__file__,stage/'restore.py'); os.chmod(stage/'restore.py',0o700)
        else: (stage/'restore.py').unlink(missing_ok=True)
        m,rows=policy.load_plan(stage)
        if any(old!=desired[p] or new!=current[p] for p,old,new,_ in rows) or m['old_purge']!=old_purge or m['new_purge']!=expected: raise RuntimeError('合并备份校验失败')
        for p,data in current.items():
            if policy.read(p)!=data: raise RuntimeError('备份整理期间配置发生变化，停止清理')
        # Commit the validated original before deleting any legacy directory.
        replace_backup(stage,original)
        stage=None
        removed=0
        for b in legacy+removable_repairs:
            shutil.rmtree(b); removed+=1
        if prev.exists():
            for b in list(root.glob('ban-backup-*'))+list(ROOT.glob('ban-backup-*'))+[root/'panel-previous']:
                if not safe_backup_dir(b): continue
                files=list(b.iterdir())
                if files and all(p.name in ('ban','panel.json') and p.is_file() and not p.is_symlink() for p in files):
                    shutil.rmtree(b); removed+=1
        print(f'备份整理完成：已删除 {removed} 个被替代的旧备份目录。')
        print('首次原始备份：'+str(original))
        if prev.exists(): print('上一版本备份：'+str(prev))
        if records: print('恢复原有策略：python3 '+str(original/'restore.py'))
        return original if records else None
    finally:
        if stage is not None and stage.exists(): shutil.rmtree(stage)


def report(e):
    # Keep the original diagnostic uncolored in a private file; terminal copy block is plain text.
    lines=[f'错误类型：{type(e).__name__}',str(e)]
    if shutil.which('fail2ban-client'):
        for cmd in [('fail2ban-client','-t'),('fail2ban-client','status'),('systemctl','status','fail2ban','--no-pager','-l'),('journalctl','-u','fail2ban','-n','30','--no-pager')]:
            try:
                rc,s=capture(*cmd); lines.append('$ '+' '.join(cmd)+'\n'+s+f'\n退出码：{rc}')
            except Exception as x: lines.append(str(x))
    text='\n\n'.join(lines)+'\n'
    print('操作停止；请复制下方完整错误（分享前请脱敏 IP 等信息）。',file=sys.stderr)
    try:
        p=policy.backup_root().parent/'last-error.log'
        fd,tmp=tempfile.mkstemp(prefix='.error-',dir=p.parent)
        with os.fdopen(fd,'w') as f: f.write(text)
        os.replace(tmp,p)
        print('错误日志：'+str(p),file=sys.stderr)
    except (OSError,RuntimeError): pass
    sys.stderr.write('========== BEGIN BAN ERROR ==========\n'+text+'========== END BAN ERROR ==========\n'); sys.stderr.flush()

def repair_candidate(error):
    # Only the observed malformed section header is repaired. No generic duplicate removal.
    p=FDIR/'jail.local'
    if str(p) not in error or not re.search(r"option '(?:backend|maxretry|findtime|bantime)' in section 'DEFAULT' already exists",error,re.I): return None
    original=policy.read(p)
    if original is None: return None
    try: s=original.decode('utf-8')
    except UnicodeError: return None
    pattern=r'(?m)^([ \t]*ignoreip[ \t]*=[ \t]*)([^\r\n]+?)[ \t]+\[sshd\][ \t]+enabled[ \t]*=[ \t]*true[ \t]*(\r?)$'
    matches=list(re.finditer(pattern,s))
    if len(matches)!=1 or re.search(r'(?m)^\s*\[sshd\]\s*$',s): return None
    m=matches[0]
    try:
        tokens=[]
        for token in m[2].split():
            n=ipaddress.ip_network(token,strict=False)
            if n.prefixlen==0: return None
            tokens.append(str(n) if '/' in token else token)
    except ValueError: return None
    nl='\r\n' if m[3] else '\n'
    fixed=s[:m.start()]+m[1]+' '.join(tokens)+nl+nl+'[sshd]'+nl+'enabled = true'+m[3]+s[m.end():]
    return p,original,fixed.encode('utf-8')

def preflight(yes):
    rc,status=capture('fail2ban-client','status')
    tc,err=capture('fail2ban-client','-t')
    if not rc and not tc: return True
    print('发现 Fail2ban 服务或配置异常：')
    print(err if tc else status)
    candidate=repair_candidate(err) if tc else None
    if tc and candidate is None:
        raise RuntimeError('配置错误不属于已知可安全自动修复类型，未修改原配置。\n'+err)
    if not rc and tc:
        raise RuntimeError('服务仍运行但磁盘配置无效；请人工检查，避免影响正在运行的 Jail。\n'+err)
    if not tc and capture('systemctl','is-active','fail2ban')[0]==0:
        raise RuntimeError('Fail2ban 服务已启动但 socket 不可用，拒绝盲目重启。\n'+status)
    if candidate:
        print('已识别：jail.local 中 ignoreip 与 [sshd] enabled = true 错误拼接；修复换行及等价 CIDR 写法，保留其他参数。')
    else: print('配置语法通过；将尝试启动现有 Fail2ban，不重装软件。')
    print('启动原有服务可能使其他已配置 Jail 生效；请保留当前 SSH 会话和服务商控制台。')
    if not yes('是否一键修复并重新尝试安装',default=True):
        print('已取消修复，未修改配置。'); return False
    b=None
    if candidate:
        p,old,new=candidate; mode=p.stat().st_mode & 0o777
        b=backup('ban-repair-backup-'); shutil.copy2(p,b/'jail.local'); (b/'jail.local.fixed').write_bytes(new)
        print('修复前原配置备份：'+str(b/'jail.local'))
        if policy.read(p)!=old: raise RuntimeError('配置在确认后发生变化，停止修复')
        try:
            policy.put(p,new); os.chmod(p,mode)
            tc,err=capture('fail2ban-client','-t')
            if tc: raise RuntimeError('修复后配置检查仍失败：\n'+err)
        except BaseException:
            policy.put(p,old); os.chmod(p,mode); print('修复未通过，已还原原文件。'); raise
        print('配置格式修复成功。')
    # Retry exactly once; never restart a running service blindly.
    if capture('systemctl','is-active','fail2ban')[0]!=0:
        rc,s=capture('systemctl','start','fail2ban')
        if rc: raise RuntimeError('修复后启动 Fail2ban 失败：\n'+s)
    for _ in range(10):
        rc,s=capture('fail2ban-client','status')
        if not rc: break
        time.sleep(0.5)
    else: raise RuntimeError('修复后仍无法读取 Fail2ban 状态：\n'+s)
    tc,err=capture('fail2ban-client','-t')
    if tc: raise RuntimeError('重试配置检查失败：\n'+err)
    print('Fail2ban 服务恢复成功，继续原安装/升级流程（仅重试一次）。')
    print(s)
    if capture('systemctl','is-enabled','fail2ban')[1]!='enabled':
        if yes('是否启用 Fail2ban 开机自启',default=True): policy.run('systemctl','enable','fail2ban')
    return True

def policy_chain():
    """Walk intact before/after backups backward; never guess an original from an edited file."""
    current={p:policy.read(p) for p in (policy.SSH,policy.DB)}
    desired=dict(current); purge_old=None; purge_expected=None; used=[]
    candidates=sorted(list(ROOT.glob('ban-policy-backup-*'))+list(BACKUP_ROOT.glob('ban-policy-backup-*')),key=lambda p:p.name,reverse=True)
    original=BACKUP_ROOT/'original'
    if (original/'manifest.json').is_file(): candidates.append(original)
    for b in candidates:
        if b.is_symlink() or not b.is_dir() or not (b/'manifest.json').is_file(): continue
        m,rows=policy.load_plan(b)
        if not rows or any(desired[p]!=new for p,old,new,mode in rows): continue
        for p,old,new,mode in rows: desired[p]=old
        if m['new_purge'] is not None:
            if purge_expected is None: purge_expected=m['new_purge']
            elif purge_old!=m['new_purge']: raise RuntimeError('数据库备份链不连续，拒绝自动恢复')
            purge_old=m['old_purge']
        used.append(b)
    for p in current:
        if current[p] is not None and desired[p] is not None:
            raise RuntimeError('覆盖文件已修改或缺少完整备份链，拒绝自动卸载：'+str(p))
    return current,desired,purge_old,purge_expected,used

def uninstall(yes,atomic,PANEL,CONF,JAIL,DB,FILTER):
    # The previous installer already checks whether PANEL belongs to this project.
    fresh=policy.read(JAIL)
    if fresh is not None and not fresh.startswith(b'# Managed by XiaoZ Ban installer v'):
        raise RuntimeError('发现非本项目同名 SSH 配置，拒绝自动卸载：'+str(JAIL))
    current,desired,old_purge,expected,chain=policy_chain()
    changes={p:desired[p] for p in current if current[p]!=desired[p]}
    existing_cfg=bool(changes) or fresh is not None
    if not PANEL.exists() and not CONF.exists() and not existing_cfg:
        print('未发现本项目安装文件，无需卸载。'); return
    if existing_cfg:
        # Require known healthy configuration and live jail before changing protection.
        before=policy.cfg(); names=policy.names()
        if 'sshd' not in names: raise RuntimeError('sshd Jail 未运行；请先人工修复，再卸载恢复。')
        if expected is not None and policy.purge()!=expected: raise RuntimeError('全局保留参数已被修改，拒绝自动恢复')
    if fresh is not None:
        # Fresh-install provenance marker; refuse shutdown if other jails are now configured.
        if set(names)!={'sshd'} or {x[1] for x in before if x[0]=='add' and len(x)>1}!={'sshd'}:
            raise RuntimeError('全新安装之后新增了其他 Jail，拒绝停止整个服务；请人工迁移后卸载。')
        known_db=b'[Definition]\ndbpurgeage = 63072000\n'
        known_filter=b'[Definition]\njournalmatch = _COMM=sshd + _COMM=sshd-session + _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service\n'
        for path,known in [(DB,known_db),(FILTER,known_filter)]:
            data=policy.read(path)
            if data is not None and data!=known: raise RuntimeError('配置已修改，拒绝自动移除：'+str(path))
            if data is not None: changes[path]=None
        changes[JAIL]=None
        print('检测到本工具曾全新安装 SSH 防护：将停止并禁用 Fail2ban，移除本工具配置。')
        print('保留 Fail2ban 软件包及历史数据库，不执行 apt purge / autoremove。')
    elif changes:
        print('检测到已有 Fail2ban 的策略迁移：将逐级恢复项目覆盖前的原配置，保留原服务、其他 Jail 和数据库。')
    else: print('未发现由本工具应用的策略覆盖，只卸载管理面板；原有 Fail2ban 配置不变。')
    print('曾修复的错误格式不会重新引入；最早修复原文件保存在 '+str(BACKUP_ROOT)+'/original/repair-original/（若有）。')
    print('注意：恢复可能改变封禁策略；请保留当前 SSH 会话和服务商控制台。')
    for p in changes: print('  恢复/移除：'+str(p))
    if not yes('确认卸载并恢复原有配置',default=False): print('已取消'); return
    # First consolidate verified original recovery data; do not destroy the chain on uninstall.
    compact_backups()
    # Refuse any changes to the planned files made while the user was reading the confirmation.
    for p,data in current.items():
        if policy.read(p)!=data: raise RuntimeError('覆盖文件发生变化，停止卸载：'+str(p))
    if policy.read(JAIL)!=fresh: raise RuntimeError('SSH 配置发生变化，停止卸载')
    if fresh is not None:
        for path,known in [(DB,known_db),(FILTER,known_filter)]:
            if path in changes and policy.read(path)!=known: raise RuntimeError('配置发生变化，停止卸载：'+str(path))
    b=backup('ban-uninstall-backup-'); originals={p:policy.read(p) for p in changes}; modes={p:p.stat().st_mode & 0o777 for p,v in originals.items() if v is not None}
    # Keep only files touched by this uninstall, with paths and original modes.
    records=[]
    for i,(p,data) in enumerate(originals.items()):
        if data is not None: (b/f'{i}.before').write_bytes(data)
        records.append({'path':str(p),'before':policy.digest(data),'mode':modes.get(p)})
    (b/'manifest.json').write_text(json.dumps({'files':records},indent=2)+'\n')
    for p in (PANEL,CONF):
        if p.exists(): shutil.copy2(p,b/('ban' if p==PANEL else 'panel.json'))
    print('卸载前备份：'+str(b))
    for p,data in originals.items():
        if policy.read(p)!=data: raise RuntimeError('配置发生变化，停止卸载：'+str(p))
    was_enabled=capture('systemctl','is-enabled','fail2ban')[1]=='enabled' if existing_cfg else False
    runtime_changed=False
    try:
        if fresh is not None:
            runtime_changed=True; policy.run('systemctl','stop','fail2ban'); policy.run('systemctl','disable','fail2ban')
        for p,data in changes.items(): policy.put(p,data)
        if changes:
            policy.run('fail2ban-client','-t')
            if fresh is None:
                after=policy.cfg()
                if policy.unchanged(before,old_purge is not None)!=policy.unchanged(after,old_purge is not None): raise RuntimeError('恢复会改变其他配置，已停止')
                runtime_changed=True
                if old_purge is not None: policy.run('fail2ban-client','set','dbpurgeage',str(old_purge))
                policy.run('fail2ban-client','reload','--restart','sshd'); policy.run('fail2ban-client','status','sshd')
        for p in (PANEL,CONF): p.unlink(missing_ok=True)
    except BaseException:
        try:
            for p,data in originals.items():
                policy.put(p,data)
                if data is not None: os.chmod(p,modes[p])
            for p,n,mode in [(PANEL,'ban',0o755),(CONF,'panel.json',0o644)]:
                if (b/n).is_file(): atomic(p,(b/n).read_bytes(),mode)
            if runtime_changed:
                if fresh is not None:
                    if was_enabled: policy.run('systemctl','enable','fail2ban')
                    policy.run('systemctl','start','fail2ban')
                else:
                    if expected is not None: policy.run('fail2ban-client','set','dbpurgeage',str(expected))
                    policy.run('fail2ban-client','reload','--restart','sshd')
            print('卸载未完成，已尝试恢复卸载前状态。')
        except BaseException as e: print('自动恢复失败：'+str(e)+'；备份：'+str(b),file=sys.stderr)
        raise
    print('卸载成功；原有配置已恢复或保留。')
    replace_backup(b,policy.backup_root()/'previous')
    print('保留首次备份、卸载前备份及历史数据库：'+str(policy.backup_root()))
    if fresh is not None: print('Fail2ban 软件包保留但服务已停止并禁用；如确定不再需要可自行 apt-get remove fail2ban（不 purge）。')
    else: print('原有 Fail2ban 服务状态未主动停用；请检查 fail2ban-client status。')
XIAOZ_BAN_LIFECYCLE_PY
/usr/bin/python3 "$work/install.py"
