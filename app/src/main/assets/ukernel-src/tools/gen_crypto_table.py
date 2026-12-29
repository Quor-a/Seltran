import re, collections
A=[]
for fn in ['/tmp/llvm_neon-crypto.s','/tmp/llvm_armv8.2a-crypto.s']:
    for L in open(fn,encoding='utf-8',errors='replace'):
        m=re.search(r'(?:CHECK|CHECK-SHA|CHECK-SM):\s*(.*?)\s*//\s*encoding:\s*\[([^\]]+)\]',L)
        if not m: continue
        ins=re.sub(r'\s+',' ',m.group(1).strip().replace('\t',' ')).replace(' ,',',')
        b=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',m.group(2))]
        if len(b)!=4: continue
        A.append((ins,b[0]|(b[1]<<8)|(b[2]<<16)|(b[3]<<24)))
CLS_A={'aese','aesd','aesmc','aesimc','sha1h','sha1su1','sha256su0'}
CLS_B={'sha1c','sha1p','sha1m','sha1su0','sha256h','sha256h2','sha256su1'}
FOUR={'eor3','bcax','sm3ss1'}
IMM6={'xar':(10,6)}
IMM2={'sm3tt1a':(12,2),'sm3tt1b':(12,2),'sm3tt2a':(12,2),'sm3tt2b':(12,2)}
TWO_C={'sha512su0','sm4e'}
T=[]
for ins,w in A:
    mn=ins.split(' ')[0]
    rest=ins[len(mn):].strip()
    if mn in CLS_A: rsh=[0,5]; imm=None
    elif mn in CLS_B: rsh=[0,5,16]; imm=None
    elif mn in FOUR: rsh=[0,5,16,10]; imm=None
    elif mn in TWO_C: rsh=[0,5]; imm=None
    elif mn in IMM6: rsh=[0,5,16]; imm=IMM6[mn]
    elif mn in IMM2: rsh=[0,5,16]; imm=IMM2[mn]
    else: rsh=[0,5,16]; imm=None
    mask=0xFFFFFFFF
    for s in rsh: mask &= ~(31<<s)
    if imm: mask &= ~(((1<<imm[1])-1)<<imm[0])
    val=w & mask
    # 核对: 每个寄存器字段按文本顺序
    regs=[int(x) for x in re.findall(r'[vqsh](\d+)',rest)]
    assert len(regs)>=len(rsh), (ins,rsh,regs)
    for k,s in enumerate(rsh): assert ((w>>s)&31)==regs[k], (ins,k,s,regs[k],(w>>s)&31)
    T.append(dict(mn=mn,rest=rest,mask=mask,val=val,rsh=rsh,imm=imm,ins=ins,w=w))
print('表项',len(T))
# 判定唯一性: 任意两个表项不能同时命中同一个 word
bad=[]
for i in range(len(T)):
    for j in range(i+1,len(T)):
        a,b=T[i],T[j]
        common=a['mask']&b['mask']
        if (a['val']&common)==(b['val']&common): bad.append((a['mn'],b['mn']))
print('判定重叠',bad)
# 与现有 uk_arm64.c 所有常量判定冲突检查
import os
src=open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'src/uk_arm64.c'),encoding='utf-8').read()
pats=re.findall(r'\(w & 0x([0-9A-Fa-f]+)u?\) == 0x([0-9A-Fa-f]+)u?',src)
hits=collections.Counter()
for a in T:
    for m,v in pats:
        m=int(m,16);v=int(v,16)
        common=a['mask']&m
        if (a['val']&common)==(v&common): hits[(a['mn'],'%08X'%m,'%08X'%v)]+=1
print('与解释器现有判定可能重叠',len(hits))
for k in list(hits)[:20]: print(' ',k)
