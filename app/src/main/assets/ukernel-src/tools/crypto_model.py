# -*- coding: utf-8 -*-
"""AdvSIMD crypto 指令语义参考模型 (照 Arm DDI 0602 Operation / QEMU crypto_helper.c)。
先用 FIPS-197 / FIPS 180-4 / GB/T 32907 标准测试向量自校验轮函数,
再生成 examples/arm64_crypto.s 的端到端期望值。
"""
import struct, json
M32 = 0xffffffff; M64 = 0xffffffffffffffff
def rol32(x,n): x &= M32; n%=32; return ((x<<n)|(x>>(32-n)))&M32 if n else x
def ror32(x,n): x &= M32; n%=32; return ((x>>n)|(x<<(32-n)))&M32 if n else x
def rol64(x,n): x &= M64; n%=64; return ((x<<n)|(x>>(64-n)))&M64 if n else x
def ror64(x,n): x &= M64; n%=64; return ((x>>n)|(x<<(64-n)))&M64 if n else x
def cho(x,y,z): return (x & (y ^ z)) ^ z
def par(x,y,z): return x ^ y ^ z
def maj(x,y,z): return (x & y) | ((x | y) & z)
S0 = lambda x: ror32(x,2)^ror32(x,13)^ror32(x,22)
S1 = lambda x: ror32(x,6)^ror32(x,11)^ror32(x,25)
s0 = lambda x: ror32(x,7)^ror32(x,18)^(x>>3)
s1 = lambda x: ror32(x,17)^ror32(x,19)^(x>>10)
S0_512 = lambda x: ror64(x,28)^ror64(x,34)^ror64(x,39)
S1_512 = lambda x: ror64(x,14)^ror64(x,18)^ror64(x,41)
s0_512 = lambda x: ror64(x,1)^ror64(x,8)^(x>>7)
s1_512 = lambda x: ror64(x,19)^ror64(x,61)^(x>>6)
cho512, maj512 = cho, maj

# ---- AES (FIPS-197): GF(2^8) S-box, ShiftRows, MixColumns ----
def gf_mul(a,b):
    r=0
    for _ in range(8):
        if b&1: r^=a
        hi=a&0x80; a=(a<<1)&0xff
        if hi: a^=0x1b
        b>>=1
    return r
def gf_inv(a):
    for b in range(256):
        if gf_mul(a,b)==1: return b
    return 0
SBOX=[]
for a in range(256):
    v=gf_inv(a); r=v
    for k in range(4): r ^= ((v<<(k+1))|(v>>(8-k-1)))&0xff
    SBOX.append(r^0x63)
ISBOX=[0]*256
for i,v in enumerate(SBOX): ISBOX[v]=i
def aes_sub(b, box): return bytes(box[x] for x in b)
def aes_shiftrows(b):
    o=bytearray(16)
    for r in range(4):
        for c in range(4): o[4*c+r]=b[4*((c+r)%4)+r]
    return bytes(o)
def aes_invshiftrows(b):
    o=bytearray(16)
    for r in range(4):
        for c in range(4): o[4*c+r]=b[4*((c-r+4)%4)+r]
    return bytes(o)
def aes_mix(b, inv=False):
    C=(14,11,13,9) if inv else (2,3,1,1)
    o=bytearray(16)
    for c in range(4):
        s=[b[4*c+r] for r in range(4)]
        for r in range(4):
            o[4*c+r] = gf_mul(s[0],C[(4-r)%4])^gf_mul(s[1],C[(5-r)%4])^gf_mul(s[2],C[(6-r)%4])^gf_mul(s[3],C[(7-r)%4])
    return bytes(o)
# SM4 S-box (GB/T 32907 标准表; 与 AES S-box 不同, 此前误用 AES 表生成期望)
SM4_SBOX=[0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48]
def sm4_subword(x):
    return (SM4_SBOX[(x>>24)&0xff]<<24)|(SM4_SBOX[(x>>16)&0xff]<<16)|(SM4_SBOX[(x>>8)&0xff]<<8)|SM4_SBOX[x&0xff]
def sm4_block(key, block):
    # 完整 SM4 (GB/T 32907), 用与 SM4E/SM4EKEY 相同的 tau/L/L' 部件自校验 S-box
    FK=[0xa3b1bac6,0x56aa3350,0x677d9197,0xb27022dc]
    CK=[(((4*i)*7)&0xff)<<24|(((4*i+1)*7)&0xff)<<16|(((4*i+2)*7)&0xff)<<8|((4*i+3)*7)&0xff for i in range(32)]
    def L(b): return b^rol32(b,2)^rol32(b,10)^rol32(b,18)^rol32(b,24)
    def Lp(b): return b^rol32(b,13)^rol32(b,23)
    mk=list(struct.unpack('>4I',key)); k=[mk[i]^FK[i] for i in range(4)]; rk=[]
    for i in range(32):
        k.append(k[i]^Lp(sm4_subword(k[i+1]^k[i+2]^k[i+3]^CK[i]))); rk.append(k[i+4])
    x=list(struct.unpack('>4I',block))
    for i in range(32):
        x.append(x[i]^L(sm4_subword(x[i+1]^x[i+2]^x[i+3]^rk[i])))
    return struct.pack('>4I',x[35],x[34],x[33],x[32])
assert sm4_block(bytes.fromhex('0123456789abcdeffedcba9876543210'),
                 bytes.fromhex('0123456789abcdeffedcba9876543210')).hex()=='681edf34d206965e86b3e94f536e4246'

# ---- 标准向量自校验 ----
def aes128_block(key, block):
    # 完整 AES-128, 用与指令相同的字节级部件, 验证 SubBytes/ShiftRows/MixColumns
    rk=[list(key[i*4:i*4+4]) for i in range(4)]
    rcon=1
    for i in range(4,44):
        t=list(rk[i-1])
        if i%4==0:
            t=t[1:]+t[:1]; t=[SBOX[x] for x in t]; t[0]^=rcon
            rcon=gf_mul(rcon,2)
        rk.append([rk[i-4][j]^t[j] for j in range(4)])
    wd=[rk[i] for i in range(44)]   # 44 words, 每 word 4 字节 (大端 word 值)
    keys=[bytes(wd[4*i+j][k] for j in range(4) for k in range(4)) for i in range(11)]
    st=bytes(x^y for x,y in zip(block,keys[0]))
    for i in range(1,10):
        st=aes_mix(aes_shiftrows(aes_sub(st,SBOX)))
        st=bytes(x^y for x,y in zip(st,keys[i]))
    st=aes_shiftrows(aes_sub(st,SBOX))
    return bytes(x^y for x,y in zip(st,keys[10]))
assert aes128_block(bytes.fromhex('000102030405060708090a0b0c0d0e0f'),
                    bytes.fromhex('00112233445566778899aabbccddeeff')).hex()=='69c4e0d86a7b0430d8cdb78070b4c55a'

def sha1(data):
    h=[0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0]
    ml=len(data)*8; data=data+b'\x80'; data+=b'\0'*((56-len(data))%64); data+=struct.pack('>Q',ml)
    for p in range(0,len(data),64):
        w=list(struct.unpack('>16I',data[p:p+64]))
        for i in range(16,80): w.append(rol32(w[i-3]^w[i-8]^w[i-14]^w[i-16],1))
        a,b,c,d,e=h
        for i in range(80):
            f,k=(cho(b,c,d),0x5A827999) if i<20 else ((par(b,c,d),0x6ED9EBA1) if i<40 else ((maj(b,c,d),0x8F1BBCDC) if i<60 else (par(b,c,d),0xCA62C1D6)))
            t=(rol32(a,5)+f+e+k+w[i])&M32
            e=d; d=c; c=ror32(b,2); b=a; a=t
        h=[(x+y)&M32 for x,y in zip(h,[a,b,c,d,e])]
    return b''.join(struct.pack('>I',x) for x in h).hex()
assert sha1(b'abc')=='a9993e364706816aba3e25717850c26c9cd0d89d'
K256=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
def sha256(data):
    h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
    ml=len(data)*8; data=data+b'\x80'; data+=b'\0'*((56-len(data))%64); data+=struct.pack('>Q',ml)
    for p in range(0,len(data),64):
        w=list(struct.unpack('>16I',data[p:p+64]))
        for i in range(16,64): w.append((s1(w[i-2])+w[i-7]+s0(w[i-15])+w[i-16])&M32)
        a,b,c,d,e,f,g,hh=h
        for i in range(64):
            t1=(hh+S1(e)+cho(e,f,g)+K256[i]+w[i])&M32
            t2=(S0(a)+maj(a,b,c))&M32
            hh=g;g=f;f=e;e=(d+t1)&M32;d=c;c=b;b=a;a=(t1+t2)&M32
        h=[(x+y)&M32 for x,y in zip(h,[a,b,c,d,e,f,g,hh])]
    return b''.join(struct.pack('>I',x) for x in h).hex()
assert sha256(b'abc')=='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
print('标准向量自校验: AES-128(FIPS-197) SHA-1("abc") SHA-256("abc") SM4(GB/T 32907) 全部通过')

# ---- 128 位向量 helper (字节数组, 小端) ----
def W(b,i): return struct.unpack_from('<I',b,4*i)[0]
def PW(b,i,v): struct.pack_into('<I',b,4*i,v&M32)
def D(b,i): return struct.unpack_from('<Q',b,8*i)[0]
def PD(b,i,v): struct.pack_into('<Q',b,8*i,v&M64)
def xor(a,b): return bytes(x^y for x,y in zip(a,b))

def crypto(op, d, n, m, a, imm=0):
    """返回 (结果字节, 写回宽度). d/n/m/a 为 16 字节小端向量"""
    d=bytearray(d); n=bytearray(n); m=bytearray(m); a=bytearray(a); r=bytearray(16)
    def x(o): return [W(o,i) for i in range(4)]
    def p(o,v):
        for i in range(4): PW(o,i,v[i])
    if op=='aese':
        t=xor(d,n); return bytearray(aes_sub(aes_shiftrows(t),SBOX)),16
    if op=='aesd':
        t=xor(d,n); return bytearray(aes_sub(aes_invshiftrows(t),ISBOX)),16
    if op=='aesmc': return bytearray(aes_mix(bytes(n))),16
    if op=='aesimc': return bytearray(aes_mix(bytes(n),True)),16
    if op=='sha1h':
        r=bytearray(16); PW(r,0,ror32(W(n,0),2)); return r,16
    if op=='sha1su1':
        v=x(d); w=x(n)
        v[0]=rol32(v[0]^w[1],1); v[1]=rol32(v[1]^w[2],1)
        v[2]=rol32(v[2]^w[3],1); v[3]=rol32(v[3]^v[0],1)
        p(d,v); return d,16
    if op=='sha1su0':
        d0=D(d,0)^D(d,1)^D(m,0); d1=D(n,0)^D(d,1)^D(m,1)
        PD(r,0,d0); PD(r,1,d1); return r,16
    if op in ('sha1c','sha1p','sha1m'):
        fn={'sha1c':cho,'sha1p':par,'sha1m':maj}[op]
        v=x(d); u=x(n); w=x(m)
        for i in range(4):
            t=(fn(v[1],v[2],v[3])+rol32(v[0],5)+u[0]+w[i])&M32
            u[0]=v[3]; v[3]=v[2]; v[2]=ror32(v[1],2); v[1]=v[0]; v[0]=t
        p(r,v); return r,16
    if op=='sha256h':
        v=x(d); u=x(n); w=x(m)
        for i in range(4):
            t=(cho(u[0],u[1],u[2])+u[3]+S1(u[0])+w[i])&M32
            u[3]=u[2]; u[2]=u[1]; u[1]=u[0]; u[0]=(v[3]+t)&M32
            t=(t+maj(v[0],v[1],v[2])+S0(v[0]))&M32
            v[3]=v[2]; v[2]=v[1]; v[1]=v[0]; v[0]=t
        p(r,v); return r,16
    if op=='sha256h2':
        v=x(d); u=x(n); w=x(m)
        for i in range(4):
            t=(cho(v[0],v[1],v[2])+v[3]+S1(v[0])+w[i])&M32
            v[3]=v[2]; v[2]=v[1]; v[1]=v[0]; v[0]=(u[3-i]+t)&M32
        p(r,v); return r,16
    if op=='sha256su0':
        v=x(d); w=x(n)
        v[0]=(v[0]+s0(v[1]))&M32; v[1]=(v[1]+s0(v[2]))&M32
        v[2]=(v[2]+s0(v[3]))&M32; v[3]=(v[3]+s0(w[0]))&M32
        p(r,v); return r,16
    if op=='sha256su1':
        v=x(d); u=x(n); w=x(m)
        v[0]=(v[0]+s1(w[2])+u[1])&M32; v[1]=(v[1]+s1(w[3])+u[2])&M32
        v[2]=(v[2]+s1(v[0])+u[3])&M32; v[3]=(v[3]+s1(v[1])+w[0])&M32
        p(r,v); return r,16
    if op=='sha512h':
        d0,d1=D(d,0),D(d,1); u0,u1=D(n,0),D(n,1); w0,w1=D(m,0),D(m,1)
        d1=(d1+S1_512(w1)+cho512(w1,u0,u1))&M64
        t=(d1+w0)&M64
        d0=(d0+S1_512(t)+cho512(t,w1,u0))&M64
        PD(r,0,d0); PD(r,1,d1); return r,16
    if op=='sha512h2':
        d0,d1=D(d,0),D(d,1); u0,u1=D(n,0),D(n,1); w0,w1=D(m,0),D(m,1)
        d1=(d1+S0_512(w0)+maj512(u0,w1,w0))&M64
        d0=(d0+S0_512(d1)+maj512(d1,w0,w1))&M64
        PD(r,0,d0); PD(r,1,d1); return r,16
    if op=='sha512su0':
        d0=D(d,0)+(s0_512(D(d,1)))&M64; d1=(D(d,1)+s0_512(D(n,0)))&M64
        PD(r,0,d0&M64); PD(r,1,d1); return r,16
    if op=='sha512su1':
        PD(r,0,(D(d,0)+s1_512(D(n,0))+D(m,0))&M64)
        PD(r,1,(D(d,1)+s1_512(D(n,1))+D(m,1))&M64)
        return r,16
    if op=='eor3': return bytearray(xor(xor(n,m),a)),16
    if op=='bcax':
        q=bytearray(16)
        for i in range(16): q[i]=n[i]^(m[i]&(~a[i]&0xff))
        return q,16
    if op=='xar':
        for i in range(2): PD(r,i,ror64(D(n,i)^D(m,i),imm))
        return r,16
    if op=='rax1':
        for i in range(2): PD(r,i,(D(n,i)^rol64(D(m,i),1))&M64)
        return r,16
    if op=='sm3ss1':
        v=x(d); u=x(n); w=x(m); t=x(a)
        PW(r,3,rol32((rol32(u[3],12)+w[3]+t[3])&M32,7))
        return r,16
    if op in ('sm3partw1','sm3partw2'):
        v=x(d); u=x(n); w=x(m)
        if op=='sm3partw1':
            for i in range(4):
                t=v[i]^u[i]^(ror32(w[(i+1)%4] if i<3 else v[0],17))
                v[i]=t^ror32(t,17)^ror32(t,9)
        else:
            t=u[0]^ror32(w[0],25)
            v[0]^=t; v[1]^=u[1]^ror32(w[1],25); v[2]^=u[2]^ror32(w[2],25)
            v[3]^=u[3]^ror32(w[3],25)^ror32(t,17)^ror32(t,2)^ror32(t,26)
        p(r,[q&M32 for q in v]); return r,16
    if op.startswith('sm3tt'):
        v=x(d); u=x(n); w=x(m)
        code={'sm3tt1a':0,'sm3tt1b':1,'sm3tt2a':2,'sm3tt2b':3}[op]
        t=(par(v[3],v[2],v[1]) if code in (0,2) else (maj(v[3],v[2],v[1]) if code==1 else cho(v[3],v[2],v[1])))
        t=(t+v[0]+w[imm])&M32
        v[0]=v[1]
        if code<2:
            t=(t+(u[3]^ror32(v[3],20)))&M32; v[1]=ror32(v[2],23)
        else:
            t=(t+u[3])&M32; t^=rol32(t,9)^rol32(t,17); v[1]=ror32(v[2],13)
        v[2]=v[3]; v[3]=t&M32
        p(r,v); return r,16
    if op=='sm4e':
        v=x(d); w=x(n)
        for i in range(4):
            t=v[(i+1)%4]^v[(i+2)%4]^v[(i+3)%4]^w[i]
            t=sm4_subword(t)
            v[i]^=t^rol32(t,2)^rol32(t,10)^rol32(t,18)^rol32(t,24)
        p(r,v); return r,16
    if op=='sm4ekey':
        v=x(n); w=x(m)
        for i in range(4):
            t=v[(i+1)%4]^v[(i+2)%4]^v[(i+3)%4]^w[i]
            t=sm4_subword(t)
            v[i]^=t^rol32(t,13)^rol32(t,23)
        p(r,v); return r,16
    raise Exception('unknown op '+op)
