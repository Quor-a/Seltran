#!/usr/bin/env python3
"""gen_gpu_spirv2.py — 第十九阶段 GPU ABI2 内置着色器 SPIR-V 生成。

无 glslang 依赖, 按 Khronos SPIR-V 公开规范手写指令流。
生成 5 个模块到 stdout (C 数组):
  vecadd    LocalSize(256,1,1) binding0/1/2 float[] C[i]=A[i]+B[i], i=gid.x
  reduce    LocalSize(1,1,1)   binding0 float[1024] binding1 float[1]
            单 invocation 顺序求和 (差分裁决用, 不宣称性能)
  transpose LocalSize(16,16,1) binding0/1 float[256] C[col*16+row]=A[row*16+col]
  vertex    location0 vec2 pos, location1 vec4 color -> gl_Position + varying
  vertex_instanced  + location2 vec2 offset, location3 vec4 tint
            (phase36 per-instance: pos+=offset, color*=tint)
  fragment  location0 vec4 color -> location0 vec4 out (OriginUpperLeft)
  vertex_blit    location0 vec2 pos -> gl_Position + uv(loc0 out,
            uv=(x*0.5+0.5, 0.5-y*0.5) fb 左上原点翻 y, phase40)
  fragment_blit  uv + set0 binding0 sampler2D -> out (phase40)
guest 自带 SPIR-V 走同一校验/管线路径, 内置模块只是差分基准。
许可: 本项目自有代码 GPL-3.0-or-later。
"""
import struct

OpSource=3; OpName=5; OpMemoryModel=14; OpEntryPoint=15; OpExecutionMode=16
OpCapability=17; OpTypeVoid=19; OpTypeBool=20; OpTypeInt=21; OpTypeFloat=22
OpTypeVector=23; OpTypeRuntimeArray=29; OpTypeStruct=30; OpTypePointer=32
OpTypeFunction=33; OpConstant=43; OpFunction=54; OpFunctionEnd=56
OpVariable=59; OpLoad=61; OpStore=62; OpAccessChain=65; OpDecorate=71
OpVectorShuffle=79; OpCompositeConstruct=80; OpCompositeExtract=81
OpIAdd=128; OpFAdd=129; OpFSub=131; OpIMul=132; OpFMul=133
OpTypeImage=25; OpTypeSampler=26; OpTypeSampledImage=27
OpSampledImage=86; OpImageSampleImplicitLod=87
OpLoopMerge=246; OpLabel=248
OpBranch=249; OpBranchConditional=250; OpReturn=253; OpSLessThan=177
CapShader=1; AddrLogical=0; MemGLSL450=1
ExecVertex=0; ExecFragment=4; ExecGLCompute=5
ModeOriginUpperLeft=7; ModeLocalSize=17
DecBlock=2; DecBufferBlock=3; DecArrayStride=6; DecBuiltIn=11; DecLocation=30
DecBinding=33; DecDescriptorSet=34; BuiltInPosition=0; BuiltInGlobalInvocationId=28
StorageInput=1; StorageUniformConstant=0; StorageOutput=3
StorageFunction=7; StorageStorageBuffer=2  # Vulkan1.0 SSBO=Uniform+BufferBlock
FuncNone=0

class Mod:
    def __init__(self):
        self.words=[]; self.next_id=1
    def nid(self):
        i=self.next_id; self.next_id+=1; return i
    def emit(self,op,*ops):
        self.words.append(((len(ops)+1)<<16)|op); self.words.extend(ops)
    def emit_str(self,op,s,*pre):
        b=s.encode()+b'\0'; b+=b'\0'*((-len(b))%4)
        ws=list(struct.unpack('<%dI'%(len(b)//4),b))
        self.emit(op,*(pre+tuple(ws)))
    def emit_entry(self,model,main,iface):
        b=b'main\0\0\0\0'
        ws=list(struct.unpack('<2I',b))
        self.emit(OpEntryPoint,model,main,*(ws+iface))
    def finish(self):
        return [0x07230203,0x00010000,0,self.next_id,0]+self.words

def compute_ssbo(local, nbind, body):
    """body(m, ids) 填 main 函数体; ids 含 gid/var[]/类型/常量。"""
    m=Mod()
    void=m.nid(); boolt=m.nid(); i32=m.nid(); f32=m.nid(); v3u=m.nid()
    arr=m.nid(); blk=m.nid(); ptr_blk=m.nid(); ptr_f32=m.nid()
    ptr_in_v3=m.nid(); ptr_func_i32=m.nid(); ptr_func_f32=m.nid(); fnty=m.nid()
    c0=m.nid(); c1=m.nid(); c16=m.nid(); c1024=m.nid(); cf0=m.nid()
    vars_=[m.nid() for _ in range(nbind)]; gid=m.nid(); main=m.nid()
    m.emit(OpCapability,CapShader)
    m.emit(OpMemoryModel,AddrLogical,MemGLSL450)
    m.emit_entry(ExecGLCompute,main,[gid])
    m.emit(OpExecutionMode,main,ModeLocalSize,*local)
    m.emit_str(OpName,'main',main)
    m.emit(OpDecorate,arr,DecArrayStride,4)
    m.emit(OpDecorate,blk,DecBufferBlock)
    m.emit(72,blk,0,35,0)  # OpMemberDecorate Offset 0
    for i,v in enumerate(vars_):
        m.emit(OpDecorate,v,DecDescriptorSet,0)
        m.emit(OpDecorate,v,DecBinding,i)
    m.emit(OpDecorate,gid,DecBuiltIn,BuiltInGlobalInvocationId)
    m.emit(OpTypeVoid,void); m.emit(OpTypeBool,boolt)
    m.emit(OpTypeInt,i32,32,1); m.emit(OpTypeFloat,f32,32)
    m.emit(OpTypeVector,v3u,i32,3)
    m.emit(OpTypeRuntimeArray,arr,f32)
    m.emit(OpTypeStruct,blk,arr)
    m.emit(OpTypePointer,ptr_blk,StorageStorageBuffer,blk)
    m.emit(OpTypePointer,ptr_f32,StorageStorageBuffer,f32)
    m.emit(OpTypePointer,ptr_in_v3,StorageInput,v3u)
    m.emit(OpTypePointer,ptr_func_i32,StorageFunction,i32)
    m.emit(OpTypePointer,ptr_func_f32,StorageFunction,f32)
    m.emit(OpTypeFunction,fnty,void)
    m.emit(OpConstant,i32,c0,0); m.emit(OpConstant,i32,c1,1)
    m.emit(OpConstant,i32,c16,16); m.emit(OpConstant,i32,c1024,1024)
    m.emit(OpConstant,f32,cf0,0)
    for v in vars_:
        m.emit(OpVariable,ptr_blk,v,StorageStorageBuffer)
    m.emit(OpVariable,ptr_in_v3,gid,StorageInput)
    m.emit(OpFunction,void,main,FuncNone,fnty)
    entry=m.nid(); m.emit(OpLabel,entry)
    ids=dict(void=void,boolt=boolt,i32=i32,f32=f32,v3u=v3u,ptr_f32=ptr_f32,
             ptr_func_i32=ptr_func_i32,ptr_func_f32=ptr_func_f32,
             c0=c0,c1=c1,c16=c16,c1024=c1024,cf0=cf0,vars=vars_,gid=gid)
    body(m,ids)
    m.emit(OpReturn); m.emit(OpFunctionEnd)
    return m.finish()

def load_elem(m,ids,var,idx):
    p=m.nid(); m.emit(OpAccessChain,ids['ptr_f32'],p,var,ids['c0'],idx)
    v=m.nid(); m.emit(OpLoad,ids['f32'],v,p); return v
def store_elem(m,ids,var,idx,val):
    p=m.nid(); m.emit(OpAccessChain,ids['ptr_f32'],p,var,ids['c0'],idx)
    m.emit(OpStore,p,val)

def vecadd_body(m,ids):
    gv=m.nid(); m.emit(OpLoad,ids['v3u'],gv,ids['gid'])
    i=m.nid(); m.emit(OpCompositeExtract,ids['i32'],i,gv,0)
    a=load_elem(m,ids,ids['vars'][0],i)
    b=load_elem(m,ids,ids['vars'][1],i)
    s=m.nid(); m.emit(OpFAdd,ids['f32'],s,a,b)
    store_elem(m,ids,ids['vars'][2],i,s)

def transpose_body(m,ids):
    gv=m.nid(); m.emit(OpLoad,ids['v3u'],gv,ids['gid'])
    col=m.nid(); m.emit(OpCompositeExtract,ids['i32'],col,gv,0)
    row=m.nid(); m.emit(OpCompositeExtract,ids['i32'],row,gv,1)
    r16=m.nid(); m.emit(OpIMul,ids['i32'],r16,row,ids['c16'])
    src=m.nid(); m.emit(OpIAdd,ids['i32'],src,r16,col)
    c16=m.nid(); m.emit(OpIMul,ids['i32'],c16,col,ids['c16'])
    dst=m.nid(); m.emit(OpIAdd,ids['i32'],dst,c16,row)
    v=load_elem(m,ids,ids['vars'][0],src)
    store_elem(m,ids,ids['vars'][1],dst,v)

def reduce_body(m,ids):
    kvar=m.nid(); m.emit(OpVariable,ids['ptr_func_i32'],kvar,StorageFunction)
    acc=m.nid(); m.emit(OpVariable,ids['ptr_func_f32'],acc,StorageFunction)
    m.emit(OpStore,kvar,ids['c0']); m.emit(OpStore,acc,ids['cf0'])
    loop=m.nid(); body=m.nid(); cont=m.nid(); merge=m.nid()
    m.emit(OpBranch,loop)
    m.emit(OpLabel,loop); m.emit(OpLoopMerge,merge,cont,0); m.emit(OpBranch,body)
    m.emit(OpLabel,body)
    kv=m.nid(); m.emit(OpLoad,ids['i32'],kv,kvar)
    cond=m.nid(); m.emit(OpSLessThan,ids['boolt'],cond,kv,ids['c1024'])
    m.emit(OpBranchConditional,cond,cont,merge)
    m.emit(OpLabel,cont)
    kv2=m.nid(); m.emit(OpLoad,ids['i32'],kv2,kvar)
    v=load_elem(m,ids,ids['vars'][0],kv2)
    accv=m.nid(); m.emit(OpLoad,ids['f32'],accv,acc)
    accn=m.nid(); m.emit(OpFAdd,ids['f32'],accn,accv,v)
    m.emit(OpStore,acc,accn)
    kn=m.nid(); m.emit(OpIAdd,ids['i32'],kn,kv2,ids['c1'])
    m.emit(OpStore,kvar,kn)
    m.emit(OpBranch,loop)
    m.emit(OpLabel,merge)
    accf=m.nid(); m.emit(OpLoad,ids['f32'],accf,acc)
    store_elem(m,ids,ids['vars'][1],ids['c0'],accf)

def vertex_mod():
    m=Mod()
    void=m.nid(); f32=m.nid(); v2=m.nid(); v4=m.nid()
    ptr_in_v2=m.nid(); ptr_in_v4=m.nid(); ptr_out_v4=m.nid(); fnty=m.nid()
    cf0=m.nid(); cf1=m.nid()
    pos=m.nid(); color=m.nid(); glpos=m.nid(); vcolor=m.nid(); main=m.nid()
    m.emit(OpCapability,CapShader)
    m.emit(OpMemoryModel,AddrLogical,MemGLSL450)
    m.emit_entry(ExecVertex,main,[pos,color,glpos,vcolor])
    m.emit_str(OpName,'main',main)
    m.emit(OpDecorate,pos,DecLocation,0)
    m.emit(OpDecorate,color,DecLocation,1)
    m.emit(OpDecorate,vcolor,DecLocation,0)
    m.emit(OpDecorate,glpos,DecBuiltIn,BuiltInPosition)
    m.emit(OpTypeVoid,void); m.emit(OpTypeFloat,f32,32)
    m.emit(OpTypeVector,v2,f32,2); m.emit(OpTypeVector,v4,f32,4)
    m.emit(OpTypePointer,ptr_in_v2,StorageInput,v2)
    m.emit(OpTypePointer,ptr_in_v4,StorageInput,v4)
    m.emit(OpTypePointer,ptr_out_v4,StorageOutput,v4)
    m.emit(OpTypeFunction,fnty,void)
    m.emit(OpConstant,f32,cf0,0)
    m.emit(OpConstant,f32,cf1,struct.unpack('<I',struct.pack('<f',1.0))[0])
    m.emit(OpVariable,ptr_in_v2,pos,StorageInput)
    m.emit(OpVariable,ptr_in_v4,color,StorageInput)
    m.emit(OpVariable,ptr_out_v4,glpos,StorageOutput)
    m.emit(OpVariable,ptr_out_v4,vcolor,StorageOutput)
    m.emit(OpFunction,void,main,FuncNone,fnty)
    entry=m.nid(); m.emit(OpLabel,entry)
    pv=m.nid(); m.emit(OpLoad,v2,pv,pos)
    x=m.nid(); m.emit(OpCompositeExtract,f32,x,pv,0)
    y=m.nid(); m.emit(OpCompositeExtract,f32,y,pv,1)
    clip=m.nid(); m.emit(OpCompositeConstruct,v4,clip,x,y,cf0,cf1)
    m.emit(OpStore,glpos,clip)
    cv=m.nid(); m.emit(OpLoad,v4,cv,color)
    m.emit(OpStore,vcolor,cv)
    m.emit(OpReturn); m.emit(OpFunctionEnd)
    return m.finish()

def vertex_instanced_mod():
    """phase36: pos(loc0)+offset(loc2), color(loc1)*tint(loc3)。"""
    m=Mod()
    void=m.nid(); f32=m.nid(); v2=m.nid(); v4=m.nid()
    ptr_in_v2=m.nid(); ptr_in_v4=m.nid(); ptr_out_v4=m.nid(); fnty=m.nid()
    cf0=m.nid(); cf1=m.nid()
    pos=m.nid(); color=m.nid(); offset=m.nid(); tint=m.nid()
    glpos=m.nid(); vcolor=m.nid(); main=m.nid()
    m.emit(OpCapability,CapShader)
    m.emit(OpMemoryModel,AddrLogical,MemGLSL450)
    m.emit_entry(ExecVertex,main,[pos,color,offset,tint,glpos,vcolor])
    m.emit_str(OpName,'main',main)
    m.emit(OpDecorate,pos,DecLocation,0)
    m.emit(OpDecorate,color,DecLocation,1)
    m.emit(OpDecorate,offset,DecLocation,2)
    m.emit(OpDecorate,tint,DecLocation,3)
    m.emit(OpDecorate,vcolor,DecLocation,0)
    m.emit(OpDecorate,glpos,DecBuiltIn,BuiltInPosition)
    m.emit(OpTypeVoid,void); m.emit(OpTypeFloat,f32,32)
    m.emit(OpTypeVector,v2,f32,2); m.emit(OpTypeVector,v4,f32,4)
    m.emit(OpTypePointer,ptr_in_v2,StorageInput,v2)
    m.emit(OpTypePointer,ptr_in_v4,StorageInput,v4)
    m.emit(OpTypePointer,ptr_out_v4,StorageOutput,v4)
    m.emit(OpTypeFunction,fnty,void)
    m.emit(OpConstant,f32,cf0,0)
    m.emit(OpConstant,f32,cf1,struct.unpack('<I',struct.pack('<f',1.0))[0])
    m.emit(OpVariable,ptr_in_v2,pos,StorageInput)
    m.emit(OpVariable,ptr_in_v4,color,StorageInput)
    m.emit(OpVariable,ptr_in_v2,offset,StorageInput)
    m.emit(OpVariable,ptr_in_v4,tint,StorageInput)
    m.emit(OpVariable,ptr_out_v4,glpos,StorageOutput)
    m.emit(OpVariable,ptr_out_v4,vcolor,StorageOutput)
    m.emit(OpFunction,void,main,FuncNone,fnty)
    entry=m.nid(); m.emit(OpLabel,entry)
    pv=m.nid(); m.emit(OpLoad,v2,pv,pos)
    ov=m.nid(); m.emit(OpLoad,v2,ov,offset)
    sum=m.nid(); m.emit(OpFAdd,v2,sum,pv,ov)
    x=m.nid(); m.emit(OpCompositeExtract,f32,x,sum,0)
    y=m.nid(); m.emit(OpCompositeExtract,f32,y,sum,1)
    clip=m.nid(); m.emit(OpCompositeConstruct,v4,clip,x,y,cf0,cf1)
    m.emit(OpStore,glpos,clip)
    cv=m.nid(); m.emit(OpLoad,v4,cv,color)
    tv=m.nid(); m.emit(OpLoad,v4,tv,tint)
    prod=m.nid(); m.emit(OpFMul,v4,prod,cv,tv)
    m.emit(OpStore,vcolor,prod)
    m.emit(OpReturn); m.emit(OpFunctionEnd)
    return m.finish()

def fragment_mod():
    m=Mod()
    void=m.nid(); f32=m.nid(); v4=m.nid()
    ptr_in_v4=m.nid(); ptr_out_v4=m.nid(); fnty=m.nid()
    color=m.nid(); out=m.nid(); main=m.nid()
    m.emit(OpCapability,CapShader)
    m.emit(OpMemoryModel,AddrLogical,MemGLSL450)
    m.emit_entry(ExecFragment,main,[color,out])
    m.emit(OpExecutionMode,main,ModeOriginUpperLeft)
    m.emit_str(OpName,'main',main)
    m.emit(OpDecorate,color,DecLocation,0)
    m.emit(OpDecorate,out,DecLocation,0)
    m.emit(OpTypeVoid,void); m.emit(OpTypeFloat,f32,32)
    m.emit(OpTypeVector,v4,f32,4)
    m.emit(OpTypePointer,ptr_in_v4,StorageInput,v4)
    m.emit(OpTypePointer,ptr_out_v4,StorageOutput,v4)
    m.emit(OpTypeFunction,fnty,void)
    m.emit(OpVariable,ptr_in_v4,color,StorageInput)
    m.emit(OpVariable,ptr_out_v4,out,StorageOutput)
    m.emit(OpFunction,void,main,FuncNone,fnty)
    entry=m.nid(); m.emit(OpLabel,entry)
    cv=m.nid(); m.emit(OpLoad,v4,cv,color)
    m.emit(OpStore,out,cv)
    m.emit(OpReturn); m.emit(OpFunctionEnd)
    return m.finish()

def vertex_blit_mod():
    """phase40: pos(loc0 vec2) -> gl_Position + uv(loc0 out vec2),
    uv=(x*0.5+0.5, 0.5-y*0.5): fb 行主序左上原点, 纹理 v=0
    对应 fb 首行, 顶点 y=+1 (上) 须采 v=0 故翻 y。"""
    m=Mod()
    void=m.nid(); f32=m.nid(); v2=m.nid(); v4=m.nid()
    ptr_in_v2=m.nid(); ptr_out_v2=m.nid(); ptr_out_v4=m.nid(); fnty=m.nid()
    cf0=m.nid(); cf1=m.nid(); cfh=m.nid()
    pos=m.nid(); glpos=m.nid(); uv=m.nid(); main=m.nid()
    m.emit(OpCapability,CapShader)
    m.emit(OpMemoryModel,AddrLogical,MemGLSL450)
    m.emit_entry(ExecVertex,main,[pos,glpos,uv])
    m.emit_str(OpName,'main',main)
    m.emit(OpDecorate,pos,DecLocation,0)
    m.emit(OpDecorate,uv,DecLocation,0)
    m.emit(OpDecorate,glpos,DecBuiltIn,BuiltInPosition)
    m.emit(OpTypeVoid,void); m.emit(OpTypeFloat,f32,32)
    m.emit(OpTypeVector,v2,f32,2); m.emit(OpTypeVector,v4,f32,4)
    m.emit(OpTypePointer,ptr_in_v2,StorageInput,v2)
    m.emit(OpTypePointer,ptr_out_v2,StorageOutput,v2)
    m.emit(OpTypePointer,ptr_out_v4,StorageOutput,v4)
    m.emit(OpTypeFunction,fnty,void)
    m.emit(OpConstant,f32,cf0,0)
    m.emit(OpConstant,f32,cf1,struct.unpack('<I',struct.pack('<f',1.0))[0])
    m.emit(OpConstant,f32,cfh,struct.unpack('<I',struct.pack('<f',0.5))[0])
    m.emit(OpVariable,ptr_in_v2,pos,StorageInput)
    m.emit(OpVariable,ptr_out_v4,glpos,StorageOutput)
    m.emit(OpVariable,ptr_out_v2,uv,StorageOutput)
    m.emit(OpFunction,void,main,FuncNone,fnty)
    entry=m.nid(); m.emit(OpLabel,entry)
    pv=m.nid(); m.emit(OpLoad,v2,pv,pos)
    x=m.nid(); m.emit(OpCompositeExtract,f32,x,pv,0)
    y=m.nid(); m.emit(OpCompositeExtract,f32,y,pv,1)
    clip=m.nid(); m.emit(OpCompositeConstruct,v4,clip,x,y,cf0,cf1)
    m.emit(OpStore,glpos,clip)
    xh=m.nid(); m.emit(OpFMul,f32,xh,x,cfh)
    u=m.nid(); m.emit(OpFAdd,f32,u,xh,cfh)
    yh=m.nid(); m.emit(OpFMul,f32,yh,y,cfh)
    v=m.nid(); m.emit(OpFSub,f32,v,cfh,yh)
    uvv=m.nid(); m.emit(OpCompositeConstruct,v2,uvv,u,v)
    m.emit(OpStore,uv,uvv)
    m.emit(OpReturn); m.emit(OpFunctionEnd)
    return m.finish()

def fragment_blit_mod():
    """phase40: uv(loc0 in vec2) + set0 binding0 sampler2D -> out。"""
    m=Mod()
    void=m.nid(); f32=m.nid(); v2=m.nid(); v4=m.nid()
    img=m.nid(); samp=m.nid(); simg=m.nid()
    ptr_in_v2=m.nid(); ptr_out_v4=m.nid(); ptr_uc_simg=m.nid(); fnty=m.nid()
    uv=m.nid(); tex=m.nid(); out=m.nid(); main=m.nid()
    m.emit(OpCapability,CapShader)
    m.emit(OpMemoryModel,AddrLogical,MemGLSL450)
    m.emit_entry(ExecFragment,main,[uv,tex,out])
    m.emit(OpExecutionMode,main,ModeOriginUpperLeft)
    m.emit_str(OpName,'main',main)
    m.emit(OpDecorate,uv,DecLocation,0)
    m.emit(OpDecorate,out,DecLocation,0)
    m.emit(OpDecorate,tex,DecDescriptorSet,0)
    m.emit(OpDecorate,tex,DecBinding,0)
    m.emit(OpTypeVoid,void); m.emit(OpTypeFloat,f32,32)
    m.emit(OpTypeVector,v2,f32,2); m.emit(OpTypeVector,v4,f32,4)
    # OpTypeImage sampled-type Dim(1=2D) Depth Arrayed MS Sampled Format
    m.emit(OpTypeImage,img,f32,1,0,0,0,1,0)
    m.emit(OpTypeSampler,samp)
    m.emit(OpTypeSampledImage,simg,img)
    m.emit(OpTypePointer,ptr_in_v2,StorageInput,v2)
    m.emit(OpTypePointer,ptr_out_v4,StorageOutput,v4)
    m.emit(OpTypePointer,ptr_uc_simg,StorageUniformConstant,simg)
    m.emit(OpTypeFunction,fnty,void)
    m.emit(OpVariable,ptr_in_v2,uv,StorageInput)
    m.emit(OpVariable,ptr_uc_simg,tex,StorageUniformConstant)
    m.emit(OpVariable,ptr_out_v4,out,StorageOutput)
    m.emit(OpFunction,void,main,FuncNone,fnty)
    entry=m.nid(); m.emit(OpLabel,entry)
    uvv=m.nid(); m.emit(OpLoad,v2,uvv,uv)
    tv=m.nid(); m.emit(OpLoad,simg,tv,tex)
    px=m.nid(); m.emit(OpImageSampleImplicitLod,v4,px,tv,uvv)
    m.emit(OpStore,out,px)
    m.emit(OpReturn); m.emit(OpFunctionEnd)
    return m.finish()

def check(words,name):
    assert words[0]==0x07230203 and words[1]==0x00010000, name
    bound=words[3]; i=5
    while i<len(words):
        wc=words[i]>>16; op=words[i]&0xffff
        assert wc>=1 and i+wc<=len(words), (name,i,op,wc)
        i+=wc
    assert i==len(words), name
    return bound

mods=[("vecadd",compute_ssbo((256,1,1),3,vecadd_body)),
      ("reduce",compute_ssbo((1,1,1),2,reduce_body)),
      ("transpose",compute_ssbo((16,16,1),2,transpose_body)),
      ("vertex",vertex_mod()),("vertex_instanced",vertex_instanced_mod()),
      ("fragment",fragment_mod()),
      ("vertex_blit",vertex_blit_mod()),
      ("fragment_blit",fragment_blit_mod())]
print("/* uk_gpu_spv2.inc — ABI2 内置着色器 SPIR-V, gen: tools/gen_gpu_spirv2.py")
print(" * vecadd/reduce/transpose/vertex/vertex_instanced/fragment/")
print(" * vertex_blit/fragment_blit,")
print(" * 本项目自有 GPL-3.0-or-later。 */")
for name,words in mods:
    bound=check(words,name)
    print("/* %s: %d words, bound %d */"%(name,len(words),bound))
    print("static const uint32_t uk_gpu_%s_spv[] = {"%name)
    for i in range(0,len(words),6):
        print("    "+", ".join("0x%08xu"%w for w in words[i:i+6])+",")
    print("};")
