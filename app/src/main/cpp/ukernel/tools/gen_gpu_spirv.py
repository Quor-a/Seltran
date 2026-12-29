#!/usr/bin/env python3
"""gen_gpu_spirv.py — 生成 uk_gpu_host 内置计算着色器 SPIR-V (matmul16)。

无 glslangValidator 依赖: 按 SPIR-V 规范手写指令流, id 由本脚本分配。
着色器: LocalSize(16,16,1), binding0=A(只读) binding1=B(只读)
binding2=C(只写), 均为 float 数组 SSBO; C[row*16+col] =
sum_k A[row*16+k]*B[k*16+col], row=GlobalInvocationId.y,
col=GlobalInvocationId.x。输出 C 数组字面量到 stdout。
许可: 本项目自有代码 (GPL-3.0-or-later), SPIR-V 规范为 Khronos 公开规范。
"""
import struct, sys

# opcodes (SPIR-V spec)
OpSource=3; OpName=5; OpMemoryModel=14; OpEntryPoint=15; OpExecutionMode=16
OpCapability=17; OpTypeVoid=19; OpTypeBool=20; OpTypeInt=21; OpTypeFloat=22
OpTypeVector=23; OpTypeRuntimeArray=29; OpTypeStruct=30; OpTypePointer=32
OpTypeFunction=33; OpConstant=43; OpFunction=54; OpFunctionEnd=56
OpVariable=59; OpLoad=61; OpStore=62; OpAccessChain=65; OpDecorate=71
OpMemberDecorate=72; OpVectorExtractDynamic=77; OpCompositeExtract=81
OpIAdd=128; OpIMul=132; OpFAdd=129; OpFMul=133; OpLoopMerge=246
OpSelectionMerge=247; OpLabel=248; OpBranch=249; OpBranchConditional=250
OpReturn=253; OpSLessThan=177
# enums
CapShader=1; AddrLogical=0; MemGLSL450=1; ExecGLCompute=5; ModeLocalSize=17
DecBlock=2; DecArrayStride=6; DecBuiltIn=11; DecBinding=33; DecDescriptorSet=34
DecNonWritable=24; DecRestrict=19; BuiltInGlobalInvocationId=28
StorageUniformConstant=0; StorageInput=1; StorageFunction=7; StorageStorageBuffer=2  # Vulkan1.0 Uniform+BufferBlock
FuncNone=0

words=[]; next_id=1
def nid():
    global next_id; i=next_id; next_id+=1; return i
def emit(op,*ops): words.append(((len(ops)+1)<<16)|op); words.extend(ops)
def emit_str(op,s,*pre):
    b=s.encode()+b'\0'; b+=b'\0'*((-len(b))%4)
    ws=list(struct.unpack('<%dI'%(len(b)//4),b)); emit(op,*(pre+tuple(ws)))

# ids
void=nid(); boolt=nid(); i32=nid(); f32=nid(); v3u=nid()
arr=nid(); blk=nid(); ptr_blk=nid(); ptr_f32=nid(); ptr_in_v3=nid()
ptr_func_i32=nid(); ptr_func_f32=nid(); fnty=nid()
c0=nid(); c16=nid(); c1=nid(); cf0=nid()
varA=nid(); varB=nid(); varC=nid(); gid=nid(); main=nid()

header_pos=0
emit(OpCapability,CapShader)
emit(OpMemoryModel,AddrLogical,MemGLSL450)
emit(OpEntryPoint,ExecGLCompute,main,0x6e69616d,0,gid)
# entry point operand order is model, id, name... fix: rebuild that instr
# (emit_str put name after pre; we passed pre=(model,main) correct order)
emit(OpExecutionMode,main,ModeLocalSize,16,16,1)
emit_str(OpName,'main',main)
# decorations
emit(OpDecorate,arr,DecArrayStride,4)
emit(OpDecorate,blk,3)
emit(72,blk,0,35,0)  # MemberDecorate Offset
# A/B 只读性由 descriptor 绑定约定, 不用 NonWritable (三块共用类型, C 需可写)
emit(OpDecorate,varA,DecDescriptorSet,0); emit(OpDecorate,varA,DecBinding,0)
emit(OpDecorate,varB,DecDescriptorSet,0); emit(OpDecorate,varB,DecBinding,1)
emit(OpDecorate,varC,DecDescriptorSet,0); emit(OpDecorate,varC,DecBinding,2)
emit(OpDecorate,gid,DecBuiltIn,BuiltInGlobalInvocationId)
# types
emit(OpTypeVoid,void); emit(OpTypeBool,boolt)
emit(OpTypeInt,i32,32,1); emit(OpTypeFloat,f32,32)
emit(OpTypeVector,v3u,i32,3)
emit(OpTypeRuntimeArray,arr,f32)
emit(OpTypeStruct,blk,arr)
emit(OpTypePointer,ptr_blk,StorageStorageBuffer,blk)
emit(OpTypePointer,ptr_f32,StorageStorageBuffer,f32)
emit(OpTypePointer,ptr_in_v3,StorageInput,v3u)
emit(OpTypePointer,ptr_func_i32,StorageFunction,i32)
emit(OpTypePointer,ptr_func_f32,StorageFunction,f32)
emit(OpTypeFunction,fnty,void)
emit(OpConstant,i32,c0,0); emit(OpConstant,i32,c16,16); emit(OpConstant,i32,c1,1)
emit(OpConstant,f32,cf0,0)
emit(OpVariable,ptr_blk,varA,StorageStorageBuffer)
emit(OpVariable,ptr_blk,varB,StorageStorageBuffer)
emit(OpVariable,ptr_blk,varC,StorageStorageBuffer)
emit(OpVariable,ptr_in_v3,gid,StorageInput)
# function
emit(OpFunction,void,main,FuncNone,fnty)
entry=nid(); emit(OpLabel,entry)
kvar=nid(); emit(OpVariable,ptr_func_i32,kvar,StorageFunction)
acc=nid(); emit(OpVariable,ptr_func_f32,acc,StorageFunction)
gidv=nid(); emit(OpLoad,v3u,gidv,gid)
col=nid(); emit(OpCompositeExtract,i32,col,gidv,0)
row=nid(); emit(OpCompositeExtract,i32,row,gidv,1)
emit(OpStore,kvar,c0); emit(OpStore,acc,cf0)
row16=nid(); emit(OpIMul,i32,row16,row,c16)
loop=nid(); body=nid(); cont=nid(); merge=nid()
emit(OpBranch,loop)
emit(OpLabel,loop)
emit(OpLoopMerge,merge,cont,0)
emit(OpBranch,body)
emit(OpLabel,body)
kv=nid(); emit(OpLoad,i32,kv,kvar)
cond=nid(); emit(OpSLessThan,boolt,cond,kv,c16)
emit(OpBranchConditional,cond,cont,merge)
emit(OpLabel,cont)
kv2=nid(); emit(OpLoad,i32,kv2,kvar)
ai=nid(); emit(OpIAdd,i32,ai,row16,kv2)
ap=nid(); emit(OpAccessChain,ptr_f32,ap,varA,c0,ai)
av=nid(); emit(OpLoad,f32,av,ap)
k16=nid(); emit(OpIMul,i32,k16,kv2,c16)
bi=nid(); emit(OpIAdd,i32,bi,k16,col)
bp=nid(); emit(OpAccessChain,ptr_f32,bp,varB,c0,bi)
bv=nid(); emit(OpLoad,f32,bv,bp)
prod=nid(); emit(OpFMul,f32,prod,av,bv)
accv=nid(); emit(OpLoad,f32,accv,acc)
accn=nid(); emit(OpFAdd,f32,accn,accv,prod)
emit(OpStore,acc,accn)
kn=nid(); emit(OpIAdd,i32,kn,kv2,c1)
emit(OpStore,kvar,kn)
emit(OpBranch,loop)
emit(OpLabel,merge)
ci=nid(); emit(OpIAdd,i32,ci,row16,col)
cp=nid(); emit(OpAccessChain,ptr_f32,cp,varC,c0,ci)
accf=nid(); emit(OpLoad,f32,accf,acc)
emit(OpStore,cp,accf)
emit(OpReturn)
emit(OpFunctionEnd)

bound=next_id
header=[0x07230203,0x00010000,0,bound,0]
allw=header+words
print("/* matmul16 SPIR-V, %d words, gen: tools/gen_gpu_spirv.py */"%len(allw))
print("static const uint32_t uk_gpu_matmul16_spv[] = {")
for i in range(0,len(allw),6):
    print("    "+", ".join("0x%08xu"%w for w in allw[i:i+6])+",")
print("};")
