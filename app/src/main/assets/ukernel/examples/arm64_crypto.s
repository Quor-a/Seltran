; arm64_crypto.s — AdvSIMD crypto 扩展端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_crypto.s
;
; 编码按 Arm DDI 0602 各指令页位图、LLVM MC neon-crypto.s /
; armv8.2a-crypto.s 的 31 个原文锚点; 语义按官方 Operation 伪代码
; 与 QEMU target/arm/tcg/crypto_helper.c 开源实现。
; 参考模型 tools/crypto_model.py 先用 FIPS-197 (AES-128)、FIPS 180-4
; (SHA-1/SHA-256 "abc") 标准测试向量自校验轮函数, 再生成这里的断言期望值,
; 因此 31 条指令的 S-box/ShiftRows/MixColumns、SHA-1/256/512、SHA3 位运算、
; SM3/SM4 轮函数与标准算法对齐。
; 任一断言失败打印 crypto=FAIL 并 exit(1); 全过打印 crypto=OK。
.str ok_s "crypto=OK\n"
.str fail_s "crypto=FAIL\n"
_start:
    ; [0] aese v0.16b, v1.16b
    movi v0.16b, #0
    mov x3, #3713788262108130017
    ins v0.d[0], x3
    mov x3, #16683845881694542569
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #14231938528207266748
    ins v1.d[0], x3
    mov x3, #16820792653171782690
    ins v1.d[1], x3
    aese v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #17047502048607694668
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #11326554206412424735
    cmp x5, x10
    b.ne .Lfail
    ; [1] aesd v0.16b, v1.16b
    movi v0.16b, #0
    mov x3, #3920615795094945750
    ins v0.d[0], x3
    mov x3, #4137025350667329598
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #4193125842912001779
    ins v1.d[0], x3
    mov x3, #14598749657715950196
    ins v1.d[1], x3
    aesd v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #13265314384891996866
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1467773365782746460
    cmp x5, x10
    b.ne .Lfail
    ; [2] aesmc v0.16b, v1.16b
    movi v0.16b, #0
    mov x3, #7246846016177872219
    ins v0.d[0], x3
    mov x3, #3426328511765956650
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #10234618903178106918
    ins v1.d[0], x3
    mov x3, #3864150347077296431
    ins v1.d[1], x3
    aesmc v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #4726652256852049301
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4501623070912825572
    cmp x5, x10
    b.ne .Lfail
    ; [3] aesimc v0.16b, v1.16b
    movi v0.16b, #0
    mov x3, #11777268345688652623
    ins v0.d[0], x3
    mov x3, #12888006185954284664
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #16858168159996236314
    ins v1.d[0], x3
    mov x3, #17759529310977389058
    ins v1.d[1], x3
    aesimc v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #6868811155318241474
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #5396588832280228090
    cmp x5, x10
    b.ne .Lfail
    ; [4] sha1h s0, s1
    movi v0.16b, #0
    mov x3, #619095236115526068
    ins v0.d[0], x3
    mov x3, #15682313746570896792
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #14114490099221157001
    ins v1.d[0], x3
    mov x3, #10214186982723794964
    ins v1.d[1], x3
    sha1h s0, s1
    umov x5, v0.d[0]
    mov x10, #1769346338
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; [5] sha1su1 v0.4s, v1.4s
    movi v0.16b, #0
    mov x3, #6306355866125760225
    ins v0.d[0], x3
    mov x3, #10451591180752840051
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #1808145485237770116
    ins v1.d[0], x3
    mov x3, #16876359073274141341
    ins v1.d[1], x3
    sha1su1 v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #10371067862896822456
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16774102021751469236
    cmp x5, x10
    b.ne .Lfail
    ; [6] sha256su0 v0.4s, v1.4s
    movi v0.16b, #0
    mov x3, #5929649677535179949
    ins v0.d[0], x3
    mov x3, #7481622810836562822
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #16023267474972033520
    ins v1.d[0], x3
    mov x3, #7984281807304473909
    ins v1.d[1], x3
    sha256su0 v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #1476987402148806634
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10175142674618001250
    cmp x5, x10
    b.ne .Lfail
    ; [7] sha1c q0, s1, v2.4s
    movi v0.16b, #0
    mov x3, #11594970874776543770
    ins v0.d[0], x3
    mov x3, #6057004479098288819
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #1180122774933560111
    ins v1.d[0], x3
    mov x3, #10561316740457952858
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9883015850198127040
    ins v2.d[0], x3
    mov x3, #16778064659408340564
    ins v2.d[1], x3
    sha1c q0, s1, v2.4s
    umov x5, v0.d[0]
    mov x10, #1689521462058812594
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17910484289520043497
    cmp x5, x10
    b.ne .Lfail
    ; [8] sha1p q0, s1, v2.4s
    movi v0.16b, #0
    mov x3, #10010793603967383687
    ins v0.d[0], x3
    mov x3, #6474196117558352721
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #10238572953589042650
    ins v1.d[0], x3
    mov x3, #5988417113171951253
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #8989622465009577165
    ins v2.d[0], x3
    mov x3, #1619176421208850312
    ins v2.d[1], x3
    sha1p q0, s1, v2.4s
    umov x5, v0.d[0]
    mov x10, #5149935908879329183
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9351664031335800066
    cmp x5, x10
    b.ne .Lfail
    ; [9] sha1m q0, s1, v2.4s
    movi v0.16b, #0
    mov x3, #18306276962348001587
    ins v0.d[0], x3
    mov x3, #7949055269992426685
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #12284891255566388310
    ins v1.d[0], x3
    mov x3, #640518824201462097
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #3781985810723007078
    ins v2.d[0], x3
    mov x3, #10867552146022106108
    ins v2.d[1], x3
    sha1m q0, s1, v2.4s
    umov x5, v0.d[0]
    mov x10, #1397117076224162609
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6590090832004297607
    cmp x5, x10
    b.ne .Lfail
    ; [10] sha1su0 v0.4s, v1.4s, v2.4s
    movi v0.16b, #0
    mov x3, #14795321753939176416
    ins v0.d[0], x3
    mov x3, #4386357952006953514
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #5507421148517124813
    ins v1.d[0], x3
    mov x3, #16494359162162688970
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17613686538462584858
    ins v2.d[0], x3
    mov x3, #11512035493943352627
    ins v2.d[1], x3
    sha1su0 v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #431379624272237008
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17254350387027987924
    cmp x5, x10
    b.ne .Lfail
    ; [11] sha256h q0, q1, v2.4s
    movi v0.16b, #0
    mov x3, #242627658617941301
    ins v0.d[0], x3
    mov x3, #12190666006674778345
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #7437633753166233712
    ins v1.d[0], x3
    mov x3, #11866247978088599333
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #10883445723604059791
    ins v2.d[0], x3
    mov x3, #15854044867344839292
    ins v2.d[1], x3
    sha256h q0, q1, v2.4s
    umov x5, v0.d[0]
    mov x10, #539938405411057890
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4758157716459860277
    cmp x5, x10
    b.ne .Lfail
    ; [12] sha256h2 q0, q1, v2.4s
    movi v0.16b, #0
    mov x3, #6643048734462928713
    ins v0.d[0], x3
    mov x3, #4858677369131355200
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #2069759656490182180
    ins v1.d[0], x3
    mov x3, #4447566000405697020
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #3254219072533718016
    ins v2.d[0], x3
    mov x3, #7338172442957019913
    ins v2.d[1], x3
    sha256h2 q0, q1, v2.4s
    umov x5, v0.d[0]
    mov x10, #14797552365392590707
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3893205669309612600
    cmp x5, x10
    b.ne .Lfail
    ; [13] sha256su1 v0.4s, v1.4s, v2.4s
    movi v0.16b, #0
    mov x3, #5262305941827879006
    ins v0.d[0], x3
    mov x3, #18299370981083704521
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #12257706196723385707
    ins v1.d[0], x3
    mov x3, #4327578711852142861
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #6449799544987153332
    ins v2.d[0], x3
    mov x3, #16842405691894070135
    ins v2.d[1], x3
    sha256su1 v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #15219896601576094672
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9789663049953337747
    cmp x5, x10
    b.ne .Lfail
    ; [14] sha512h q0, q1, v2.2d
    movi v0.16b, #0
    mov x3, #14238137905791918803
    ins v0.d[0], x3
    mov x3, #17449974411093849110
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #4251882300027360158
    ins v1.d[0], x3
    mov x3, #15423863295417712447
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #16807863656565508457
    ins v2.d[0], x3
    mov x3, #6951379423610915950
    ins v2.d[1], x3
    sha512h q0, q1, v2.2d
    umov x5, v0.d[0]
    mov x10, #2169824562310573063
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #14577890111140411145
    cmp x5, x10
    b.ne .Lfail
    ; [15] sha512h2 q0, q1, v2.2d
    movi v0.16b, #0
    mov x3, #5470419829842670823
    ins v0.d[0], x3
    mov x3, #11910674826727152339
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #14936186660508608898
    ins v1.d[0], x3
    mov x3, #8014586907795888224
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #6877389496379023197
    ins v2.d[0], x3
    mov x3, #11724958704805147981
    ins v2.d[1], x3
    sha512h2 q0, q1, v2.2d
    umov x5, v0.d[0]
    mov x10, #2839294231712340686
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3986867256180082568
    cmp x5, x10
    b.ne .Lfail
    ; [16] sha512su0 v0.2d, v1.2d
    movi v0.16b, #0
    mov x3, #3528861992961052220
    ins v0.d[0], x3
    mov x3, #8017968643511616482
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #872025371400421233
    ins v1.d[0], x3
    mov x3, #8206846884847674930
    ins v1.d[1], x3
    sha512su0 v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #435742905777150769
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7376532427075030747
    cmp x5, x10
    b.ne .Lfail
    ; [17] sha512su1 v0.2d, v1.2d, v2.2d
    movi v0.16b, #0
    mov x3, #2047061297215085448
    ins v0.d[0], x3
    mov x3, #13174692417666064878
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #12177140505575938620
    ins v1.d[0], x3
    mov x3, #7248449223315609947
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #8688896261579610307
    ins v2.d[0], x3
    mov x3, #11545751401349284738
    ins v2.d[1], x3
    sha512su1 v0.2d, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #5983328042252880545
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6130819768828844587
    cmp x5, x10
    b.ne .Lfail
    ; [18] eor3 v0.16b, v1.16b, v2.16b, v3.16b
    movi v0.16b, #0
    mov x3, #9698968011635128581
    ins v0.d[0], x3
    mov x3, #16123058104309918949
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #7440503784543501416
    ins v1.d[0], x3
    mov x3, #6986627884340140823
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #621945566197289663
    ins v2.d[0], x3
    mov x3, #3722906799075617896
    ins v2.d[1], x3
    movi v3.16b, #0
    mov x3, #5019365952481605489
    ins v3.d[0], x3
    mov x3, #4819814379086795983
    ins v3.d[1], x3
    eor3 v0.16b, v1.16b, v2.16b, v3.16b
    umov x5, v0.d[0]
    mov x10, #3046751437752146342
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1278031278283613104
    cmp x5, x10
    b.ne .Lfail
    ; [19] rax1 v0.2d, v1.2d, v2.2d
    movi v0.16b, #0
    mov x3, #16267256155000217490
    ins v0.d[0], x3
    mov x3, #8969506583900984836
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #16458567062930732759
    ins v1.d[0], x3
    mov x3, #3236351667079465641
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #571107953268593768
    ins v2.d[0], x3
    mov x3, #1790071610052724419
    ins v2.d[1], x3
    rax1 v0.2d, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #16983466558667693575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2109635141854512943
    cmp x5, x10
    b.ne .Lfail
    ; [20] xar v0.2d, v1.2d, v2.2d, #63
    movi v0.16b, #0
    mov x3, #15960514810134566382
    ins v0.d[0], x3
    mov x3, #3949453899341826466
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #14372094770205044802
    ins v1.d[0], x3
    mov x3, #3578292244514437572
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #1462142999201715877
    ins v2.d[0], x3
    mov x3, #9218476186425501270
    ins v2.d[1], x3
    xar v0.2d, v1.2d, v2.2d, #63
    umov x5, v0.d[0]
    mov x10, #11993867041784745423
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #11280529512069512996
    cmp x5, x10
    b.ne .Lfail
    ; [21] bcax v0.16b, v1.16b, v2.16b, v3.16b
    movi v0.16b, #0
    mov x3, #16522005647820165819
    ins v0.d[0], x3
    mov x3, #10327694293163390358
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #7121604699907240910
    ins v1.d[0], x3
    mov x3, #6978622061652124122
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #15255611628799557905
    ins v2.d[0], x3
    mov x3, #7052708369946474382
    ins v2.d[1], x3
    movi v3.16b, #0
    mov x3, #4795095579201648811
    ins v3.d[0], x3
    mov x3, #6413525254779899866
    ins v3.d[1], x3
    bcax v0.16b, v1.16b, v2.16b, v3.16b
    umov x5, v0.d[0]
    mov x10, #17573402326685430494
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4627742230355562974
    cmp x5, x10
    b.ne .Lfail
    ; [22] sm3ss1 v0.4s, v1.4s, v2.4s, v3.4s
    movi v0.16b, #0
    mov x3, #4140396703338205304
    ins v0.d[0], x3
    mov x3, #448146507252278625
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #10463314929443743013
    ins v1.d[0], x3
    mov x3, #15795701101091177428
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #10014109058607258498
    ins v2.d[0], x3
    mov x3, #169656545115067667
    ins v2.d[1], x3
    movi v3.16b, #0
    mov x3, #16403320366832430815
    ins v3.d[0], x3
    mov x3, #1176749269632066446
    ins v3.d[1], x3
    sm3ss1 v0.4s, v1.4s, v2.4s, v3.4s
    umov x5, v0.d[0]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3128122907578859520
    cmp x5, x10
    b.ne .Lfail
    ; [23] sm3tt1a v0.4s, v1.4s, v2.s[1]
    movi v0.16b, #0
    mov x3, #15637001836504385100
    ins v0.d[0], x3
    mov x3, #14032423716442630710
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #10285566898779013112
    ins v1.d[0], x3
    mov x3, #11259158504775728257
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #15443606108681342263
    ins v2.d[0], x3
    mov x3, #10269629678581569213
    ins v2.d[1], x3
    sm3tt1a v0.4s, v1.4s, v2.s[1]
    umov x5, v0.d[0]
    mov x10, #12165469271555689042
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9648285751854313221
    cmp x5, x10
    b.ne .Lfail
    ; [24] sm3tt1b v0.4s, v1.4s, v2.s[3]
    movi v0.16b, #0
    mov x3, #335355130065951953
    ins v0.d[0], x3
    mov x3, #323265304708466648
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #2969956289005169036
    ins v1.d[0], x3
    mov x3, #8183795955652565881
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #3182972886878818171
    ins v2.d[0], x3
    mov x3, #839531017329050218
    ins v2.d[1], x3
    sm3tt1b v0.4s, v1.4s, v2.s[3]
    umov x5, v0.d[0]
    mov x10, #13154928672410921910
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10333954303688734740
    cmp x5, x10
    b.ne .Lfail
    ; [25] sm3tt2a v0.4s, v1.4s, v2.s[1]
    movi v0.16b, #0
    mov x3, #7161746418983568870
    ins v0.d[0], x3
    mov x3, #16797195407658505013
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #3810558164551608451
    ins v1.d[0], x3
    mov x3, #6331571100898143352
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #1073414253731614252
    ins v2.d[0], x3
    mov x3, #10315870447169337392
    ins v2.d[1], x3
    sm3tt2a v0.4s, v1.4s, v2.s[1]
    umov x5, v0.d[0]
    mov x10, #11072876447573189228
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3520285122473205818
    cmp x5, x10
    b.ne .Lfail
    ; [26] sm3tt2b v0.4s, v1.4s, v2.s[3]
    movi v0.16b, #0
    mov x3, #10209246639141222314
    ins v0.d[0], x3
    mov x3, #9607841179327941650
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #17084694681247034902
    ins v1.d[0], x3
    mov x3, #6838135932511948904
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #5799561553842013393
    ins v2.d[0], x3
    mov x3, #15922472922437825940
    ins v2.d[1], x3
    sm3tt2b v0.4s, v1.4s, v2.s[3]
    umov x5, v0.d[0]
    mov x10, #6960103984261400506
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8017847604699588773
    cmp x5, x10
    b.ne .Lfail
    ; [27] sm3partw1 v0.4s, v1.4s, v2.4s
    movi v0.16b, #0
    mov x3, #8079089966000537983
    ins v0.d[0], x3
    mov x3, #16440567830029765712
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #11514017897004803114
    ins v1.d[0], x3
    mov x3, #17145304972513789462
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #2086581862089745093
    ins v2.d[0], x3
    mov x3, #12185992460483892116
    ins v2.d[1], x3
    sm3partw1 v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #8710558447493815353
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16429142064290400389
    cmp x5, x10
    b.ne .Lfail
    ; [28] sm3partw2 v0.4s, v1.4s, v2.4s
    movi v0.16b, #0
    mov x3, #13602317195312307076
    ins v0.d[0], x3
    mov x3, #9221703195333155597
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #4321253317894095609
    ins v1.d[0], x3
    mov x3, #4640552583403353903
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #7752559119411544142
    ins v2.d[0], x3
    mov x3, #15106312089616415459
    ins v2.d[1], x3
    sm3partw2 v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #5508666650876542499
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13994536884849647013
    cmp x5, x10
    b.ne .Lfail
    ; [29] sm4ekey v0.4s, v1.4s, v2.4s
    movi v0.16b, #0
    mov x3, #14101371862083955728
    ins v0.d[0], x3
    mov x3, #11642379691691875852
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #1514221028196950452
    ins v1.d[0], x3
    mov x3, #18120646065786251067
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #5974511651651786619
    ins v2.d[0], x3
    mov x3, #1752680471261493834
    ins v2.d[1], x3
    sm4ekey v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #16672352326920380274
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1383749629166712092
    cmp x5, x10
    b.ne .Lfail
    ; [30] sm4e v0.4s, v1.4s
    movi v0.16b, #0
    mov x3, #10056553943398727325
    ins v0.d[0], x3
    mov x3, #13659548338331952202
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #8792338615860541376
    ins v1.d[0], x3
    mov x3, #11434384205512163862
    ins v1.d[1], x3
    sm4e v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #17663615906714910707
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7198941021952618623
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #11
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
