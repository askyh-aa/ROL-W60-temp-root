/*
 * bktfix.S  --  ROL-W60 临时 root 之后修 sel_netport_hash 桶 255 的小内核模块
 *
 * 干什么: 拿着桶 255 链表头的地址(加载前由用户态写进 g_head), 沿 next 走到尾,
 *         把 head->prev 写回尾部节点. 桶是空的就是写回 head 自己, 等于原状.
 *         这是 exploit 原语永远做不到的那一下: 往 prev 里写一个「任意值」.
 *
 * 为什么能手写: 这个内核 LTO + KCFI 都开了, 但:
 *   - KCFI 只要函数前面 4 字节放对 typeid(int(void) 的 id 从 ko61.ko 里抄的, 那个模块
 *     在本机能加载, 说明 id 对得上), 没有 __cfi_check 这一说
 *   - 不调用任何内核函数, 没有未定义符号, 不需要 __versions
 *   - 纯叶函数不动 x30, 不用管 shadow call stack; 开头 bti c + paciasp 照规矩来
 *   - struct module 的布局 (name @24, init @0x170, exit @0x3d8, size 0x440) 是从
 *     ko61.ko 的 .gnu.linkonce.this_module 节和它的重定位里量出来的
 *   加载方式(2026-11-29 反汇编本机 load_module / __arm64_sys_finit_module 查清):
 *   这个内核把两个「忽略」开关都封了: flags 带 IGNORE_VERMAGIC(bit1) -> load_module 直接
 *   -ENOEXEC; 带 IGNORE_MODVERSIONS(bit2) -> finit_module 直接 -ENOTSUPP.
 *   所以 flags 只能是 0, vermagic 必须「逐字」等于 uname -r + " SMP preempt mod_unload
 *   modversions aarch64". ksud 加载 ko61.ko 是先把它文件里的 vermagic 改成本机版本再加载的.
 *   MODVERSIONS 则靠模块没有 __versions 节绕过(内核里没有这个节就不校验).
 */
	.text
	.p2align 2
	/* KCFI: typeid 在函数地址前面 4 字节 */
	.word	0x36b1c5a6
	.type	bktfix_init, %function
bktfix_init:
	bti	c
	paciasp
	adrp	x1, g_head
	ldr	x0, [x1, :lo12:g_head]	/* x0 = head (list.next 格的地址) */
	cbz	x0, 3f
	ldr	x1, [x0]			/* p = head->next */
	mov	w4, #0
1:	ldr	x2, [x1]			/* n = p->next */
	cmp	x2, x0
	b.eq	2f
	add	w4, w4, #1
	cmp	w4, #64				/* 走不到尾就不碰, 防止在模块里死循环 */
	b.hs	3f
	mov	x1, x2
	b	1b
2:	str	x1, [x0, #8]			/* head->prev = 尾节点 */
	adrp	x1, g_done
	mov	w2, #1
	str	w2, [x1, :lo12:g_done]
3:	mov	w0, #0
	autiasp
	ret
	.size	bktfix_init, . - bktfix_init

	.section	.data, "aw", @progbits
	.p2align	3
	.globl	g_head
g_head:	.quad	0x0				/* 加载前由 kwfix insmod 填成运行时地址 */
	.globl	g_done
g_done:	.quad	0x0				/* init 跑过就写 1 */

	.section	.modinfo, "a", @progbits
	.asciz	"license=GPL"
	.asciz	"name=bktfix"
	.asciz	"vermagic=6.1.157-android14-11-g8ed20bdebf81 SMP preempt mod_unload modversions aarch64"
	.asciz	"depends="
	.asciz	"description=sel_netport_hash bucket 255 repair for ROL-W60 temp root"
	.asciz	"author=lin"

	/* MODVERSIONS: 每条 { u64 crc; char name[56] }. module_layout 这一条必须有, crc 抄本机自带的
	 * /system_dlkm/lib/modules/6lowpan.ko (同内核同构建). 我们不引用任何内核符号, 所以只要这一条 */
	.section	__versions, "a", @progbits
	.p2align	3
	.quad	0xea759d7f
	.asciz	"module_layout"
	.org	0x40, 0

	/* 跟本机模块一样声明 PAC 属性 (抄 6lowpan.ko 的 .note.gnu.property, 32 字节) */
	.section	.note.gnu.property, "a", %note
	.p2align	3
	.long	0x00000004		/* namesz */
	.long	0x00000010		/* descsz */
	.long	0x00000005		/* NT_GNU_PROPERTY_TYPE_0 */
	.asciz	"GNU"
	.long	0xc0000000		/* GNU_PROPERTY_AARCH64_FEATURE_1_AND */
	.long	0x00000001		/* PAC */
	.long	0x00000000
	.long	0x00000000

	.section	.note.GNU-stack, "", @progbits

/* ★ 33 节实测根因: 必须有 SHT_NOTE 类型的节。
 *   没有 NOTE 节 -> mod_sysfs_setup() 在 `if (!mod->notes_attrs) return 0;`
 *   提前返回, mod->notes_attrs (struct module + 0x2f0) 保持 NULL;
 *   MTK mrdump 的模块通知链回调 load_ko_addr_list+0x148 读
 *   `ldr x20,[x26,#0x2f0]; ldr w23,[x20,#8]` 不判空 -> NULL+8 -> panic.
 *   20:42 那次「卡死」和 22:17 空模块那次都是这个, 与 init 内容无关。
 *   汇编里 @progbits 得到 SHT_PROGBITS, 必须写 %note 才是 SHT_NOTE。 */
	.section	.note.Linux, "a", %note
	.p2align	2
	/* 48 字节, 逐字抄本机 6lowpan.ko */
	.byte	0x06,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x00,0x01,0x00,0x00
	.byte	0x4c,0x69,0x6e,0x75, 0x78,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
	.byte	0x06,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x01,0x01,0x00,0x00
	.byte	0x4c,0x69,0x6e,0x75, 0x78,0x00,0x00,0x00, 0x01,0x00,0x00,0x00

	.section	.note.gnu.build-id, "a", %note
	.p2align	2
	.long	4			/* namesz = "GNU\0" */
	.long	20			/* descsz */
	.long	3			/* NT_GNU_BUILD_ID */
	.asciz	"GNU"
	.byte	0x62,0x6b,0x74,0x66,0x69,0x78,0x2d,0x41
	.byte	0x2d,0x32,0x30,0x32,0x36,0x31,0x31,0x32
	.byte	0x39,0x2d,0x32,0x31

	/* 这个内核要求模块必须有 PLT 节 (没有就 "module PLT section(s) missing" -> ENOEXEC).
	 * 照 ko61.ko / 6lowpan.ko 给三个 1 字节的占位 */
	.section	.plt, "ax", @progbits
	.p2align	4
	.byte	0
	.section	.init.plt, "ax", @progbits
	.byte	0
	.section	.text.ftrace_trampoline, "ax", @progbits
	.byte	0

	/* struct module 实例, 布局照 ko61.ko */
	.section	.gnu.linkonce.this_module, "aw", @progbits
	.p2align	6
	.quad	0				/* state(4) + pad(4) */
	.quad	0				/* list.next */
	.quad	0				/* list.prev */
	.asciz	"bktfix"			/* name[56] @ 24 */
	.org	0x170, 0
	.quad	bktfix_init			/* init */
	.org	0x3d8, 0
	.quad	0				/* exit (不打算卸载) */
	.org	0x440, 0
