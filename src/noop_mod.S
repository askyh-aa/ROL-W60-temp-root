/*
 * noop_mod.S -- 30.7-A 空模块实验 (2026-11-29 夜)
 *
 * 目的只有一个: 判断 bktfix.ko 加载时的卡死, 是出在「内核加载框架」还是「我写的 init 代码」。
 * 所以这里的 init 什么都不做, 连一次内存访问都没有, 直接 return 0。
 *
 *   还卡  => 问题在框架 (mkp / vendor hook / set_memory / PLT / ftrace), 与 init 内容无关
 *   不卡  => 问题在 bktfix init 的那几条指令 (读桶链表 / 写 head->prev / 写 g_done)
 *
 * 除了 .text 里的指令, 其余各节与 bktfix.S 逐字一致 (五道坎的应对全部保留):
 *   KCFI typeid / vermagic 逐字 / __versions module_layout crc / PLT 占位 / PAC note /
 *   struct module 布局 (name@24 init@0x170 exit@0x3d8 size 0x440)
 * g_head / g_done 两个符号保留, 只为兼容 `kwfix insmod` 的符号查找, init 不碰它们。
 */
	.text
	.p2align 2
	/* KCFI: typeid 放在函数地址前 4 字节, int(void) 的 id 抄自本机 ko61.ko / 6lowpan.ko */
	.word	0x36b1c5a6
	.type	noop_init, %function
noop_init:
	bti	c
	paciasp
	mov	w0, #0
	autiasp
	ret
	.size	noop_init, . - noop_init

	.section	.data, "aw", @progbits
	.p2align	3
	.globl	g_head
g_head:	.quad	0x0				/* kwfix insmod 会填, 本模块不读 */
	.globl	g_done
g_done:	.quad	0x0				/* 本模块不写; 判活看 /proc/modules 里有没有 noop */

	.section	.modinfo, "a", @progbits
	.asciz	"license=GPL"
	.asciz	"name=noop"
	.asciz	"vermagic=6.1.157-android14-11-g8ed20bdebf81 SMP preempt mod_unload modversions aarch64"
	.asciz	"depends="
	.asciz	"description=empty init module for ROL-W60 load-path diagnosis"
	.asciz	"author=lin"

	/* MODVERSIONS: { u64 crc; char name[56] }, crc 抄本机 6lowpan.ko */
	.section	__versions, "a", @progbits
	.p2align	3
	.quad	0xea759d7f
	.asciz	"module_layout"
	.org	0x40, 0

	/* PAC 属性声明, 抄 6lowpan.ko 的 .note.gnu.property (32 字节) */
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

/* ★ 33 节实测: 必须有 SHT_NOTE 类型的节, 否则 mod_sysfs_setup() 在
 *   `if (!mod->notes_attrs) return 0;` 提前返回, notes_attrs 保持 NULL;
 *   MTK mrdump 的模块通知链回调 load_ko_addr_list 不判空, 读 notes_attrs->notes
 *   -> NULL+8 -> panic. 本机 6lowpan.ko 有 3 个 NOTE 节, 照抄.
 * 注意: 汇编里写 @progbits 得到 SHT_PROGBITS, 必须写 %note 才是 SHT_NOTE. */
	.section	.note.Linux, "a", %note
	.p2align	2
	/* 48 字节, 逐字抄本机 6lowpan.ko 的 .note.Linux */
	.byte	0x06,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x00,0x01,0x00,0x00
	.byte	0x4c,0x69,0x6e,0x75, 0x78,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
	.byte	0x06,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x01,0x01,0x00,0x00
	.byte	0x4c,0x69,0x6e,0x75, 0x78,0x00,0x00,0x00, 0x01,0x00,0x00,0x00

	.section	.note.gnu.build-id, "a", %note
	.p2align	2
	.long	4			/* namesz = "GNU\0" */
	.long	20			/* descsz = 20 (sha1) */
	.long	3			/* NT_GNU_BUILD_ID */
	.asciz	"GNU"
	.byte	0x6e,0x6f,0x6f,0x70,0x6d,0x6f,0x64,0x2d	/* 自造 build-id, 20 字节 */
	.byte	0x41,0x2d,0x32,0x30,0x32,0x36,0x31,0x31
	.byte	0x32,0x39,0x2d,0x31

	/* 本内核要求必须有 PLT 节, 否则 "module PLT section(s) missing" -> ENOEXEC */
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
	.asciz	"noop"				/* name[56] @ 24 */
	.org	0x170, 0
	.quad	noop_init			/* init */
	.org	0x3d8, 0
	.quad	0				/* exit */
	.org	0x440, 0