@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title ROL-W60 FAST ROOT
color 0F

REM ===========================================================================
REM  ROL-W60 (Honor Pad GT / MT8792)  temporary KernelSU root
REM  Zero partition writes. Bootloader stays locked.
REM
REM  RECIPE = routeB+   (the only recipe that survives; see 会话状态快照.md 24)
REM
REM    rol_timer_sig (8e4da2b5)  CVE-2026-98260 UAF. Writes zeros at
REM                              selinux_state-7: enforcing=0, and because the
REM                              write is 8 bytes it also clips 7 bytes off
REM                              sel_netport_hash bucket 255. Unavoidable.
REM    then "magiskpolicy" is NOT the real binary. It is a WRAPPER that runs
REM    before insmod and does three things that the real binary must not do:
REM      1. clear /data/adb/modules       stale module state panics on activation
REM      2. pre-install /data/adb/ksud    worker loses exec() right after insmod
REM      3. SKIP the live policy reload   magiskpolicy --live = list_add panic
REM
REM  DEAD ENDS - measured, do not retry:
REM    * +0 write, mode 0 or 3  -> clobbers selinux policycap, panics in <1s
REM    * -7 bucket-255 repair   -> 7 attempts, 7 panics
REM ===========================================================================

REM This tablet is only visible to adb through the libusb backend.
REM Without ADB_LIBUSB the device list is empty and the script looks stuck.
set "ADB_LIBUSB=1"
set "MSYS_NO_PATHCONV=1"
set "SERIAL=YOUR_SERIAL"

set "DRYRUN="
set "AUTO="
set "NORB="
if /i "%~1"=="check" set "DRYRUN=1"
REM auto = 被别的脚本调用: 不 pause, 不 choice, 直接返回 errorlevel
if /i "%~1"=="auto"  set "AUTO=1"
REM noreboot = 做到模块就绪就停, 软重启由你自己来
if /i "%~1"=="noreboot" set "NORB=1"
if /i "%~2"=="noreboot" set "NORB=1"

set "STG=%TEMP%\rolfast"
set "W2=/data/local/tmp/work2"
set "FN=/data/local/tmp/ksu_fne"
set "TMP1=%TEMP%\rf1.txt"
set "TMP2=%TEMP%\rf2.txt"
set "LOGDIR=%~dp0_root_logs"
set "RPT=%LOGDIR%\root_%RANDOM%.log"

REM ---------- locate adb ----------
set "ADB="
if exist "D:\tools\platform-tools\adb.exe" set "ADB=D:\tools\platform-tools\adb.exe"
if not defined ADB if exist "C:\platform-tools\adb.exe" set "ADB=C:\platform-tools\adb.exe"
if not defined ADB if exist "%~dp0adb.exe" set "ADB=%~dp0adb.exe"
if not defined ADB for %%p in (adb.exe) do if not defined ADB set "ADB=%%~$PATH:p"
if not defined ADB (
    echo.
    echo   [X] 找不到 adb.exe
    echo       预期位置 D:\tools\platform-tools\adb.exe 或 PATH
    goto :FAIL
)
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1

cls
echo ============================================================
echo   ROL-W60  快速临时 ROOT   routeB+
echo ============================================================
if defined DRYRUN echo   *** CHECK 模式: 只做到推送就停, 不触发 exploit ***
echo   adb    : %ADB%
echo   设备   : %SERIAL%
echo   日志   : %LOGDIR%
echo ============================================================
echo.

REM ===========================================================================
REM [1/7] staging
REM ===========================================================================
echo [1/7] 本地准备 ...
if exist "%STG%" rd /s /q "%STG%" >nul 2>&1
mkdir "%STG%" >nul 2>&1

copy /y "_backup_success\rol_timer_sig"  "%STG%\rol_timer_sig"   >nul 2>&1
copy /y "_backup_success\ksu_run.sh"     "%STG%\ksu_run.sh"      >nul 2>&1
copy /y "_s12_launch2.sh"                 "%STG%\launch_s12.sh"   >nul 2>&1
copy /y "_routeB_plus.sh"                 "%STG%\routeB_plus.sh"  >nul 2>&1
copy /y "_backup_success\magiskpolicy"   "%STG%\magiskpolicy.real" >nul 2>&1
copy /y "_backup_success\ksud"           "%STG%\ksud"            >nul 2>&1
copy /y "_backup_success\ksu_rules"      "%STG%\ksu_rules"       >nul 2>&1
copy /y "_backup_success\ko61.ko"        "%STG%\ko61.ko"         >nul 2>&1
copy /y "_mod_inject.sh"                  "%STG%\mod_inject.sh"   >nul 2>&1
copy /y "_mods_sepolicy.rule"             "%STG%\mods_sepolicy.rule" >nul 2>&1

set "MISS="
for %%f in (rol_timer_sig ksu_run.sh launch_s12.sh routeB_plus.sh magiskpolicy.real ksud ksu_rules ko61.ko mod_inject.sh mods_sepolicy.rule) do (
    if not exist "%STG%\%%f" set "MISS=!MISS! %%f"
)
if defined MISS (
    echo   [X] 本地缺文件:!MISS!
    echo       请在本项目目录下运行
    goto :FAIL
)
echo       10 个文件就绪

REM ===========================================================================
REM [2/7] adb server
REM ===========================================================================
echo [2/7] 连接设备 ...
call :DEVLIST
findstr /C:"%SERIAL%" "%TMP1%" | findstr /C:"device" >nul 2>&1
if errorlevel 1 (
    REM adb server on Windows inherits the caller stdout pipe (AOSP 267aa8b),
    REM which makes every later call stall exactly 5100 ms. Spawn detached.
    taskkill /F /IM adb.exe >nul 2>&1
    powershell -NoProfile -Command "Start-Process -FilePath '%ADB%' -ArgumentList 'start-server' -WindowStyle Hidden" >nul 2>&1
    ping -n 3 127.0.0.1 >nul
    set "GOT="
    for /l %%i in (1,1,15) do (
        if not defined GOT (
            ping -n 2 127.0.0.1 >nul
            call :DEVLIST
            findstr /C:"%SERIAL%" "%TMP1%" | findstr /C:"device" >nul 2>&1
            if not errorlevel 1 set "GOT=1"
        )
    )
    if not defined GOT (
        call :DIAGDEV
        goto :FAIL
    )
)
echo       在线

REM ===========================================================================
REM [3/7] state
REM ===========================================================================
echo [3/7] 读状态 ...
"%ADB%" -s %SERIAL% shell "echo UP=$(cut -d' ' -f1 /proc/uptime); echo SEL=$(getenforce); echo MOD=$(grep -c kernelsu /proc/modules 2>/dev/null); echo BID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); echo ATB=$(cat %W2%/attempt.bid 2>/dev/null); echo SUV=$(su -c 'id -u' 2>/dev/null || echo none)" >"%TMP1%" 2>nul

set "UPN="
set "SELN="
set "MODN="
set "BIDN="
set "ATBN="
set "SUV="
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"UP=" "%TMP1%"')   do set "UPN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"SEL=" "%TMP1%"')  do set "SELN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"MOD=" "%TMP1%"')  do set "MODN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"BID=" "%TMP1%"')  do set "BIDN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"ATB=" "%TMP1%"')  do set "ATBN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"SUV=" "%TMP1%"')  do set "SUV=%%v"

set "UPINT=0"
for /f "tokens=1 delims=." %%u in ("!UPN!") do set "UPINT=%%u"
if not defined SELN set "SELN=?"
if not defined MODN set "MODN=?"

echo       SELinux=!SELN!  uptime=!UPINT!s  kernelsu=!MODN!

if "!SUV!"=="0" (
    echo.
    echo   [OK] 本 boot 已经是 ROOT, 跳过 exploit, 直接做修桶+模块
    "%ADB%" -s %SERIAL% shell "su -c id"
    goto :STEP7
)

if defined BIDN if "!ATBN!"=="!BIDN!" (
    echo.
    echo   [X] 本 boot 已经试过一次且失败了, boot_id 匹配
    echo       同一个 boot 内重试两次必崩. 必须先重启平板.
    echo.
    echo       重启后再运行本脚本.
    goto :FAIL
)

if not "!SELN!"=="Enforcing" (
    echo.
    echo   [警告] SELinux 是 !SELN!, 期望 Enforcing
    echo       已经被别的操作改过了, 建议先重启平板
    if defined AUTO goto :FAIL
    choice /C YN /T 15 /D N /M "      仍然继续"
    if errorlevel 2 goto :ABORT
)

if !UPINT! GTR 3600 (
    echo.
    echo   [警告] uptime !UPINT!s 已超过 1 小时
    echo       命中率最高的时候是刚开机的前几分钟
    if not defined AUTO (
        choice /C YN /T 15 /D Y /M "      仍然继续"
        if errorlevel 2 goto :ABORT
    )
)

REM ===========================================================================
REM [4/7] push the whole staging dir in ONE transfer
REM ===========================================================================
echo [4/7] 推送 ...
"%ADB%" -s %SERIAL% shell "mkdir -p %W2% %FN%; rm -rf %W2%/rolfast; rm -f /data/local/tmp/ko61.ko 2>/dev/null" >nul 2>&1
"%ADB%" -s %SERIAL% push "%STG%" "%W2%/" >"%TMP1%" 2>&1
if errorlevel 1 (
    echo   [X] 推送失败:
    type "%TMP1%"
    goto :FAIL
)

REM ko61.ko lives at a fixed path (/data/local/tmp/ko61.ko) because ksu_run.sh
REM hardcodes it, and ksu_run.sh is inside the signed exploit binary.
"%ADB%" -s %SERIAL% push "%STG%\ko61.ko" "/data/local/tmp/ko61.ko" >nul 2>&1
if errorlevel 1 (
    echo   [X] ko61.ko 推不进去, /data/local/tmp 可能有 root 残留
    echo       先重启平板再试
    goto :FAIL
)
echo       完成

REM ===========================================================================
REM [5/7] arrange on device, one shell call
REM ===========================================================================
echo [5/7] 布置 ...
"%ADB%" -s %SERIAL% shell "cd %W2%/rolfast && cp -f rol_timer_sig %W2%/rol_timer_sig && cp -f ksu_run.sh %W2%/ksu_run.sh && cp -f launch_s12.sh %W2%/launch_s12.sh && cp -f ksud %FN%/ksud && cp -f magiskpolicy.real %FN%/magiskpolicy.real && cp -f routeB_plus.sh %FN%/magiskpolicy && cp -f ksu_rules %FN%/ksu_rules && cp -f mod_inject.sh %W2%/mod_inject.sh && cp -f mods_sepolicy.rule %W2%/mods_sepolicy.rule && chmod 755 %W2%/rol_timer_sig %W2%/ksu_run.sh %W2%/launch_s12.sh %W2%/mod_inject.sh %FN%/ksud %FN%/magiskpolicy %FN%/magiskpolicy.real /data/local/tmp/ko61.ko && chmod 644 %W2%/mods_sepolicy.rule && rm -f %W2%/go.flag %W2%/ksu_result.log %W2%/worker_started %W2%/fake.log %W2%/worker_fail.log %W2%/report.txt %W2%/diag.txt && cd %W2% && rm -rf rolfast && sync && echo SETUP_OK" >"%TMP1%" 2>&1

findstr /C:"SETUP_OK" "%TMP1%" >nul 2>&1
if errorlevel 1 (
    echo   [X] 布置失败:
    type "%TMP1%"
    goto :FAIL
)

"%ADB%" -s %SERIAL% shell "md5sum %W2%/rol_timer_sig %W2%/ksu_run.sh %FN%/ksud /data/local/tmp/ko61.ko %FN%/magiskpolicy 2>/dev/null" >"%TMP1%" 2>nul
call :CHKMD5 "%TMP1%" "8e4da2b5c6cdfe4ed38daa3109566d1a" "rol_timer_sig(-7)"
call :CHKMD5 "%TMP1%" "9ed21e0562193093c842e8fabf49c5cd" "ksu_run.sh"
call :CHKMD5 "%TMP1%" "de059ed8ffd896129a0a4bae338c946a" "ksud"
call :CHKMD5 "%TMP1%" "1dea796fb0fc5a18f1be134a0e580517" "ko61.ko"
call :CHKMD5 "%TMP1%" "fa698960402092581e2358767c8644c1" "magiskpolicy(wrapper)"

if defined DRYRUN (
    echo.
    echo ============================================================
    echo   CHECK 通过: 全部材料已在设备上就位, exploit 未触发
    echo   去掉 check 参数再运行即可真正拿 root
    echo ============================================================
    goto :DONE
)

REM ===========================================================================
REM [6/7] launch
REM ===========================================================================
echo [6/7] 触发 exploit ...
echo       USB 会断开, 这是正常的, 别拔线
echo.

REM mark this boot as attempted BEFORE pulling the trigger, so a second run on
REM the same boot is refused instead of burning the only window
"%ADB%" -s %SERIAL% shell "cat /proc/sys/kernel/random/boot_id > %W2%/attempt.bid; sync" >nul 2>&1

"%ADB%" -s %SERIAL% shell "sh %W2%/launch_s12.sh"

REM ===========================================================================
REM [7/7] poll
REM ===========================================================================
echo [7/7] 等待 root ...
set "OK="
set "N=0"
set "EMPTY=0"
for /l %%i in (1,1,90) do (
    if not defined OK (
        ping -n 3 127.0.0.1 >nul
        set /a N+=2
        set "V="
        "%ADB%" -s %SERIAL% shell "su -c 'id -u' 2>/dev/null" >"%TMP1%" 2>nul
        for /f "usebackq delims=" %%v in ("%TMP1%") do if not defined V set "V=%%v"
        if "!V!"=="0" (
            set "OK=1"
        ) else (
            if "!V!"=="" (
                set /a EMPTY+=1
            ) else (
                set "EMPTY=0"
            )
            if !EMPTY! GEQ 3 (
                set "EMPTY=0"
                "%ADB%" kill-server  >nul 2>&1
                "%ADB%" start-server >nul 2>&1
            )
            echo       ... !N!s
        )
    )
)

if not defined OK goto :FAILEDROOT

echo.
echo ============================================================
echo    [OK] ROOT 成功      约 !N! 秒
echo ============================================================
"%ADB%" -s %SERIAL% shell "su -c id"
echo.
"%ADB%" -s %SERIAL% shell "su -c 'grep CapEff /proc/self/status'"
"%ADB%" -s %SERIAL% shell "grep kernelsu /proc/modules"
"%ADB%" -s %SERIAL% shell getenforce

REM su_compat makes "su -c cmd" behave like the standard su. Safe to set now;
REM it fails harmlessly before the module is loaded, which is why it is here.
"%ADB%" -s %SERIAL% shell "su -c '/data/adb/ksud feature set su_compat 1' 2>&1" | findstr /C:"su_compat" >nul 2>&1
echo.
echo   su -c 用法已确认, 直接这样用:
echo     adb shell "su -c '的命令'"

:STEP7
REM ---------------------------------------------------------------
REM 33/34 节配方: 修桶 255 -> 装模块 -> 删 update -> 软重启 -> LSPosed
REM 修桶后不再需要预注入 sepolicy.rule (34 节实测), 也不需要飞行模式.
REM bktfix2.ko 必须带 SHT_NOTE 节, 否则 mrdump 空指针 panic (33.2).
REM ---------------------------------------------------------------
echo.
echo   [7] 修桶 255 + 装 LSPosed ...

REM ---------------------------------------------------------------
REM 风险窗口: 刚拿到 root 时桶 255 还是坏的, 此刻若 WiFi 自动重连,
REM 任何 bind 到 (port & 0xff)==0xff 的端口都会 panic (28.3).
REM 所以修桶前先开飞行模式, 修好后再关. 用 cmd connectivity,
REM 绝不能用 svc wifi disable (16:30 实证会直接崩).
REM ---------------------------------------------------------------
set "WASAIR="
"%ADB%" -s %SERIAL% shell "settings get global airplane_mode_on" >"%TMP2%" 2>nul
for /f "usebackq delims=" %%v in ("%TMP2%") do if not defined WASAIR set "WASAIR=%%v"
echo       临时开飞行模式保护修桶窗口 ...
"%ADB%" -s %SERIAL% shell "cmd connectivity airplane-mode enable" >nul 2>&1
ping -n 4 127.0.0.1 >nul

REM 推送修桶/模块物料 (bktfix2.ko 每次都要覆盖: insmod 会改写它的 g_head)
set "EX=%~dp0"
set "PUSHBAD="
"%ADB%" -s %SERIAL% push "%EX%bktfix2.ko"            "%W2%/bktfix2.ko"    >nul 2>&1
if errorlevel 1 set "PUSHBAD=!PUSHBAD! bktfix2.ko"
"%ADB%" -s %SERIAL% push "%EX%kwfix"                 "%W2%/kwfix"         >nul 2>&1
if errorlevel 1 set "PUSHBAD=!PUSHBAD! kwfix"
"%ADB%" -s %SERIAL% push "%EX%_oneclick\bktfix_go.sh" "%W2%/bktfix_go.sh" >nul 2>&1
if errorlevel 1 set "PUSHBAD=!PUSHBAD! bktfix_go.sh"
"%ADB%" -s %SERIAL% push "%EX%_oneclick\lsp_setup.sh" "%W2%/lsp_setup.sh" >nul 2>&1
if errorlevel 1 set "PUSHBAD=!PUSHBAD! lsp_setup.sh"
"%ADB%" -s %SERIAL% push "%EX%模块\Zygisk-Next-1.5.3-880-22a1bf5-release.zip" "%W2%/zn.zip" >nul 2>&1
if errorlevel 1 set "PUSHBAD=!PUSHBAD! zn.zip"
"%ADB%" -s %SERIAL% push "%EX%模块\LSPosed-v2.2.1-7912-release.zip" "%W2%/lsp.zip" >nul 2>&1
if errorlevel 1 set "PUSHBAD=!PUSHBAD! lsp.zip"
if defined PUSHBAD (
    echo       [警告] 这些没推上去:!PUSHBAD!
    echo       修桶/装模块会跳过, root 本身已拿到
    goto :BOUNDARY
)
"%ADB%" -s %SERIAL% shell "chmod 755 %W2%/kwfix %W2%/bktfix_go.sh %W2%/lsp_setup.sh; chmod 644 %W2%/bktfix2.ko; sync" >nul 2>&1

echo       修桶 ...
"%ADB%" -s %SERIAL% shell "su -c 'sh %W2%/bktfix_go.sh'" >"%TMP1%" 2>&1
type "%TMP1%"
findstr /R /C:"BKT_OK" /C:"BKT_ALREADY" "%TMP1%" >nul 2>&1
if errorlevel 1 (
    echo       [X] 修桶失败, 别联网别装模块
    goto :BOUNDARY
)
echo       桶已健康

REM 桶修好了, 恢复原来的飞行模式状态 (原本没开就关掉, 让 WiFi 回来)
if "!WASAIR!"=="0" (
    echo       桶已修好, 关飞行模式恢复联网 ...
    "%ADB%" -s %SERIAL% shell "cmd connectivity airplane-mode disable" >nul 2>&1
    "%ADB%" -s %SERIAL% shell "cmd wifi set-wifi-enabled enabled" >nul 2>&1
    ping -n 4 127.0.0.1 >nul
) else (
    echo       飞行模式保持原状 ^(原本就是开的^)
)

if defined DRYRUN (
    echo.
    echo   CHECK: 桶已验好, 不装模块不软重启. 去掉 check 参数即走完整流程
    goto :BOUNDARY
)

echo       装模块 + 启用 (post-fs-data 慢, 约 3-4 分钟) ...
"%ADB%" -s %SERIAL% shell "su -c 'sh %W2%/lsp_setup.sh'" >"%TMP1%" 2>&1
type "%TMP1%"
findstr /R /C:"LSP_READY" /C:"LSP_PARTIAL" "%TMP1%" >nul 2>&1
if errorlevel 1 (
    echo       [X] 模块setup失败
    goto :BOUNDARY
)
findstr /C:"LSP_READY" "%TMP1%" >nul 2>&1
if not errorlevel 1 (
    echo       lspd 已在跑, 不用软重启
    goto :FINALCHECK
)
if defined NORB (
    echo       NORB: 模块就绪, 你自己软重启一次 lspd 才会起来
    goto :FINALCHECK
)

echo       软重启 (lspd 靠这步注入; USB 会断, 别拔线) ...
"%ADB%" -s %SERIAL% shell "cat /proc/sys/kernel/random/boot_id" >"%TMP2%" 2>nul
set "BID0="
for /f "usebackq delims=" %%v in ("%TMP2%") do if not defined BID0 set "BID0=%%v"
"%ADB%" -s %SERIAL% shell "su -c 'nohup cat /dev/kmsg > %W2%/kmsg_oneclick.txt 2>&1 &'" >nul 2>&1
"%ADB%" -s %SERIAL% shell "su -c 'setprop ctl.restart zygote'" >nul 2>&1

set "BACK="
for /l %%i in (1,1,40) do (
    if not defined BACK (
        ping -n 3 127.0.0.1 >nul
        call :DEVLIST
        findstr /C:"%SERIAL%" "%TMP1%" | findstr /C:"device" >nul 2>&1
        if not errorlevel 1 set "BACK=1"
    )
)
if not defined BACK (
    taskkill /F /IM adb.exe >nul 2>&1
    powershell -NoProfile -Command "Start-Process -FilePath '%ADB%' -ArgumentList 'start-server' -WindowStyle Hidden" >nul 2>&1
    ping -n 5 127.0.0.1 >nul
    for /l %%i in (1,1,20) do (
        if not defined BACK (
            ping -n 3 127.0.0.1 >nul
            call :DEVLIST
            findstr /C:"%SERIAL%" "%TMP1%" | findstr /C:"device" >nul 2>&1
            if not errorlevel 1 set "BACK=1"
        )
    )
)
if not defined BACK (
    echo       [X] 设备没回来, 长按电源键重启后重跑本脚本
    goto :FAIL
)
REM 软重启后 zygote + LSPosed 注入需要时间, 12 秒太早(36 节实测会误判"没起来")
ping -n 45 127.0.0.1 >nul
"%ADB%" -s %SERIAL% shell "cat /proc/sys/kernel/random/boot_id" >"%TMP2%" 2>nul
set "BID1="
for /f "usebackq delims=" %%v in ("%TMP2%") do if not defined BID1 set "BID1=%%v"
if defined BID0 if defined BID1 (
    if not "!BID0!"=="!BID1!" (
        echo       [X] boot_id 变了 = 内核重启过, 崩了, root 没了
        goto :FAIL
    )
)
echo       内核存活, boot_id 未变

:FINALCHECK
echo.
echo   [验收]
REM lspd 可能稍晚才起, 轮询最多 30 秒而不是查一次就下结论
set "LSPD="
for /l %%i in (1,1,10) do (
    if not defined LSPD (
        "%ADB%" -s %SERIAL% shell "su -c 'pidof lspd'" >"%TMP1%" 2>nul
        for /f "usebackq delims=" %%v in ("%TMP1%") do if not defined LSPD set "LSPD=%%v"
        if not defined LSPD ping -n 4 127.0.0.1 >nul
    )
)
if defined LSPD (
    echo       lspd pid=!LSPD!   打开 LSPosed 管理器应显示已激活
) else (
    echo       [注意] lspd 还没起来. 手动补一步再软重启:
    echo         adb shell "su -c 'cd /data/adb/modules/zygisk_lsposed ^&^& nohup ./lspd ^>/dev/null 2^>^&1 ^&'"
    echo         adb shell "su -c 'setprop ctl.restart zygote'"
)
"%ADB%" -s %SERIAL% shell "su -c 'curl -s -o /dev/null -w \"http=%%{http_code}\n\" --max-time 12 http://www.baidu.com'" 2>nul

:BOUNDARY

call :PULLLOGS

echo.
echo ------------------------------------------------------------
echo   能力边界, 本机实测 (33/34 节已更新)
echo ------------------------------------------------------------
echo    可以  su -c 任意命令 / 读写任意文件 / dmesg / 备份导出
echo    可以  magiskpolicy --live        必须在 insmod 之后
echo    可以  ksud module list / feature list / feature set
echo    ------
echo    修桶后  联网 / 装模块 / 软重启 全部安全 (34 节实测)
echo    仍会崩  加载无 NOTE 节的旧 bktfix.ko (要用 bktfix2.ko)
echo    ------
echo    若上面修桶失败, 桶 255 还是坏的, 别联网别装模块. 手动重试:
echo      adb shell "su -c 'sh /data/local/tmp/work2/bktfix_go.sh'"
echo ------------------------------------------------------------

set /a LEFT=2100-UPINT
if !LEFT! LSS 60 set "LEFT=60"
set /a LEFTM=!LEFT!/60
echo   本 boot 已用 !UPINT! 秒
echo   (旧版这里写"还剩 N 分钟会自己重启", 那是误判:
echo    35 分钟不是时限, 是 bind 撞坏桶 255 的概率. 修桶后不再有这个问题)
echo   硬重启后 root 消失, 重跑本脚本即可
echo ------------------------------------------------------------
title ROL-W60 ROOT OK
color 0A
goto :DONE


:FAILEDROOT
color 0C
title ROL-W60 ROOT FAILED
echo.
echo ============================================================
echo    [X] 拿 root 失败
echo ============================================================
echo.
echo   exploit 日志:
"%ADB%" -s %SERIAL% shell "tail -16 %W2%/fake.log 2>/dev/null"
echo.
echo   最近的 oops:
"%ADB%" -s %SERIAL% shell "dmesg 2>/dev/null | grep -iE 'list_add|list_del|Unable to handle|Internal error|kernel BUG' | tail -6"
call :PULLLOGS
echo.
echo ------------------------------------------------------------
echo   下一步
echo     1. 重启平板, 长按电源键 ^> 重启
echo     2. 开机后 1 分钟内重新运行本脚本
echo     3. 绝不要在同一个 boot 内跑第二次
echo ------------------------------------------------------------
goto :FAIL


:ABORT
echo   已取消
goto :FAIL

:DONE
echo.
echo 结束: %date% %time%
if defined RPT echo 日志: %RPT%
echo.
if defined AUTO exit /b 0
pause
exit /b 0

:FAIL
echo.
echo ================ 失败 ================
echo.
if defined AUTO exit /b 1
pause
exit /b 1

REM ============ helpers ============
:CHKMD5
findstr /C:"%~2" "%~1" >nul 2>&1
if errorlevel 1 (
    echo   [警告] md5 不符: %~3
) else (
    echo       %~3 ok
)
goto :eof

:PULLLOGS
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1
"%ADB%" -s %SERIAL% shell "cat %W2%/fake.log"            >"%LOGDIR%\fake.log"     2>nul
"%ADB%" -s %SERIAL% shell "cat %W2%/ksu_result.log"      >"%LOGDIR%\ksu_result.log" 2>nul
"%ADB%" -s %SERIAL% shell "cat /data/local/tmp/routeB.log" >"%LOGDIR%\routeB.log"    2>nul
"%ADB%" -s %SERIAL% shell "cat %W2%/worker_fail.log"     >"%LOGDIR%\worker_fail.log" 2>nul
copy /y "%LOGDIR%\fake.log" "%RPT%" >nul 2>&1
echo       日志已存 %LOGDIR%
goto :eof

:DIAGDEV
echo.
echo   [X] adb 看不到设备
echo.
"%ADB%" devices
echo.
echo   排查:
echo     1. 平板解锁了吗, USB 调试允许了吗
echo     2. 换数据线, 不要用只能充电的线
echo     3. 拔插一次 USB, 再运行
echo     4. 显示 unauthorized 就在平板上点允许
echo.
echo   本脚本已设 ADB_LIBUSB=1, 这台平板必须要这个
goto :eof

:DEVLIST
"%ADB%" devices >"%TMP1%" 2>nul
goto :eof
