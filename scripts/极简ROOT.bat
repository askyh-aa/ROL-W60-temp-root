@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title ROL-W60 MIN ROOT
color 0F

REM ===========================================================================
REM  ROL-W60 极简 ROOT  =  拿 root + 修桶 255, 就这两件事
REM
REM  与 快速ROOT.bat 的差别:
REM    - 不装模块 / 不软重启 / 不碰飞行模式 (用户 2026-11-30 定)
REM    - 修桶物料在触发 exploit 之前就推好, root 一到手立刻修桶,
REM      把「桶坏着」的风险窗口压到最短
REM    - 用 routeB_min.sh 代替 routeB_plus.sh: 不清 /data/adb/modules,
REM      所以已装的 Zygisk/LSPosed 不会被删, 修完桶自己软重启一次就生效
REM
REM  用法:  极简ROOT.bat        正常跑
REM         极简ROOT.bat check  只推送+校验, 不触发 exploit
REM ===========================================================================

set "ADB_LIBUSB=1"
set "MSYS_NO_PATHCONV=1"
set "SERIAL=YOUR_SERIAL"

set "DRYRUN="
if /i "%~1"=="check" set "DRYRUN=1"

set "W2=/data/local/tmp/work2"
set "FN=/data/local/tmp/ksu_fne"
set "STG=%TEMP%\rolmin"
set "T1=%TEMP%\rm1.txt"
set "LOGDIR=%~dp0_root_logs"

set "ADB="
if exist "D:\tools\platform-tools\adb.exe" set "ADB=D:\tools\platform-tools\adb.exe"
if not defined ADB if exist "C:\platform-tools\adb.exe" set "ADB=C:\platform-tools\adb.exe"
if not defined ADB if exist "%~dp0adb.exe" set "ADB=%~dp0adb.exe"
if not defined ADB for %%p in (adb.exe) do if not defined ADB set "ADB=%%~$PATH:p"
if not defined ADB (
    echo   [X] 找不到 adb.exe
    goto :FAIL
)
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1

cls
echo ============================================================
echo   ROL-W60  极简 ROOT   拿 root + 修桶
echo ============================================================
if defined DRYRUN echo   *** CHECK: 只推送校验, 不触发 exploit ***
echo   不装模块 / 不软重启 / 不碰飞行模式
echo   修完桶后自己软重启一次, LSPosed 就生效
echo ============================================================
echo.

REM ---------- [1/5] 本地备料 (含修桶物料, 提前推) ----------
echo [1/5] 备料 ...
if exist "%STG%" rd /s /q "%STG%" >nul 2>&1
mkdir "%STG%" >nul 2>&1
copy /y "_backup_success\rol_timer_sig" "%STG%\rol_timer_sig"     >nul 2>&1
copy /y "_backup_success\ksu_run.sh"    "%STG%\ksu_run.sh"        >nul 2>&1
copy /y "_s12_launch2.sh"               "%STG%\launch_s12.sh"     >nul 2>&1
copy /y "_routeB_min.sh"                "%STG%\magiskpolicy"      >nul 2>&1
copy /y "_backup_success\magiskpolicy"  "%STG%\magiskpolicy.real" >nul 2>&1
copy /y "_backup_success\ksud"          "%STG%\ksud"              >nul 2>&1
copy /y "_backup_success\ksu_rules"     "%STG%\ksu_rules"         >nul 2>&1
copy /y "_backup_success\ko61.ko"       "%STG%\ko61.ko"           >nul 2>&1
copy /y "kwfix"                         "%STG%\kwfix"             >nul 2>&1
copy /y "bktfix2.ko"                    "%STG%\bktfix2.ko"        >nul 2>&1
copy /y "_oneclick\bktfix_go.sh"        "%STG%\bktfix_go.sh"      >nul 2>&1

set "MISS="
for %%f in (rol_timer_sig ksu_run.sh launch_s12.sh magiskpolicy magiskpolicy.real ksud ksu_rules ko61.ko kwfix bktfix2.ko bktfix_go.sh) do (
    if not exist "%STG%\%%f" set "MISS=!MISS! %%f"
)
if defined MISS (
    echo   [X] 缺文件:!MISS!
    goto :FAIL
)
REM bktfix2.ko 必须带 SHT_NOTE 节, 否则 mrdump 空指针 panic (33.2)
certutil -hashfile "%STG%\bktfix2.ko" MD5 >"%T1%" 2>nul
findstr /I /C:"d3d9ae68e0eddbcf505f2cbca671fd85" "%T1%" >nul 2>&1
if errorlevel 1 (
    echo   [X] bktfix2.ko 不是带 NOTE 节的版本, 加载会崩
    goto :FAIL
)
echo       11 个文件就绪, bktfix2.ko 校验通过

REM ---------- [2/5] 连设备 ----------
echo [2/5] 连设备 ...
call :DEVLIST
findstr /C:"%SERIAL%" "%T1%" | findstr /C:"device" >nul 2>&1
if errorlevel 1 (
    REM adb daemon 继承调用者 stdout 管道会每次卡 5.1 秒(AOSP 267aa8b), 脱离启动
    taskkill /F /IM adb.exe >nul 2>&1
    powershell -NoProfile -Command "Start-Process -FilePath '%ADB%' -ArgumentList 'start-server' -WindowStyle Hidden" >nul 2>&1
    ping -n 3 127.0.0.1 >nul
    set "GOT="
    for /l %%i in (1,1,15) do (
        if not defined GOT (
            ping -n 2 127.0.0.1 >nul
            call :DEVLIST
            findstr /C:"%SERIAL%" "%T1%" | findstr /C:"device" >nul 2>&1
            if not errorlevel 1 set "GOT=1"
        )
    )
    if not defined GOT (
        echo   [X] adb 看不到设备
        "%ADB%" devices
        echo       解锁平板 / 允许 USB 调试 / 拔插一次
        goto :FAIL
    )
)
echo       在线

REM ---------- [3/5] 状态 + boot guard ----------
echo [3/5] 读状态 ...
"%ADB%" -s %SERIAL% shell "echo UP=$(cut -d' ' -f1 /proc/uptime); echo SEL=$(getenforce); echo BID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); echo ATB=$(cat %W2%/attempt.bid 2>/dev/null); echo AIR=$(settings get global airplane_mode_on 2>/dev/null); echo SUV=$(su -c 'id -u' 2>/dev/null || echo none)" >"%T1%" 2>nul
set "UPN=" & set "SELN=" & set "BIDN=" & set "ATBN=" & set "SUV=" & set "AIR="
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"UP=" "%T1%"')  do set "UPN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"SEL=" "%T1%"') do set "SELN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"BID=" "%T1%"') do set "BIDN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"ATB=" "%T1%"') do set "ATBN=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"SUV=" "%T1%"') do set "SUV=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /B /C:"AIR=" "%T1%"') do set "AIR=%%v"
set "UPINT=0"
for /f "tokens=1 delims=." %%u in ("!UPN!") do set "UPINT=%%u"
echo       SELinux=!SELN!  uptime=!UPINT!s  飞行模式=!AIR!

if "!SUV!"=="0" (
    echo       本 boot 已是 ROOT, 跳过 exploit 直接修桶
    goto :PUSH
)
if defined BIDN if "!ATBN!"=="!BIDN!" (
    echo   [X] 本 boot 已试过一次且失败, 同一 boot 重试必崩
    echo       先重启平板再跑
    goto :FAIL
)
if not "!SELN!"=="Enforcing" (
    echo   [X] SELinux 是 !SELN!, 期望 Enforcing, 建议先重启平板
    goto :FAIL
)

REM ---------- 断网检查 (2026-12-01 用户实测: 不断网必重启) ----------
REM 从 exploit 成功到修桶完成之间, 桶 255 还是坏的.
REM 此时若连着网, 系统服务会在窗口内 bind 端口, 撞上 port&0xff==0xff 就 panic.
REM 模式 = 0 表示飞行模式关着 = 有网, 必须拦下.
if not "!AIR!"=="1" (
    if not "!SUV!"=="0" (
        echo.
        echo   [X] 没有断网, 不能继续
        echo.
        echo       拿 root 期间桶 255 还是坏的, 联网时系统 bind 端口会撞坏桶
        echo       直接 panic 重启, root 也就没了. 实测多次, 不断网必重启.
        echo.
        echo   先开飞行模式再跑:
        echo       adb shell "cmd connectivity airplane-mode enable"
        echo   或者手动打开平板的飞行模式
        echo.
        goto :FAIL
    )
)

REM ---------- [4/5] 推送 + 布置 (修桶物料一并到位) ----------
:PUSH
echo [4/5] 推送布置 ...
"%ADB%" -s %SERIAL% shell "mkdir -p %W2% %FN%; rm -rf %W2%/rolmin; rm -f /data/local/tmp/ko61.ko 2>/dev/null" >nul 2>&1
"%ADB%" -s %SERIAL% push "%STG%" "%W2%/" >"%T1%" 2>&1
if errorlevel 1 (
    echo   [X] 推送失败:
    type "%T1%"
    goto :FAIL
)
REM ko61.ko 路径写死在签名过的 ksu_run.sh 里, 必须放这个位置
"%ADB%" -s %SERIAL% push "%STG%\ko61.ko" "/data/local/tmp/ko61.ko" >nul 2>&1
if errorlevel 1 (
    echo   [X] ko61.ko 推不进去, 先重启平板
    goto :FAIL
)
"%ADB%" -s %SERIAL% shell "cd %W2%/rolmin && cp -f rol_timer_sig ksu_run.sh launch_s12.sh kwfix bktfix_go.sh %W2%/ && cp -f bktfix2.ko %W2%/bktfix2.ko && cp -f ksud magiskpolicy.real magiskpolicy ksu_rules %FN%/ && chmod 755 %W2%/rol_timer_sig %W2%/ksu_run.sh %W2%/launch_s12.sh %W2%/kwfix %W2%/bktfix_go.sh %FN%/ksud %FN%/magiskpolicy %FN%/magiskpolicy.real /data/local/tmp/ko61.ko && chmod 644 %W2%/bktfix2.ko && rm -f %W2%/go.flag %W2%/ksu_result.log %W2%/worker_started %W2%/fake.log %W2%/worker_fail.log && cd %W2% && rm -rf rolmin && sync && echo SETUP_OK" >"%T1%" 2>&1
findstr /C:"SETUP_OK" "%T1%" >nul 2>&1
if errorlevel 1 (
    echo   [X] 布置失败:
    type "%T1%"
    goto :FAIL
)
"%ADB%" -s %SERIAL% shell "md5sum %W2%/rol_timer_sig %FN%/ksud /data/local/tmp/ko61.ko %FN%/magiskpolicy 2>/dev/null" >"%T1%" 2>nul
call :CHK "%T1%" "8e4da2b5c6cdfe4ed38daa3109566d1a" "rol_timer_sig"
call :CHK "%T1%" "de059ed8ffd896129a0a4bae338c946a" "ksud(原版)"
call :CHK "%T1%" "1dea796fb0fc5a18f1be134a0e580517" "ko61.ko"
echo       就位

if "!SUV!"=="0" goto :FIXNOW
if defined DRYRUN (
    echo.
    echo   CHECK 通过: 物料全在设备上, exploit 未触发
    goto :DONE
)

REM ---------- [5/5] 触发 + 等 root, 一到手立刻修桶 ----------
echo [5/5] 触发 exploit ...
echo       USB 会断, 正常, 别拔线
"%ADB%" -s %SERIAL% shell "cat /proc/sys/kernel/random/boot_id > %W2%/attempt.bid; sync" >nul 2>&1
"%ADB%" -s %SERIAL% shell "sh %W2%/launch_s12.sh"

set "OK=" & set "N=0" & set "EMPTY=0"
for /l %%i in (1,1,90) do (
    if not defined OK (
        ping -n 3 127.0.0.1 >nul
        set /a N+=2
        set "V="
        "%ADB%" -s %SERIAL% shell "su -c 'id -u' 2>/dev/null" >"%T1%" 2>nul
        for /f "usebackq delims=" %%v in ("%T1%") do if not defined V set "V=%%v"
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
                "%ADB%" kill-server >nul 2>&1
                "%ADB%" start-server >nul 2>&1
            )
        )
    )
)
if not defined OK goto :FAILEDROOT
echo       ROOT 成功, 约 !N! 秒

:FIXNOW
REM ★ 桶还坏着的窗口从这里开始, 中间不插任何别的 adb 调用
echo       修桶 ...
"%ADB%" -s %SERIAL% shell "su -c 'sh %W2%/bktfix_go.sh'" >"%T1%" 2>&1
type "%T1%"
findstr /R /C:"BKT_OK" /C:"BKT_ALREADY" "%T1%" >nul 2>&1
if errorlevel 1 (
    color 0C
    echo   [X] 修桶失败, 桶 255 还坏着 —— 别联网别装模块
    echo       手动重试: adb shell "su -c 'sh /data/local/tmp/work2/bktfix_go.sh'"
    goto :FAIL
)

echo.
echo ============================================================
echo    完成:  ROOT + 桶已修
echo ============================================================
"%ADB%" -s %SERIAL% shell "su -c id"
"%ADB%" -s %SERIAL% shell "su -c 'grep bktfix /proc/modules; grep kernelsu /proc/modules'"
echo.
echo   已装模块不会被删. 自己软重启一次 LSPosed 就生效:
echo     adb shell "su -c 'setprop ctl.restart zygote'"
echo   若 lspd 没起, 先起它再软重启（两条命令）:
echo     adb shell "su -c 'cd /data/adb/modules/zygisk_lsposed; nohup ./lspd >/dev/null 2>&1 &'"
echo     adb shell "su -c 'setprop ctl.restart zygote'"
echo ============================================================
title ROL-W60 MIN OK
color 0A
goto :DONE

:FAILEDROOT
color 0C
echo.
echo   [X] 拿 root 失败
"%ADB%" -s %SERIAL% shell "tail -12 %W2%/fake.log 2>/dev/null"
echo.
echo   重启平板, 开机 1 分钟内重跑. 同一 boot 别跑第二次.
goto :FAIL

:DONE
echo.
echo 结束: %date% %time%
echo.
pause
exit /b 0

:FAIL
color 0C
echo.
echo ================ 失败 ================
echo.
pause
exit /b 1

:CHK
findstr /C:"%~2" "%~1" >nul 2>&1
if errorlevel 1 (
    echo       [警告] md5 不符: %~3
) else (
    echo       %~3 ok
)
goto :eof

:DEVLIST
"%ADB%" devices >"%T1%" 2>nul
goto :eof