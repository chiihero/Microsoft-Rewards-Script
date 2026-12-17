@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
cd /d "%~dp0"

echo ===================================
echo 微软奖励脚本环境自动安装程序
echo ===================================
echo.

:: 检查Node.js是否已安装
where node >nul 2>nul
if errorlevel 1 (
    echo Node.js未安装，正在下载并安装...

    :: 创建临时目录
    mkdir "%TEMP%\node-install" >nul 2>nul
    pushd "%TEMP%\node-install"

    :: 下载Node.js安装程序
    echo 正在下载Node.js安装程序...
    powershell -NoProfile -Command "(New-Object System.Net.WebClient).DownloadFile('https://npmmirror.com/mirrors/node/v24.13.0/node-v24.13.0-x64.msi', 'node-installer.msi')"
    if errorlevel 1 (
        echo 下载Node.js安装程序失败，请检查网络连接。
        popd
        pause
        exit /b 1
    )

    :: 安装Node.js
    echo 正在安装Node.js...
    start /wait msiexec /i node-installer.msi /quiet /norestart

    :: 清理临时文件
    popd
    rmdir /s /q "%TEMP%\node-install" >nul 2>nul

    :: 检查Node.js是否可用
    where node >nul 2>nul
    if errorlevel 1 (
        echo 警告：Node.js安装完成，但环境变量可能未生效。
        echo 请关闭此窗口，重新打开命令提示符，然后运行setup.bat继续安装。
        pause
        exit /b 0
    )
) else (
    echo Node.js已安装。
)

:: V5 需要 Node.js 24 或更高版本
set "NODE_MAJOR="
for /f "tokens=1 delims=v." %%v in ('node -v') do set "NODE_MAJOR=%%v"
if not defined NODE_MAJOR (
    echo 无法识别Node.js版本，请先手动安装Node.js 24或更高版本。
    pause
    exit /b 1
)
if !NODE_MAJOR! lss 24 (
    echo 当前Node.js版本低于v24，请升级到Node.js 24或更高版本后重试。
    node -v
    pause
    exit /b 1
)
echo Node.js版本：
node -v

:: Node.js 24 安装包自带 npm
where npm >nul 2>nul
if errorlevel 1 (
    echo 未找到npm，请重新安装Node.js 24并确保npm已加入PATH。
    pause
    exit /b 1
)
echo npm已安装。

echo.

:: 检查并准备账户配置文件（.env 环境变量方式）
if not exist ".env" (
    if exist "env.example" (
        echo 正在创建账户配置文件...
        copy "env.example" ".env" >nul
        echo 已创建.env文件，请在运行脚本前编辑此文件填入您的账户信息。
    ) else (
        echo 警告：未找到env.example文件，请手动创建.env文件。
    )
) else (
    echo .env文件已存在。
)

:: 检查并准备全局配置文件（根目录 config.json）
if not exist "config.json" (
    if exist "config.example.json" (
        echo 正在创建全局配置文件...
        copy "config.example.json" "config.json" >nul
        echo 已创建config.json文件，请按需修改该配置文件。
    ) else (
        echo 警告：未找到config.example.json文件，请手动创建config.json文件。
    )
) else (
    echo config.json文件已存在。
)

:: 预构建项目（安装依赖与浏览器）
echo 正在预构建项目...
call npm run pre-build
if errorlevel 1 (
    echo 预构建项目失败，请检查错误信息。
    pause
    exit /b 1
)

:: 构建项目
echo 正在构建项目...
call npm run build
if errorlevel 1 (
    echo 构建项目失败，请检查错误信息。
    pause
    exit /b 1
)

:: 检查构建产物
if exist "dist\index.js" (
    echo 已生成dist\index.js，构建成功。
) else (
    echo 警告：未生成dist\index.js文件，请检查构建是否成功。
)

echo.
echo ===================================
echo 安装完成！
echo 后续步骤：
echo 1. 编辑.env文件添加您的账户信息（ACCOUNT_1_EMAIL 等）
echo 2. 检查并按需修改config.json配置文件
echo 3. 执行终端命令：npm start，或运行脚本：run.bat
echo ===================================

pause
