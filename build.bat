@echo off
rem Build dumprec.exe with Visual Studio (2019 or later) and CMake.
rem   build.bat           -> x64 Release (+ tests)
rem   build.bat ARM64     -> ARM64 Release
setlocal
set ARCH=%1
if "%ARCH%"=="" set ARCH=x64
set BDIR=%~dp0build\%ARCH%

cmake -S "%~dp0." -B "%BDIR%" -A %ARCH% || exit /b 1
cmake --build "%BDIR%" --config Release || exit /b 1
if /I "%ARCH%"=="x64" (
    ctest --test-dir "%BDIR%" -C Release --output-on-failure || exit /b 1
)
echo.
"%BDIR%\Release\dumprec.exe" /v 2>nul
echo Output: %BDIR%\Release\dumprec.exe
