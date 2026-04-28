@echo off
echo 🚀 Compilation du projet Lab Equipment System (PostgreSQL) avec MSVC...

REM === CONFIGURATION DES CHEMINS ===
set VCPKG_PATH=C:\vcpkg
set INCLUDE_PATH=%VCPKG_PATH%\installed\x64-windows\include
set LIB_PATH=%VCPKG_PATH%\installed\x64-windows\lib

REM === COMPILATION ===
cl /EHsc /std:c++17 main.cpp ^
 /I "%INCLUDE_PATH%" ^
 /link /LIBPATH:"%LIB_PATH%" pqxx.lib pq.lib ws2_32.lib user32.lib advapi32.lib shell32.lib ^
 /Fe:labequip_server.exe

if %errorlevel% neq 0 (
    echo ❌ Erreur pendant la compilation.
    pause
    exit /b %errorlevel%
)
echo ✅ Compilation terminée avec succès !
pause
