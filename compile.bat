@echo off
echo === Compilation du serveur LabEquip avec PostgreSQL ===

REM --- Compilation ---
g++ main.cpp -std=c++17 -O2 ^
 -I. ^
 -I"C:\vcpkg\installed\x64-windows\include" ^
 -L"C:\vcpkg\installed\x64-windows\lib" ^
 -lpqxx -lpq -lws2_32 -o labequip_server.exe

REM --- Vérifie si la compilation a réussi ---
if %errorlevel%==0 (
    echo ✅ Compilation réussie !
    echo 🚀 Lancement du serveur...
    .\labequip_server.exe
) else (
    echo ❌ Erreur de compilation.
)

pause
