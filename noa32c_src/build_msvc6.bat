@echo off
setlocal
pushd "%~dp0"
if not defined VC6_DIR set "VC6_DIR=C:\Program Files (x86)\Microsoft Visual Studio\VC98"
call "%VC6_DIR%\Bin\VCVARS32.BAT" >nul
cl /nologo /TC /O2 /W0 /c orig_code.c orig_data.c orig_image.c runtime.c || (popd & exit /b 1)
link /NOLOGO /OUT:noa32c_rebuilt.exe /BASE:0x10000000 /FIXED orig_code.obj orig_data.obj orig_image.obj runtime.obj user32.lib gdi32.lib comdlg32.lib comctl32.lib || (popd & exit /b 1)
echo Built noa32c_rebuilt.exe with MSVC6.
popd
endlocal
