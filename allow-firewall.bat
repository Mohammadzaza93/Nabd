@echo off
chcp 65001 >nul
title السماح بالوصول إلى لوحة نبض

net session >nul 2>&1
if errorlevel 1 (
  echo يطلب النظام صلاحية المدير لإضافة قاعدة جدار الحماية...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

netsh advfirewall firewall delete rule name="Nabd Dashboard" >nul 2>&1
netsh advfirewall firewall add rule name="Nabd Dashboard" dir=in action=allow protocol=TCP localport=8090 profile=public,private,domain
if errorlevel 1 (
  echo.
  echo فشلت إضافة القاعدة.
) else (
  echo.
  echo تم السماح بالوصول إلى لوحة نبض على المنفذ 8090.
  echo من أي جهاز على الشبكة افتح: http://172.25.10.167:8090
)
echo.
pause
