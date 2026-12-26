# meenthropic

Лаунчер Claude Desktop для Windows: ведёт трафик Claude через туннель WireGuard или Tailscale и блокирует прямой выход в сеть, пока туннель не подтверждён.

## Возможности

- Запуск Claude Desktop через локальный прокси `127.0.0.2`
- Транспорт на выбор: профиль WireGuard (`.conf`) или встроенный Tailscale с Exit Node
- Kill Switch: постоянные правила Firewall блокируют Claude напрямую до подтверждённого туннеля
- Системный трей, журнал подключений, очистка данных Claude (Clean Reset)
- Аварийное восстановление: задача SYSTEM снимает правила после сбоя или перезагрузки

## Установка

Запустите `Setup.exe` и подтвердите UAC — программа установится в `Program Files\meenthropic`, ярлык появится в меню «Пуск».

Требования: Windows x64, PowerShell 5.1, .NET Framework 4.8, установленный Claude Desktop.

Подробности — [START.md](./START.md).

## Использование

1. Полностью завершите Claude (включая значок в трее) и выберите транспорт: WireGuard или Tailscale.
2. Нажмите **Подготовить подключение** и подтвердите UAC.
3. После проверки DNS и HTTPS нажмите **Запустить Claude**.
4. Для выхода: значок в трее → **Выход**.

## Разработка

Нужен Go 1.27.5+ на Windows x64.

```powershell
go test -tags ts_omit_logtail ./...   # тесты ядра
.\Build.cmd                           # meenthropic.exe и bin\ для разработки
.\Release.ps1                         # dist\Setup.exe и SHA-256
```

Тесты — в [`tests/`](./tests/).
